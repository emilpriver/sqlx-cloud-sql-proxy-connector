//! In-process mock Cloud SQL Admin API and mutual-TLS 1.3 proxy harness.
//!
//! Issues real X.509 v3 certificates (signed with ECDSA P-256 via `aws-lc-rs`
//! and `yasna`) and runs a `tokio-rustls` TLS 1.3 server requiring valid
//! ephemeral client certificates, forwarding decrypted traffic to any local
//! TCP backend (an echo server or real PostgreSQL/MySQL/MariaDB containers).

// Shared across multiple integration test binaries where each binary exercises a
// different subset of helpers (`#[expect(dead_code)]` would fail in binaries that
// use every helper).
#![allow(dead_code)]

use core::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use google_cloud_auth::credentials::Credentials;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use yasna::models::ObjectIdentifier;

/// Which IP address entries the mock Cloud SQL Admin API advertises.
#[derive(Clone, Copy, Debug)]
pub enum AdvertisedIps {
    PublicOnly,
    PrivateOnly,
    Both,
}

/// Running mock Cloud SQL environment (Admin API + mTLS 1.3 server proxy).
pub struct MockCloudSql {
    pub api_endpoint: String,
    pub proxy_port: u16,
    pub connect_settings_calls: Arc<AtomicUsize>,
    pub ephemeral_cert_calls: Arc<AtomicUsize>,
    api_shutdown: Option<oneshot::Sender<()>>,
    proxy_shutdown: Option<oneshot::Sender<()>>,
}

impl MockCloudSql {
    /// Start a mock Cloud SQL Admin API and mTLS 1.3 proxy forwarding decrypted
    /// traffic to `backend_addr`.
    pub async fn start(backend_addr: SocketAddr, advertised_ips: AdvertisedIps) -> Self {
        let pki = Arc::new(TestPki::generate());

        let connect_settings_calls = Arc::new(AtomicUsize::new(0));
        let ephemeral_cert_calls = Arc::new(AtomicUsize::new(0));

        // 1. Start mock Cloud SQL mTLS 1.3 proxy server.
        let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind mock mTLS proxy");
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let acceptor = pki.tls_acceptor();
        let (proxy_tx, mut proxy_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = &mut proxy_rx => break,
                    res = proxy_listener.accept() => res,
                };
                let Ok((tcp, _)) = accept else { break };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut backend) = TcpStream::connect(backend_addr).await else {
                        return;
                    };
                    // Intentional: client or backend closing the socket ends the tunnel normally.
                    drop(copy_bidirectional(&mut tls_stream, &mut backend).await);
                });
            }
        });

        // 2. Start mock Cloud SQL Admin API HTTP/1.1 server.
        let api_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind mock Admin API");
        let api_addr = api_listener.local_addr().unwrap();
        let api_endpoint = format!("http://{api_addr}");
        let (api_tx, mut api_rx) = oneshot::channel::<()>();

        let pki_api = Arc::clone(&pki);
        let cs_calls = Arc::clone(&connect_settings_calls);
        let ec_calls = Arc::clone(&ephemeral_cert_calls);

        tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = &mut api_rx => break,
                    res = api_listener.accept() => res,
                };
                let Ok((stream, _)) = accept else { break };
                let pki = Arc::clone(&pki_api);
                let cs_calls = Arc::clone(&cs_calls);
                let ec_calls = Arc::clone(&ec_calls);
                tokio::spawn(async move {
                    handle_http_connection(stream, &pki, advertised_ips, &cs_calls, &ec_calls)
                        .await;
                });
            }
        });

        Self {
            api_endpoint,
            proxy_port,
            connect_settings_calls,
            ephemeral_cert_calls,
            api_shutdown: Some(api_tx),
            proxy_shutdown: Some(proxy_tx),
        }
    }

    /// Anonymous GCP credentials for talking to the local mock Admin API without ADC.
    pub fn credentials() -> Credentials {
        google_cloud_auth::credentials::anonymous::Builder::new().build()
    }
}

impl Drop for MockCloudSql {
    fn drop(&mut self) {
        if let Some(tx) = self.api_shutdown.take() {
            // Intentional: receiver may already be dropped if the test runtime is tearing down.
            let _ = tx.send(());
        }
        if let Some(tx) = self.proxy_shutdown.take() {
            // Intentional: receiver may already be dropped if the test runtime is tearing down.
            let _ = tx.send(());
        }
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    pki: &TestPki,
    advertised_ips: AdvertisedIps,
    cs_calls: &AtomicUsize,
    ec_calls: &AtomicUsize,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];

    // Read until end of HTTP headers.
    let header_end = loop {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let request_line = headers_str.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();

    let content_length: usize = headers_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);

    while buf.len() < header_end + content_length {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body_bytes = &buf[header_end..buf.len().min(header_end + content_length)];

    let (status, response_body) = if method == "GET" && path.contains("/connectSettings") {
        cs_calls.fetch_add(1, Ordering::Relaxed);
        let ips = match advertised_ips {
            AdvertisedIps::PublicOnly => serde_json::json!([
                { "type": "PRIMARY", "ipAddress": "127.0.0.1" }
            ]),
            AdvertisedIps::PrivateOnly => serde_json::json!([
                { "type": "PRIVATE", "ipAddress": "127.0.0.1" }
            ]),
            AdvertisedIps::Both => serde_json::json!([
                { "type": "PRIMARY", "ipAddress": "127.0.0.1" },
                { "type": "PRIVATE", "ipAddress": "127.0.0.1" }
            ]),
        };
        let payload = serde_json::json!({
            "kind": "sql#connectSettings",
            "serverCaCert": { "cert": pki.server_ca_pem },
            "ipAddresses": ips,
        });
        ("200 OK", payload.to_string())
    } else if method == "POST" && path.contains(":generateEphemeralCert") {
        ec_calls.fetch_add(1, Ordering::Relaxed);
        let parsed: serde_json::Value =
            serde_json::from_slice(body_bytes).unwrap_or(serde_json::Value::Null);
        let pub_key_pem = parsed
            .get("public_key")
            .or_else(|| parsed.get("publicKey"))
            .and_then(|v| v.as_str())
            .expect("public_key in generateEphemeralCert body");
        let client_cert_pem = pki.sign_ephemeral_client_cert(pub_key_pem);
        let payload = serde_json::json!({
            "ephemeralCert": { "cert": client_cert_pem }
        });
        ("200 OK", payload.to_string())
    } else {
        (
            "404 Not Found",
            serde_json::json!({ "error": format!("unexpected route: {method} {path}") })
                .to_string(),
        )
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
        response_body.len()
    );
    // Intentional: ignore broken pipe if test client closes early.
    drop(stream.write_all(response.as_bytes()).await);
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ============================================================================
// Minimal real X.509 v3 PKI using aws-lc-rs + yasna (zero extra crypto crates)
// ============================================================================

struct TestPki {
    server_ca_pem: String,
    server_leaf_der: CertificateDer<'static>,
    server_leaf_key_pkcs8: Vec<u8>,
    client_ca_der: CertificateDer<'static>,
    client_ca_key: EcdsaKeyPair,
}

impl TestPki {
    fn generate() -> Self {
        let rng = SystemRandom::new();

        // Server CA
        let server_ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate server CA key");
        let server_ca_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, server_ca_pkcs8.as_ref())
                .expect("parse server CA key");
        let server_ca_spki = ec_p256_spki_der(server_ca_key.public_key().as_ref());
        let server_ca_der = build_x509_cert(
            1,
            "Cloud SQL Server CA",
            "Cloud SQL Server CA",
            &server_ca_spki,
            CertKind::Ca,
            &server_ca_key,
            &rng,
        );
        let server_ca_pem =
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &server_ca_der)
                .expect("encode server CA PEM");

        // Server Leaf signed by Server CA
        let server_leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate server leaf key");
        let server_leaf_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, server_leaf_pkcs8.as_ref())
                .expect("parse server leaf key");
        let server_leaf_spki = ec_p256_spki_der(server_leaf_key.public_key().as_ref());
        let server_leaf_der = build_x509_cert(
            2,
            "Cloud SQL Server CA",
            "test-project:test-instance",
            &server_leaf_spki,
            CertKind::ServerLeaf,
            &server_ca_key,
            &rng,
        );

        // Client CA (verifies ephemeral client certs presented by Dialer)
        let client_ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate client CA key");
        let client_ca_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, client_ca_pkcs8.as_ref())
                .expect("parse client CA key");
        let client_ca_spki = ec_p256_spki_der(client_ca_key.public_key().as_ref());
        let client_ca_der = build_x509_cert(
            3,
            "Cloud SQL Client CA",
            "Cloud SQL Client CA",
            &client_ca_spki,
            CertKind::Ca,
            &client_ca_key,
            &rng,
        );

        Self {
            server_ca_pem,
            server_leaf_der: CertificateDer::from(server_leaf_der),
            server_leaf_key_pkcs8: server_leaf_pkcs8.as_ref().to_vec(),
            client_ca_der: CertificateDer::from(client_ca_der),
            client_ca_key,
        }
    }

    fn sign_ephemeral_client_cert(&self, spki_pem: &str) -> String {
        let (label, spki_der) =
            pem_rfc7468::decode_vec(spki_pem.as_bytes()).expect("decode client SPKI PEM");
        assert_eq!(label, "PUBLIC KEY");

        let rng = SystemRandom::new();
        let cert_der = build_x509_cert(
            100,
            "Cloud SQL Client CA",
            "ephemeral-client",
            &spki_der,
            CertKind::ClientLeaf,
            &self.client_ca_key,
            &rng,
        );
        pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &cert_der)
            .expect("encode ephemeral client cert PEM")
    }

    fn tls_acceptor(&self) -> TlsAcceptor {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(self.client_ca_der.clone())
            .expect("add client CA root");

        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::clone(&provider),
        )
        .build()
        .expect("build client cert verifier");

        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 protocol version")
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![self.server_leaf_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_leaf_key_pkcs8.clone())),
            )
            .expect("build rustls ServerConfig");

        TlsAcceptor::from(Arc::new(config))
    }
}

#[derive(Clone, Copy)]
enum CertKind {
    Ca,
    ServerLeaf,
    ClientLeaf,
}

fn ec_p256_spki_der(uncompressed_point: &[u8]) -> Vec<u8> {
    let oid_ec_public_key = ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 2, 1]);
    let oid_prime256v1 = ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 3, 1, 7]);
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_sequence(|w| {
                w.next().write_oid(&oid_ec_public_key);
                w.next().write_oid(&oid_prime256v1);
            });
            w.next()
                .write_bitvec_bytes(uncompressed_point, uncompressed_point.len() * 8);
        });
    })
}

fn build_x509_cert(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    subject_spki_der: &[u8],
    kind: CertKind,
    signing_key: &EcdsaKeyPair,
    rng: &SystemRandom,
) -> Vec<u8> {
    let oid_ecdsa_sha256 = ObjectIdentifier::from_slice(&[1, 2, 840, 10045, 4, 3, 2]);
    let oid_common_name = ObjectIdentifier::from_slice(&[2, 5, 4, 3]);
    let oid_basic_constraints = ObjectIdentifier::from_slice(&[2, 5, 29, 19]);
    let oid_key_usage = ObjectIdentifier::from_slice(&[2, 5, 29, 15]);
    let oid_ext_key_usage = ObjectIdentifier::from_slice(&[2, 5, 29, 37]);
    let oid_server_auth = ObjectIdentifier::from_slice(&[1, 3, 6, 1, 5, 5, 7, 3, 1]);
    let oid_client_auth = ObjectIdentifier::from_slice(&[1, 3, 6, 1, 5, 5, 7, 3, 2]);

    let now = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanoseconds");
    let not_before = yasna::models::UTCTime::from_datetime(now - time::Duration::hours(1));
    let not_after = yasna::models::UTCTime::from_datetime(now + time::Duration::hours(24));

    let version_tag = yasna::Tag::context(0);
    let extensions_tag = yasna::Tag::context(3);

    let tbs_der = yasna::construct_der(|w| {
        w.write_sequence(|w| {
            // version [0] EXPLICIT v3 (2)
            w.next().write_tagged(version_tag, |w| w.write_u8(2));
            // serialNumber
            w.next().write_u64(serial);
            // signature AlgorithmIdentifier
            w.next().write_sequence(|w| {
                w.next().write_oid(&oid_ecdsa_sha256);
            });
            // issuer
            write_dn(w.next(), &oid_common_name, issuer_cn);
            // validity
            w.next().write_sequence(|w| {
                w.next().write_utctime(&not_before);
                w.next().write_utctime(&not_after);
            });
            // subject
            write_dn(w.next(), &oid_common_name, subject_cn);
            // subjectPublicKeyInfo (raw pre-encoded DER)
            w.next().write_der(subject_spki_der);
            // extensions [3] EXPLICIT
            w.next().write_tagged(extensions_tag, |w| {
                w.write_sequence(|w| {
                    // BasicConstraints (critical)
                    let bc_value = yasna::construct_der(|w| {
                        w.write_sequence(|w| {
                            if matches!(kind, CertKind::Ca) {
                                w.next().write_bool(true);
                            }
                        });
                    });
                    w.next().write_sequence(|w| {
                        w.next().write_oid(&oid_basic_constraints);
                        w.next().write_bool(true);
                        w.next().write_bytes(&bc_value);
                    });

                    // KeyUsage (critical)
                    let ku_value = yasna::construct_der(|w| match kind {
                        // keyCertSign (bit 5) + digitalSignature (bit 0) -> 0b1000_0100 = 0x84
                        CertKind::Ca => w.write_bitvec_bytes(&[0x84], 6),
                        // digitalSignature (bit 0) -> 0b1000_0000 = 0x80
                        CertKind::ServerLeaf | CertKind::ClientLeaf => {
                            w.write_bitvec_bytes(&[0x80], 1)
                        }
                    });
                    w.next().write_sequence(|w| {
                        w.next().write_oid(&oid_key_usage);
                        w.next().write_bool(true);
                        w.next().write_bytes(&ku_value);
                    });

                    // ExtendedKeyUsage for leaf certs
                    match kind {
                        CertKind::Ca => {}
                        CertKind::ServerLeaf => {
                            let eku_value = yasna::construct_der(|w| {
                                w.write_sequence(|w| {
                                    w.next().write_oid(&oid_server_auth);
                                });
                            });
                            w.next().write_sequence(|w| {
                                w.next().write_oid(&oid_ext_key_usage);
                                w.next().write_bytes(&eku_value);
                            });
                        }
                        CertKind::ClientLeaf => {
                            let eku_value = yasna::construct_der(|w| {
                                w.write_sequence(|w| {
                                    w.next().write_oid(&oid_client_auth);
                                });
                            });
                            w.next().write_sequence(|w| {
                                w.next().write_oid(&oid_ext_key_usage);
                                w.next().write_bytes(&eku_value);
                            });
                        }
                    }
                });
            });
        });
    });

    let signature = signing_key.sign(rng, &tbs_der).expect("sign certificate");

    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_der(&tbs_der);
            w.next().write_sequence(|w| {
                w.next().write_oid(&oid_ecdsa_sha256);
            });
            w.next()
                .write_bitvec_bytes(signature.as_ref(), signature.as_ref().len() * 8);
        });
    })
}

fn write_dn(writer: yasna::DERWriter<'_>, oid_cn: &ObjectIdentifier, cn: &str) {
    writer.write_sequence(|w| {
        w.next().write_set(|w| {
            w.next().write_sequence(|w| {
                w.next().write_oid(oid_cn);
                w.next().write_utf8_string(cn);
            });
        });
    });
}
