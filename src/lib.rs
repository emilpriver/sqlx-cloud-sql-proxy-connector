#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]

mod cache;
mod peer_filter;
mod tls;

pub mod login_token;
pub mod principal;
pub mod service_account;
pub mod user;

#[cfg(any(feature = "postgres", feature = "mysql"))]
pub mod sqlx;

pub use peer_filter::PeerFilter;

#[cfg(any(feature = "postgres", feature = "mysql"))]
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub use crate::sqlx::CloudSqlConnectionParams;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub use crate::sqlx::SqlxError;

#[cfg(feature = "mariadb")]
#[cfg_attr(docsrs, doc(cfg(feature = "mariadb")))]
pub use crate::sqlx::mariadb;
#[cfg(feature = "mysql")]
#[cfg_attr(docsrs, doc(cfg(feature = "mysql")))]
pub use crate::sqlx::mysql;
#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
pub use crate::sqlx::postgres;

use core::future::Future;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aws_lc_rs::encoding::{AsDer as _, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use google_cloud_auth::credentials::Credentials;
use google_cloud_sql_v1::client::SqlConnectService;
use google_cloud_sql_v1::model::{ConnectSettings, IpMapping, SqlIpAddressType, SslCert};
use rustls::pki_types::{PrivateKeyDer, ServerName};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::cache::{Fetch, RefreshCache};

/// Cloud SQL proxy port (used by the Cloud SQL server-side proxy).
const CLOUD_SQL_PORT: u16 = 3307;

/// Refresh cached connect info this long before the ephemeral certificate
/// expires, so a dial never starts a handshake with a certificate about to
/// lapse.
const CERT_REFRESH_MARGIN: Duration = Duration::from_secs(4 * 60);

/// RSA key size for ephemeral certificate requests.
const RSA_KEY_SIZE: KeySize = KeySize::Rsa2048;

/// PEM label for an X.509 `SubjectPublicKeyInfo` document (RFC 7468 section 13).
const PEM_LABEL_PUBLIC_KEY: &str = "PUBLIC KEY";

/// Which Cloud SQL instance IP address to dial.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum IpType {
    /// Dial the instance's public (primary) IP address.
    #[default]
    Public,
    /// Dial the instance's private (VPC) IP address.
    Private,
}

/// Cloud SQL connector errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Certificate PEM data from the API is malformed.
    #[error("failed to parse certificate from PEM data")]
    CertificatePem {
        /// The underlying PEM parse error.
        #[source]
        source: rustls::pki_types::pem::Error,
    },
    /// Cloud SQL API client builder error.
    #[error(transparent)]
    ClientBuilder(#[from] google_cloud_gax::client_builder::Error),
    /// Cloud SQL API request error.
    #[error(transparent)]
    CloudSqlApi(#[from] google_cloud_sql_v1::Error),
    /// Ephemeral certificate PEM is empty.
    #[error("ephemeral certificate PEM is empty")]
    EphemeralCertEmpty,
    /// Ephemeral certificate `notAfter` time is out of representable range.
    #[error("ephemeral certificate expiration is out of range")]
    EphemeralCertExpiration,
    /// Ephemeral certificate missing from API response.
    #[error("ephemeral certificate missing from generateEphemeralCert response")]
    EphemeralCertMissing,
    /// Ephemeral certificate could not be parsed as an X.509 certificate.
    #[error("failed to parse ephemeral certificate")]
    EphemeralCertParse,
    /// Failed to parse IP address from API response.
    #[error("invalid IP address from Cloud SQL API: {address}")]
    InvalidIpAddress {
        /// The invalid address string.
        address: String,
        /// The underlying parse error.
        #[source]
        source: core::net::AddrParseError,
    },
    /// IO error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// No certificates found in PEM data.
    #[error("no certificates found in PEM data")]
    NoCertificatesInPem,
    /// No primary (public) IP address found for the instance.
    #[error("no primary IP address found for Cloud SQL instance")]
    NoPrimaryIp,
    /// No private IP address found for the instance.
    #[error("no private IP address found for Cloud SQL instance")]
    NoPrivateIp,
    /// RSA private key could not be encoded as PKCS#8 DER.
    #[error("failed to encode RSA private key")]
    PrivateKeyEncode,
    /// RSA public key could not be encoded as SubjectPublicKeyInfo PEM.
    #[error("failed to encode RSA public key")]
    PublicKeyEncode,
    /// RSA key generation error.
    #[error("failed to generate RSA key")]
    RsaKeyGeneration,
    /// Server CA certificate PEM is empty.
    #[error("server CA certificate PEM is empty")]
    ServerCaCertEmpty,
    /// Server CA certificate missing from API response.
    #[error("server CA certificate missing from connectSettings response")]
    ServerCaCertMissing,
    /// TLS configuration error.
    #[error("TLS configuration error: {0}")]
    TlsConfig(#[from] rustls::Error),
}

/// Per-instance connect info: everything needed to open a connection except the
/// socket itself — the instance's selected IP, target proxy port, and a
/// pre-built TLS configuration carrying the server CA, the ephemeral client
/// certificate, and the private key. Held behind a [`RefreshCache`] and shared
/// across concurrent dials; its refresh deadline (the certificate's expiry) is
/// tracked by the cache.
#[derive(Debug)]
struct ConnectInfo {
    /// Selected IP address of the Cloud SQL instance.
    ip: IpAddr,
    /// Server-side Cloud SQL proxy port (3307 in production).
    port: u16,
    /// Pre-built TLS client configuration for the instance.
    tls_config: Arc<rustls::ClientConfig>,
}

impl ConnectInfo {
    /// Open a fresh TLS connection to the instance.
    ///
    /// Fails only with an I/O error — from the TCP connect or the TLS handshake.
    /// Those are exactly the failures a refreshed `ConnectInfo` (new IP, CA, or
    /// certificate) can address, which is why [`Dialer::dial`] refreshes and
    /// retries on them and nothing else.
    async fn open_stream(&self) -> std::io::Result<TlsStream<TcpStream>> {
        let tcp_stream = TcpStream::connect((self.ip, self.port)).await?;

        // The server name is not used for hostname verification — the custom
        // CloudSqlCertVerifier validates the CA chain only. A value is required
        // by rustls for the TLS handshake SNI extension.
        let server_name = ServerName::IpAddress(self.ip.into());

        let connector = TlsConnector::from(Arc::clone(&self.tls_config));

        connector.connect(server_name, tcp_stream).await
    }
}

/// Fetches per-instance [`ConnectInfo`] from the Cloud SQL Admin API.
///
/// Owns everything a fetch needs — the API client, the project/instance names,
/// the selected IP type, the proxy port, and the RSA key — so the
/// [`RefreshCache`] can own it without borrowing back into the [`Dialer`].
#[derive(Debug)]
struct ConnectInfoFetcher {
    /// Cloud SQL Admin API client.
    client: SqlConnectService,
    /// Cloud SQL instance name.
    instance: String,
    /// Which instance IP address type to dial.
    ip_type: IpType,
    /// Target proxy port (defaults to [`CLOUD_SQL_PORT`]).
    port: u16,
    /// GCP project ID.
    project: String,
    /// RSA key pair for ephemeral certificate requests.
    rsa_key_pair: KeyPair,
}

impl ConnectInfoFetcher {
    /// Retrieve connect settings for the Cloud SQL instance.
    async fn connect_settings(&self) -> Result<ConnectSettings, Error> {
        Ok(self
            .client
            .get_connect_settings()
            .set_project(&self.project)
            .set_instance(&self.instance)
            .send()
            .await?)
    }

    /// Request an ephemeral client certificate for the Cloud SQL instance.
    async fn ephemeral_cert(&self) -> Result<SslCert, Error> {
        let response = self
            .client
            .generate_ephemeral_cert()
            .set_project(&self.project)
            .set_instance(&self.instance)
            .set_public_key(&self.public_key_pem()?)
            .send()
            .await?;

        response.ephemeral_cert.ok_or(Error::EphemeralCertMissing)
    }

    /// Encode the RSA private key as PKCS#8 DER for TLS.
    fn private_key_der(&self) -> Result<PrivateKeyDer<'static>, Error> {
        let der: Pkcs8V1Der<'static> = self
            .rsa_key_pair
            .as_der()
            .map_err(|_| Error::PrivateKeyEncode)?;

        Ok(PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(der.as_ref().to_vec()),
        ))
    }

    /// Encode the RSA public key as `SubjectPublicKeyInfo` PEM, the form the
    /// Cloud SQL Admin API's `public_key` field takes.
    fn public_key_pem(&self) -> Result<String, Error> {
        let der: PublicKeyX509Der<'static> = self
            .rsa_key_pair
            .public_key()
            .as_der()
            .map_err(|_| Error::PublicKeyEncode)?;

        pem_rfc7468::encode_string(
            PEM_LABEL_PUBLIC_KEY,
            pem_rfc7468::LineEnding::LF,
            der.as_ref(),
        )
        .map_err(|_| Error::PublicKeyEncode)
    }
}

impl Fetch for ConnectInfoFetcher {
    type Value = ConnectInfo;
    type Error = Error;

    /// Fetch connect settings and a fresh ephemeral certificate, building the
    /// per-instance [`ConnectInfo`] and the time it should be refreshed (the
    /// certificate's expiry minus [`CERT_REFRESH_MARGIN`]).
    async fn fetch(&self) -> Result<(ConnectInfo, SystemTime), Error> {
        log::info!(
            "Fetching Cloud SQL connect info for {}/{} ({:?})",
            self.project,
            self.instance,
            self.ip_type,
        );

        let (settings, cert) = tokio::try_join!(self.connect_settings(), self.ephemeral_cert())?;

        let ip = extract_ip(&settings.ip_addresses, self.ip_type)?;
        let server_ca = tls::extract_server_ca_cert(&settings)?;
        if cert.cert.is_empty() {
            return Err(Error::EphemeralCertEmpty);
        }

        let client_cert = tls::parse_pem_cert(&cert.cert)?;

        // The `generateEphemeralCert` response's `expiration_time` field is not
        // reliably populated, so the certificate's own `notAfter` is the source
        // of truth for when it expires — matching the official Cloud SQL
        // connectors.
        let expires_at = tls::cert_not_after(&client_cert)?;
        let refresh_after = expires_at
            .checked_sub(CERT_REFRESH_MARGIN)
            .unwrap_or(expires_at);

        let private_key_der = self.private_key_der()?;

        let tls_config = Arc::new(tls::build_config(server_ca, client_cert, private_key_der)?);

        Ok((
            ConnectInfo {
                ip,
                port: self.port,
                tls_config,
            },
            refresh_after,
        ))
    }
}

/// Builder for configuring a [`Dialer`].
#[derive(Debug)]
#[must_use = "builders do nothing unless `.build()` is called"]
pub struct DialerBuilder {
    project: String,
    instance: String,
    ip_type: IpType,
    credentials: Option<Credentials>,
    #[cfg(any(test, feature = "test-util"))]
    endpoint: Option<String>,
    #[cfg(any(test, feature = "test-util"))]
    port: u16,
}

impl DialerBuilder {
    /// Create a new builder targeting `project` and `instance` with [`IpType::Public`].
    pub fn new(project: impl Into<String>, instance: impl Into<String>) -> Self {
        Self {
            project: project.into(),
            instance: instance.into(),
            ip_type: IpType::Public,
            credentials: None,
            #[cfg(any(test, feature = "test-util"))]
            endpoint: None,
            #[cfg(any(test, feature = "test-util"))]
            port: CLOUD_SQL_PORT,
        }
    }

    /// Select whether to dial the instance's public or private IP address.
    pub fn ip_type(mut self, ip_type: IpType) -> Self {
        self.ip_type = ip_type;
        self
    }

    /// Supply explicit Google Cloud credentials instead of resolving ADC.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Override the Cloud SQL Admin API base endpoint (for testing with a mock API).
    #[cfg(any(test, feature = "test-util"))]
    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Override the Cloud SQL server-side proxy port (defaults to `3307`).
    #[cfg(any(test, feature = "test-util"))]
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Build the [`Dialer`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::ClientBuilder`] if building the Cloud SQL Admin API
    /// client fails, or [`Error::RsaKeyGeneration`] if generating the ephemeral
    /// RSA keypair fails.
    pub async fn build(self) -> Result<Dialer, Error> {
        let mut client_builder = SqlConnectService::builder();
        if let Some(credentials) = self.credentials {
            client_builder = client_builder.with_credentials(credentials);
        }
        #[cfg(any(test, feature = "test-util"))]
        if let Some(endpoint) = self.endpoint {
            client_builder = client_builder.with_endpoint(endpoint);
        }

        let client = client_builder.build().await?;
        #[cfg(any(test, feature = "test-util"))]
        let port = self.port;
        #[cfg(not(any(test, feature = "test-util")))]
        let port = CLOUD_SQL_PORT;

        Dialer::with_client_and_options(self.project, self.instance, client, self.ip_type, port)
    }
}

/// Cloud SQL Auth Proxy dialer.
///
/// Manages ephemeral certificates and establishes TLS connections
/// to a Cloud SQL instance through the Cloud SQL Admin API.
#[derive(Debug)]
pub struct Dialer {
    /// Per-instance connect info, fetched lazily and refreshed when the
    /// ephemeral certificate nears expiry or a dial fails over. Shared across
    /// all concurrent dials.
    connect_info: RefreshCache<ConnectInfoFetcher>,
}

impl Dialer {
    /// Start building a [`Dialer`] with custom options such as [`IpType`] or credentials.
    pub fn builder(project: impl Into<String>, instance: impl Into<String>) -> DialerBuilder {
        DialerBuilder::new(project, instance)
    }

    /// Dial the Cloud SQL instance, returning an authenticated TLS stream.
    ///
    /// Reuses cached connect settings and the ephemeral certificate across
    /// calls, refetching from the Cloud SQL Admin API only when the cache is
    /// empty or the certificate is nearing expiry. Each call opens a fresh
    /// TLS 1.3 connection with mutual authentication to the instance.
    ///
    /// If opening the connection fails — which can signal a failover or CA
    /// rotation that invalidated the cached info — the info is refreshed and the
    /// dial is retried once.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if fetching connect settings or ephemeral
    /// certificates from the Cloud SQL Admin API fails, if the requested IP type
    /// is missing, or if establishing the TCP/TLS connection fails even after a
    /// single refresh retry.
    pub async fn dial(&self) -> Result<TlsStream<TcpStream>, Error> {
        let info = self.connect_info.get(SystemTime::now()).await?;

        // Only a connection-establishment failure (`open_stream`'s `io::Error`)
        // triggers a refresh + retry — that's the failure a fresh `ConnectInfo`
        // can address. Fetch errors from `get`/`refresh` propagate as-is.
        match info.open_stream().await {
            Ok(stream) => Ok(stream),
            Err(error) => {
                log::warn!(
                    "Cloud SQL connection failed, refreshing connect info and retrying once: {error}"
                );
                let info = self.connect_info.refresh(SystemTime::now(), &info).await?;
                Ok(info.open_stream().await?)
            }
        }
    }

    /// Create a dialer for `project` and `instance` using [`IpType::Public`].
    ///
    /// Resolves Application Default Credentials and generates an RSA 2048-bit
    /// keypair. Use [`Self::new_with_ip_type`] for private IP dialing or
    /// [`Self::builder`] for full configuration.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if credential resolution, API client creation, or
    /// RSA key generation fails.
    pub async fn new(
        project: impl Into<String>,
        instance: impl Into<String>,
    ) -> Result<Self, Error> {
        Self::builder(project, instance).build().await
    }

    /// Create a new Cloud SQL Auth Proxy dialer selecting [`IpType::Public`] or
    /// [`IpType::Private`].
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if credential resolution, API client creation, or
    /// RSA key generation fails.
    pub async fn new_with_ip_type(
        project: impl Into<String>,
        instance: impl Into<String>,
        ip_type: IpType,
    ) -> Result<Self, Error> {
        Self::builder(project, instance)
            .ip_type(ip_type)
            .build()
            .await
    }

    /// Create a new Cloud SQL Auth Proxy dialer authenticating with
    /// caller-supplied credentials and [`IpType::Public`].
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if API client creation or RSA key generation fails.
    pub async fn new_with_credentials(
        project: impl Into<String>,
        instance: impl Into<String>,
        credentials: Credentials,
    ) -> Result<Self, Error> {
        Self::builder(project, instance)
            .credentials(credentials)
            .build()
            .await
    }

    /// Create a new Cloud SQL Auth Proxy dialer authenticating with
    /// caller-supplied credentials and a specific [`IpType`].
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if API client creation or RSA key generation fails.
    pub async fn new_with_credentials_and_ip_type(
        project: impl Into<String>,
        instance: impl Into<String>,
        credentials: Credentials,
        ip_type: IpType,
    ) -> Result<Self, Error> {
        Self::builder(project, instance)
            .credentials(credentials)
            .ip_type(ip_type)
            .build()
            .await
    }

    /// Finish constructing a dialer around an already-built API client.
    fn with_client_and_options(
        project: impl Into<String>,
        instance: impl Into<String>,
        client: SqlConnectService,
        ip_type: IpType,
        port: u16,
    ) -> Result<Self, Error> {
        let rsa_key_pair = KeyPair::generate(RSA_KEY_SIZE).map_err(|_| Error::RsaKeyGeneration)?;

        let fetcher = ConnectInfoFetcher {
            client,
            instance: instance.into(),
            ip_type,
            port,
            project: project.into(),
            rsa_key_pair,
        };

        Ok(Self {
            connect_info: RefreshCache::new(fetcher),
        })
    }
}

/// Unix socket proxy server for a Cloud SQL instance.
///
/// Binds a Unix socket on construction, guaranteeing the socket is ready
/// to accept connections once the struct is obtained.
#[derive(Debug)]
pub struct UnixSocketServer {
    dialer: Arc<Dialer>,
    listener: UnixListener,
}

impl UnixSocketServer {
    /// Bind a Unix socket proxy for a Cloud SQL instance.
    ///
    /// The socket is bound immediately — if this returns `Ok`, the server
    /// is ready to accept connections.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if binding the Unix socket fails.
    pub fn new(dialer: Arc<Dialer>, socket_path: &Path) -> Result<Self, Error> {
        let listener = UnixListener::bind(socket_path)?;

        log::info!("Cloud SQL proxy listening on {}", socket_path.display());

        Ok(Self { dialer, listener })
    }

    /// Accept connections and proxy traffic to the Cloud SQL instance.
    ///
    /// Runs until the listener encounters an accept error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if accepting an incoming connection fails.
    pub async fn serve(&self) -> Result<(), Error> {
        self.serve_until(core::future::pending::<()>()).await
    }

    /// Accept connections and proxy traffic until `shutdown` resolves.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if accepting an incoming connection fails before
    /// `shutdown` resolves.
    pub async fn serve_until<F>(&self, shutdown: F) -> Result<(), Error>
    where
        F: Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        loop {
            let accept = tokio::select! {
                () = &mut shutdown => return Ok(()),
                res = self.listener.accept() => res,
            };

            let (mut local_stream, _addr) = accept?;
            let dialer = Arc::clone(&self.dialer);

            tokio::spawn(async move {
                match dialer.dial().await {
                    Ok(mut tls_stream) => {
                        if let Err(error) =
                            copy_bidirectional(&mut local_stream, &mut tls_stream).await
                        {
                            log::warn!("Cloud SQL proxy connection ended: {error}");
                        }
                    }
                    Err(error) => {
                        log::warn!("Cloud SQL proxy dial failed: {error}");
                    }
                }
            });
        }
    }
}

/// TCP proxy server for a Cloud SQL instance.
///
/// Binds a TCP listener on construction, guaranteeing the socket is ready
/// to accept connections once the struct is obtained.
#[derive(Debug)]
pub struct TcpServer {
    dialer: Arc<Dialer>,
    listener: TcpListener,
    local_addr: SocketAddr,
    peer_filter: PeerFilter,
}

impl TcpServer {
    /// Bind a TCP proxy for a Cloud SQL instance.
    ///
    /// The socket is bound immediately — if this returns `Ok`, the server
    /// is ready to accept connections.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if binding the TCP listener fails.
    pub async fn new(
        dialer: Arc<Dialer>,
        address: SocketAddr,
        peer_filter: PeerFilter,
    ) -> Result<Self, Error> {
        let listener = TcpListener::bind(address).await?;
        let local_addr = listener.local_addr()?;

        log::info!("Cloud SQL proxy listening on {local_addr}");

        Ok(Self {
            dialer,
            listener,
            local_addr,
            peer_filter,
        })
    }

    /// Bind a TCP proxy on `localhost` with an OS-assigned port.
    ///
    /// Accepts all incoming connections since the listener is bound to
    /// loopback and only reachable from the local machine. Use [`TcpServer::new`]
    /// if you need to filter on loopback.
    ///
    /// Use [`TcpServer::local_addr`] to discover the assigned port.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if binding the TCP listener fails.
    pub async fn new_localhost_v4(dialer: Arc<Dialer>) -> Result<Self, Error> {
        Self::new(
            dialer,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            PeerFilter::All,
        )
        .await
    }

    /// Bind a TCP proxy on IPv6 `localhost` with an OS-assigned port.
    ///
    /// Accepts all incoming connections since the listener is bound to
    /// loopback and only reachable from the local machine. Use [`TcpServer::new`]
    /// if you need to filter on loopback.
    ///
    /// Use [`TcpServer::local_addr`] to discover the assigned port.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if binding the TCP listener fails.
    pub async fn new_localhost_v6(dialer: Arc<Dialer>) -> Result<Self, Error> {
        Self::new(
            dialer,
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            PeerFilter::All,
        )
        .await
    }

    /// Return the local address this server is bound to.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Accept connections and proxy traffic to the Cloud SQL instance.
    ///
    /// Runs until the listener encounters an accept error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if accepting an incoming connection fails.
    pub async fn serve(&self) -> Result<(), Error> {
        self.serve_until(core::future::pending::<()>()).await
    }

    /// Accept connections and proxy traffic until `shutdown` resolves.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if accepting an incoming connection fails before
    /// `shutdown` resolves.
    pub async fn serve_until<F>(&self, shutdown: F) -> Result<(), Error>
    where
        F: Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        loop {
            let accept = tokio::select! {
                () = &mut shutdown => return Ok(()),
                res = self.listener.accept() => res,
            };

            let (mut local_stream, peer_addr) = accept?;

            if !self.peer_filter.is_allowed(peer_addr) {
                log::warn!("Cloud SQL proxy rejected connection from {peer_addr}");
                continue;
            }

            let dialer = Arc::clone(&self.dialer);

            tokio::spawn(async move {
                match dialer.dial().await {
                    Ok(mut tls_stream) => {
                        if let Err(error) =
                            copy_bidirectional(&mut local_stream, &mut tls_stream).await
                        {
                            log::warn!("Cloud SQL proxy connection ended: {error}");
                        }
                    }
                    Err(error) => {
                        log::warn!("Cloud SQL proxy dial failed: {error}");
                    }
                }
            });
        }
    }
}

/// Extract the requested IP address type from instance IP mappings.
fn extract_ip(ip_addresses: &[IpMapping], ip_type: IpType) -> Result<IpAddr, Error> {
    let target = match ip_type {
        IpType::Public => SqlIpAddressType::Primary,
        IpType::Private => SqlIpAddressType::Private,
    };

    for mapping in ip_addresses {
        if mapping.r#type == target {
            return mapping.ip_address.parse::<IpAddr>().map_err(|source| {
                Error::InvalidIpAddress {
                    address: mapping.ip_address.clone(),
                    source,
                }
            });
        }
    }

    match ip_type {
        IpType::Public => Err(Error::NoPrimaryIp),
        IpType::Private => Err(Error::NoPrivateIp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip_mapping(address: &str, ip_type: SqlIpAddressType) -> IpMapping {
        IpMapping::new().set_ip_address(address).set_type(ip_type)
    }

    #[test]
    fn extract_ip_selects_public_primary() {
        let mappings = [
            ip_mapping("10.0.0.5", SqlIpAddressType::Private),
            ip_mapping("34.120.1.2", SqlIpAddressType::Primary),
        ];

        let ip = extract_ip(&mappings, IpType::Public).expect("public IP should be found");
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(34, 120, 1, 2)));
    }

    #[test]
    fn extract_ip_selects_private() {
        let mappings = [
            ip_mapping("34.120.1.2", SqlIpAddressType::Primary),
            ip_mapping("10.0.0.5", SqlIpAddressType::Private),
        ];

        let ip = extract_ip(&mappings, IpType::Private).expect("private IP should be found");
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
    }

    #[test]
    fn extract_ip_returns_no_primary_ip_when_missing() {
        let mappings = [ip_mapping("10.0.0.5", SqlIpAddressType::Private)];

        let err = extract_ip(&mappings, IpType::Public).unwrap_err();
        assert!(matches!(err, Error::NoPrimaryIp));
    }

    #[test]
    fn extract_ip_returns_no_private_ip_when_missing() {
        let mappings = [ip_mapping("34.120.1.2", SqlIpAddressType::Primary)];

        let err = extract_ip(&mappings, IpType::Private).unwrap_err();
        assert!(matches!(err, Error::NoPrivateIp));
    }

    #[test]
    fn extract_ip_rejects_malformed_ip() {
        let mappings = [ip_mapping("not-an-ip", SqlIpAddressType::Private)];

        let err = extract_ip(&mappings, IpType::Private).unwrap_err();
        assert!(matches!(err, Error::InvalidIpAddress { .. }));
    }

    #[test]
    fn ip_type_default_is_public() {
        assert_eq!(IpType::default(), IpType::Public);
    }

    #[test]
    fn public_types_and_futures_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        fn assert_send_type<T: Send>() {}
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Dialer>();
        assert_send_sync::<TcpServer>();
        assert_send_sync::<UnixSocketServer>();
        assert_send_sync::<IpType>();
        assert_send_sync::<Error>();
        assert_send_type::<DialerBuilder>();

        fn _assert_dial_future_send(dialer: &Dialer) {
            let fut = dialer.dial();
            assert_send(&fut);
        }
        let _ = _assert_dial_future_send;
    }
}
