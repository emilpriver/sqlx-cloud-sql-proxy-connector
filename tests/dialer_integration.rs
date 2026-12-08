//! End-to-end integration tests for `Dialer`, `TcpServer`, and `UnixSocketServer`
//! against an in-process mock Cloud SQL Admin API and mutual-TLS 1.3 proxy.
//!
//! Runs with `cargo test --features test-util` (no Docker required).

#![cfg(feature = "test-util")]

mod common;

use core::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{AdvertisedIps, MockCloudSql};
use sqlx_cloud_sql_proxy::{Dialer, Error, IpType, TcpServer, UnixSocketServer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::oneshot;

/// Spawn a simple echo TCP server and return its bound address + shutdown guard.
async fn start_echo_server() -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo server");
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            let accept = tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut socket, _)) = accept else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    (addr, tx)
}

#[tokio::test]
async fn dialer_mtls_roundtrip_public_and_caches_connect_info() {
    let (echo_addr, _echo_guard) = start_echo_server().await;
    let mock = MockCloudSql::start(echo_addr, AdvertisedIps::Both).await;

    let dialer = Dialer::builder("test-project", "test-instance")
        .ip_type(IpType::Public)
        .credentials(MockCloudSql::credentials())
        .endpoint(&mock.api_endpoint)
        .port(mock.proxy_port)
        .build()
        .await
        .expect("build dialer");

    // First dial fetches connectSettings + generateEphemeralCert.
    let mut stream = dialer.dial().await.expect("first dial succeeds");
    stream.write_all(b"hello public").await.unwrap();
    let mut reply = [0u8; 12];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello public");

    assert_eq!(mock.connect_settings_calls.load(Ordering::Relaxed), 1);
    assert_eq!(mock.ephemeral_cert_calls.load(Ordering::Relaxed), 1);

    // Second dial reuses cached connect info without hitting the Admin API.
    let mut stream2 = dialer.dial().await.expect("second dial succeeds");
    stream2.write_all(b"cached!").await.unwrap();
    let mut reply2 = [0u8; 7];
    stream2.read_exact(&mut reply2).await.unwrap();
    assert_eq!(&reply2, b"cached!");

    assert_eq!(mock.connect_settings_calls.load(Ordering::Relaxed), 1);
    assert_eq!(mock.ephemeral_cert_calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn dialer_mtls_roundtrip_private_ip() {
    let (echo_addr, _echo_guard) = start_echo_server().await;
    let mock = MockCloudSql::start(echo_addr, AdvertisedIps::PrivateOnly).await;

    let dialer = Dialer::builder("test-project", "test-instance")
        .ip_type(IpType::Private)
        .credentials(MockCloudSql::credentials())
        .endpoint(&mock.api_endpoint)
        .port(mock.proxy_port)
        .build()
        .await
        .expect("build private-IP dialer");

    let mut stream = dialer.dial().await.expect("private IP dial succeeds");
    stream.write_all(b"hello private").await.unwrap();
    let mut reply = [0u8; 13];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello private");
}

#[tokio::test]
async fn dialer_errors_when_private_ip_requested_but_missing() {
    let (echo_addr, _echo_guard) = start_echo_server().await;
    let mock = MockCloudSql::start(echo_addr, AdvertisedIps::PublicOnly).await;

    let dialer = Dialer::builder("test-project", "test-instance")
        .ip_type(IpType::Private)
        .credentials(MockCloudSql::credentials())
        .endpoint(&mock.api_endpoint)
        .port(mock.proxy_port)
        .build()
        .await
        .expect("build dialer");

    let err = dialer.dial().await.unwrap_err();
    assert!(matches!(err, Error::NoPrivateIp));
}

#[tokio::test]
async fn dialer_errors_when_public_ip_requested_but_missing() {
    let (echo_addr, _echo_guard) = start_echo_server().await;
    let mock = MockCloudSql::start(echo_addr, AdvertisedIps::PrivateOnly).await;

    let dialer = Dialer::builder("test-project", "test-instance")
        .ip_type(IpType::Public)
        .credentials(MockCloudSql::credentials())
        .endpoint(&mock.api_endpoint)
        .port(mock.proxy_port)
        .build()
        .await
        .expect("build dialer");

    let err = dialer.dial().await.unwrap_err();
    assert!(matches!(err, Error::NoPrimaryIp));
}

#[tokio::test]
async fn tcp_server_proxies_and_shuts_down_cleanly() {
    let (echo_addr, _echo_guard) = start_echo_server().await;
    let mock = MockCloudSql::start(echo_addr, AdvertisedIps::Both).await;

    let dialer = Arc::new(
        Dialer::builder("test-project", "test-instance")
            .credentials(MockCloudSql::credentials())
            .endpoint(&mock.api_endpoint)
            .port(mock.proxy_port)
            .build()
            .await
            .expect("build dialer"),
    );

    let server = TcpServer::new_localhost_v4(dialer)
        .await
        .expect("bind local TCP server");
    let local_addr = server.local_addr();
    let (tx, rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        server
            .serve_until(async move {
                let _ = rx.await;
            })
            .await
    });

    let mut client = TcpStream::connect(local_addr).await.unwrap();
    client.write_all(b"via tcp proxy").await.unwrap();
    let mut reply = [0u8; 13];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"via tcp proxy");

    let _ = tx.send(());
    handle.await.unwrap().expect("server exited cleanly");
}

#[tokio::test]
async fn unix_socket_server_proxies_and_shuts_down_cleanly() {
    let (echo_addr, _echo_guard) = start_echo_server().await;
    let mock = MockCloudSql::start(echo_addr, AdvertisedIps::Both).await;

    let dialer = Arc::new(
        Dialer::builder("test-project", "test-instance")
            .credentials(MockCloudSql::credentials())
            .endpoint(&mock.api_endpoint)
            .port(mock.proxy_port)
            .build()
            .await
            .expect("build dialer"),
    );

    let sock_path = std::env::temp_dir().join(format!(
        "sqlx-cloud-sql-proxy-test-{}.sock",
        std::process::id()
    ));
    // Ensure any stale socket from an aborted run is cleaned up; NotFound is expected.
    if let Err(err) = std::fs::remove_file(&sock_path) {
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    let server = UnixSocketServer::new(dialer, &sock_path).expect("bind Unix socket");
    let (tx, rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        server
            .serve_until(async move {
                let _ = rx.await;
            })
            .await
    });

    let mut client = UnixStream::connect(&sock_path).await.unwrap();
    client.write_all(b"via unix proxy").await.unwrap();
    let mut reply = [0u8; 14];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"via unix proxy");

    let _ = tx.send(());
    handle.await.unwrap().expect("unix server exited cleanly");
    std::fs::remove_file(&sock_path).expect("clean up test Unix socket");
}
