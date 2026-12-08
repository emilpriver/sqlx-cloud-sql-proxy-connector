//! Full end-to-end `sqlx` integration tests against live PostgreSQL, MySQL, and
//! MariaDB containers routed through our in-process mock Cloud SQL Admin API
//! and mutual-TLS 1.3 proxy.
//!
//! Run locally with:
//! ```bash
//! docker compose up -d --wait
//! cargo test --all-features -- --ignored
//! ```

#![cfg(feature = "test-util")]

mod common;

use core::net::{Ipv4Addr, SocketAddr};

use common::{AdvertisedIps, MockCloudSql};

fn container_addr(env_var: &str, default_port: u16) -> SocketAddr {
    let port = std::env::var(env_var)
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(default_port);
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

#[cfg(feature = "postgres")]
mod postgres_e2e {
    use std::sync::Arc;

    use sqlx::Connection as _;
    use sqlx::postgres::PgPoolOptions;
    use sqlx_cloud_sql_proxy::postgres::{PgCloudSqlConfig, PgProxy};
    use sqlx_cloud_sql_proxy::{Dialer, IpType};

    use super::*;

    #[tokio::test]
    #[ignore = "requires docker compose up -d (postgres)"]
    async fn postgres_connection_string_end_to_end() {
        let pg_addr = container_addr("TEST_POSTGRES_PORT", 15432);
        let mock = MockCloudSql::start(pg_addr, AdvertisedIps::PublicOnly).await;

        let pool = PgCloudSqlConfig::from_connection_string(
            "host=test-project:pg-instance user=testuser password=testpass dbname=testdb sslmode=disable",
        )
        .expect("valid connection string")
        .ip_type(IpType::Public)
        .credentials(MockCloudSql::credentials())
        .endpoint(&mock.api_endpoint)
        .port(mock.proxy_port)
        .connect()
        .await
        .expect("connect from parsed connection string");

        let (one,): (i32,) = sqlx::query_as("SELECT 1").fetch_one(&pool).await.unwrap();
        assert_eq!(one, 1);
        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires docker compose up -d (postgres)"]
    async fn postgres_public_ip_pool_queries_and_transactions() {
        let pg_addr = container_addr("TEST_POSTGRES_PORT", 15432);
        let mock = MockCloudSql::start(pg_addr, AdvertisedIps::PublicOnly).await;

        let pool = PgCloudSqlConfig::new("test-project", "pg-instance", "testdb")
            .ip_type(IpType::Public)
            .credentials(MockCloudSql::credentials())
            .endpoint(&mock.api_endpoint)
            .port(mock.proxy_port)
            .password("testuser", "testpass")
            .connect_with(PgPoolOptions::new().max_connections(4))
            .await
            .expect("connect to Postgres through mock Cloud SQL mTLS proxy");

        let (one,): (i32,) = sqlx::query_as("SELECT 1").fetch_one(&pool).await.unwrap();
        assert_eq!(one, 1);

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("CREATE TEMP TABLE items (id INT PRIMARY KEY, name TEXT NOT NULL)")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO items (id, name) VALUES ($1, $2)")
            .bind(42)
            .bind("cloud-sql-pg")
            .execute(&mut *tx)
            .await
            .unwrap();
        let (name,): (String,) = sqlx::query_as("SELECT name FROM items WHERE id = $1")
            .bind(42)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(name, "cloud-sql-pg");
        tx.commit().await.unwrap();

        pool.close().await;
    }

    #[tokio::test]
    #[ignore = "requires docker compose up -d (postgres)"]
    async fn postgres_private_ip_and_low_level_proxy() {
        let pg_addr = container_addr("TEST_POSTGRES_PORT", 15432);
        let mock = MockCloudSql::start(pg_addr, AdvertisedIps::PrivateOnly).await;

        // 1. High-level PgCloudSqlConfig with Private IP.
        let pool = PgCloudSqlConfig::new("test-project", "pg-private", "testdb")
            .ip_type(IpType::Private)
            .credentials(MockCloudSql::credentials())
            .endpoint(&mock.api_endpoint)
            .port(mock.proxy_port)
            .password("testuser", "testpass")
            .connect()
            .await
            .expect("connect to Postgres via Private IP");

        let (version,): (String,) = sqlx::query_as("SELECT version()")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(
            version.contains("PostgreSQL"),
            "unexpected version: {version}"
        );
        pool.close().await;

        // 2. Low-level PgProxy returning raw PgConnectOptions.
        let dialer = Arc::new(
            Dialer::builder("test-project", "pg-private")
                .ip_type(IpType::Private)
                .credentials(MockCloudSql::credentials())
                .endpoint(&mock.api_endpoint)
                .port(mock.proxy_port)
                .build()
                .await
                .unwrap(),
        );
        let proxy = PgProxy::start(dialer).await.unwrap();
        let opts = proxy
            .connect_options("testdb")
            .username("testuser")
            .password("testpass");
        let mut conn = sqlx::PgConnection::connect_with(&opts).await.unwrap();
        let (val,): (i32,) = sqlx::query_as("SELECT 99")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(val, 99);
        conn.close().await.unwrap();
        proxy.close();
    }
}

#[cfg(feature = "mysql")]
mod mysql_e2e {
    use std::sync::Arc;

    use sqlx::Connection as _;
    use sqlx::mysql::MySqlPoolOptions;
    use sqlx_cloud_sql_proxy::mysql::{MySqlCloudSqlConfig, MySqlProxy};
    use sqlx_cloud_sql_proxy::{Dialer, IpType};

    use super::*;

    #[tokio::test]
    #[ignore = "requires docker compose up -d (mysql)"]
    async fn mysql_public_and_private_ip_pool_queries() {
        let mysql_addr = container_addr("TEST_MYSQL_PORT", 13306);
        let mock = MockCloudSql::start(mysql_addr, AdvertisedIps::Both).await;

        let pool = MySqlCloudSqlConfig::new("test-project", "mysql-instance", "testdb")
            .ip_type(IpType::Public)
            .credentials(MockCloudSql::credentials())
            .endpoint(&mock.api_endpoint)
            .port(mock.proxy_port)
            .password("testuser", "testpass")
            .connect_with(MySqlPoolOptions::new().max_connections(4))
            .await
            .expect("connect to MySQL through mock Cloud SQL mTLS proxy");

        let (one,): (i32,) = sqlx::query_as("SELECT 1").fetch_one(&pool).await.unwrap();
        assert_eq!(one, 1);

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("CREATE TEMPORARY TABLE items (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL)")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO items (id, name) VALUES (?, ?)")
            .bind(7)
            .bind("cloud-sql-mysql")
            .execute(&mut *tx)
            .await
            .unwrap();
        let (name,): (String,) = sqlx::query_as("SELECT name FROM items WHERE id = ?")
            .bind(7)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(name, "cloud-sql-mysql");
        tx.commit().await.unwrap();
        pool.close().await;

        // Private IP via MySqlProxy
        let dialer = Arc::new(
            Dialer::builder("test-project", "mysql-instance")
                .ip_type(IpType::Private)
                .credentials(MockCloudSql::credentials())
                .endpoint(&mock.api_endpoint)
                .port(mock.proxy_port)
                .build()
                .await
                .unwrap(),
        );
        let proxy = MySqlProxy::start(dialer).await.unwrap();
        let opts = proxy
            .connect_options("testdb")
            .username("testuser")
            .password("testpass");
        let mut conn = sqlx::MySqlConnection::connect_with(&opts).await.unwrap();
        let (ver,): (String,) = sqlx::query_as("SELECT VERSION()")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert!(!ver.is_empty());
        conn.close().await.unwrap();
        proxy.close();
    }
}

#[cfg(feature = "mariadb")]
mod mariadb_e2e {
    use sqlx_cloud_sql_proxy::IpType;
    use sqlx_cloud_sql_proxy::mariadb::{MariaDbCloudSqlConfig, MariaDbPoolOptions};

    use super::*;

    #[tokio::test]
    #[ignore = "requires docker compose up -d (mariadb)"]
    async fn mariadb_private_ip_pool_queries_and_returning() {
        let mariadb_addr = container_addr("TEST_MARIADB_PORT", 13307);
        let mock = MockCloudSql::start(mariadb_addr, AdvertisedIps::PrivateOnly).await;

        let pool = MariaDbCloudSqlConfig::new("test-project", "mariadb-instance", "testdb")
            .ip_type(IpType::Private)
            .credentials(MockCloudSql::credentials())
            .endpoint(&mock.api_endpoint)
            .port(mock.proxy_port)
            .password("testuser", "testpass")
            .connect_with(MariaDbPoolOptions::new().max_connections(4))
            .await
            .expect("connect to MariaDB through mock Cloud SQL mTLS proxy");

        let (version,): (String,) = sqlx::query_as("SELECT VERSION()")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(
            version.contains("MariaDB"),
            "expected MariaDB server version, got: {version}"
        );

        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "CREATE TEMPORARY TABLE items (id INT PRIMARY KEY, label VARCHAR(64) NOT NULL)",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        let (returned_label,): (String,) =
            sqlx::query_as("INSERT INTO items (id, label) VALUES (?, ?) RETURNING label")
                .bind(11)
                .bind("cloud-sql-mariadb")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(returned_label, "cloud-sql-mariadb");
        tx.commit().await.unwrap();

        pool.close().await;
    }
}
