# sqlx-cloud-sql-proxy

Cloud SQL Auth Proxy connector for Rust with first-class `sqlx` support for
PostgreSQL, MySQL, and MariaDB.

Seeded from [`mbj/mrs`'s `cloud-sql-connector`](https://github.com/mbj/mrs/tree/main/cloud-sql-connector)
(v0.8.1, MIT License, Copyright (c) 2025 Markus Schirp), extended with public
and private IP selection (`IpType::Public` / `IpType::Private`) and `sqlx` pool
integration that returns standard `sqlx::PgPool` and `sqlx::MySqlPool` values.

## Features

- `postgres` — `sqlx` PostgreSQL connector returning standard `sqlx::PgPool` and `PgConnectOptions`.
- `mysql` — `sqlx` MySQL connector returning standard `sqlx::MySqlPool` and `MySqlConnectOptions`.
- `mariadb` — alias for `mysql` with MariaDB-named re-exports (`sqlx` uses its MySQL driver for both MySQL and MariaDB).

## Usage

### PostgreSQL with `sqlx` (Public or Private IP + IAM auth)

```rust,no_run
# #[cfg(feature = "postgres")]
# async fn run() -> Result<(), Box<dyn std::error::Error>> {
use sqlx_cloud_sql_proxy::{IpType, postgres::PgCloudSqlConfig, principal::IamPrincipal};

let principal: IamPrincipal = "app-sa@my-project.iam.gserviceaccount.com".parse()?;

let pool = PgCloudSqlConfig::new("my-project", "my-pg-instance", "mydb")
    .ip_type(IpType::Private)
    .iam_ambient(principal)?
    .connect()
    .await?;

let (one,): (i32,) = sqlx::query_as("SELECT 1").fetch_one(&pool).await?;
assert_eq!(one, 1);

// Shuts down both the local loopback proxy and the IAM token refresh task.
pool.close().await;
# Ok(())
# }
```

### Connection string parsing (libpq-style keyword/value)

```rust,no_run
# #[cfg(feature = "postgres")]
# async fn run() -> Result<(), Box<dyn std::error::Error>> {
use sqlx_cloud_sql_proxy::postgres::PgCloudSqlConfig;

let config = PgCloudSqlConfig::from_connection_string(
    "host=my-project:my-pg-instance user=app password=secret dbname=appdb sslmode=disable",
)?;
let pool = config.connect().await?;
# pool.close().await;
# Ok(())
# }
```

`host` accepts `project:instance` or `project:region:instance` (the region is
ignored — the Admin API addresses instances by project and instance). `user`
plus `password` authenticates with the static password; a `user` that is an
IAM email (for example `sa-name@my-project.iam.gserviceaccount.com`) without a
`password` authenticates with Cloud SQL IAM using Application Default
Credentials. `sslmode` is accepted and ignored: TLS is provided by the Cloud
SQL mTLS 1.3 tunnel, so the local loopback hop is always opened without SSL.

The same keyword/value format works for MySQL and MariaDB:

```rust,no_run
# #[cfg(feature = "mysql")]
# async fn run() -> Result<(), Box<dyn std::error::Error>> {
use sqlx_cloud_sql_proxy::mysql::MySqlCloudSqlConfig;

let config = MySqlCloudSqlConfig::from_connection_string(
    "host=my-project:my-mysql-instance user=app password=secret dbname=appdb",
)?;
let pool = config.connect().await?;
# pool.close().await;
# Ok(())
# }
```

### MySQL / MariaDB with `sqlx`

```rust,no_run
# #[cfg(feature = "mysql")]
# async fn run() -> Result<(), Box<dyn std::error::Error>> {
use sqlx_cloud_sql_proxy::{IpType, mysql::MySqlCloudSqlConfig};

let pool = MySqlCloudSqlConfig::new("my-project", "my-mysql-instance", "mydb")
    .ip_type(IpType::Public)
    .password("app-user", "secret")
    .connect()
    .await?;

let (one,): (i32,) = sqlx::query_as("SELECT 1").fetch_one(&pool).await?;
assert_eq!(one, 1);

pool.close().await;
# Ok(())
# }
```

### Direct TLS connection via `Dialer`

```rust,no_run
use std::sync::Arc;
use sqlx_cloud_sql_proxy::{Dialer, IpType};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dialer = Arc::new(
        Dialer::new_with_ip_type("my-project", "my-instance", IpType::Private).await?,
    );
    let _stream = dialer.dial().await?;
    Ok(())
}
```

### Unix socket proxy

```rust,no_run
use std::path::Path;
use std::sync::Arc;
use sqlx_cloud_sql_proxy::{Dialer, UnixSocketServer};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dialer = Arc::new(Dialer::new("my-project", "my-instance").await?);
    let server = UnixSocketServer::new(dialer, Path::new("/tmp/cloud-sql.sock"))?;
    server.serve().await?;
    Ok(())
}
```

### IAM database authentication building blocks

[`login_token::LoginTokenSource`] mints short-lived OAuth login tokens, and
[`principal::IamPrincipal`] parses service account and human user emails:

```rust
use sqlx_cloud_sql_proxy::principal::IamPrincipal;

let principal: IamPrincipal =
    "sa-name@project-id.iam.gserviceaccount.com".parse()?;
let IamPrincipal::ServiceAccount(email) = &principal else {
    unreachable!()
};
assert_eq!(email.without_domain_suffix(), "sa-name@project-id.iam");
assert_eq!(email.id(), "sa-name");
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Examples

Standalone example crates (matching the `examples/<name>` layout) live under
`examples/`:

- `examples/postgres`
- `examples/mysql`
- `examples/mariadb`

## Local integration testing

Start PostgreSQL, MySQL, and MariaDB containers via Docker Compose and run the
end-to-end integration tests (which run an in-process mock Cloud SQL Admin API
and mTLS 1.3 proxy forwarding to the real containers):

```bash
docker compose up -d --wait
cargo test --all-features -- --ignored
docker compose down -v
```

## License

MIT — see [LICENSE.txt](LICENSE.txt). Original `cloud-sql-connector`
implementation Copyright (c) 2025 Markus Schirp.
