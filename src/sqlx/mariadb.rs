//! MariaDB-compatible connector aliases for `sqlx`.
//!
//! `sqlx` supports both MySQL and MariaDB through its shared `mysql` driver
//! (`sqlx::MySqlPool`, `sqlx::mysql::MySqlConnectOptions`). This module exposes
//! MariaDB-named aliases backed by [`crate::mysql`] for ergonomic discovery.
//!
//! > **Note:** Google Cloud SQL natively offers managed PostgreSQL, MySQL, and
//! > SQL Server instances (not managed MariaDB). These aliases work seamlessly
//! > against MariaDB servers behind a Cloud SQL-compatible mTLS proxy (such as
//! > local test harnesses) as well as MySQL-protocol Cloud SQL instances.

pub use crate::sqlx::mysql::{
    MySqlCloudSqlConfig as MariaDbCloudSqlConfig, MySqlProxy as MariaDbProxy,
};
pub use sqlx::mysql::{
    MySqlConnectOptions as MariaDbConnectOptions, MySqlConnection as MariaDbConnection,
    MySqlPool as MariaDbPool, MySqlPoolOptions as MariaDbPoolOptions,
};
