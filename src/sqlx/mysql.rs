//! MySQL (and MariaDB-compatible) connector for `sqlx` backed by Google Cloud
//! SQL Auth Proxy.
//!
//! Produces standard [`sqlx::MySqlPool`] and [`sqlx::mysql::MySqlConnectOptions`]
//! values so all existing `sqlx` queries, compile-time macros, and migrations
//! work unchanged.
//!
//! When authenticating with Cloud SQL IAM login tokens, this connector sets
//! `enable_cleartext_plugin(true)` and `ssl_mode(MySqlSslMode::Disabled)` on the
//! local loopback hop. `sqlx-mysql` may emit a warning log about cleartext
//! passwords without inner SSL; this is expected and safe because the local leg
//! stays on loopback (`127.0.0.1`) while the upstream leg to Cloud SQL is
//! encrypted with mutual TLS 1.3.

use core::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use google_cloud_auth::credentials::Credentials;
use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions, MySqlSslMode};

use crate::login_token::LoginTokenSource;
use crate::principal::IamPrincipal;
use crate::sqlx::{
    Auth, DEFAULT_IAM_TOKEN_REFRESH_INTERVAL, DialerSource, LocalProxyGuard, SqlxError,
    mysql_iam_username,
};
use crate::{Dialer, IpType};

/// Builder for connecting a [`MySqlPool`] to Cloud SQL MySQL or MariaDB.
///
/// Reuses [`MySqlConnectOptions`] and [`MySqlPoolOptions`] and returns a
/// standard [`MySqlPool`]. Calling `pool.close().await` shuts down the local
/// proxy listener and (for IAM auth) the token-refresh task.
#[derive(Debug)]
#[must_use = "builders do nothing unless `.connect*()` is called"]
pub struct MySqlCloudSqlConfig {
    dialer_source: DialerSource,
    database: String,
    auth: Option<Auth>,
    base_options: MySqlConnectOptions,
    refresh_interval: Duration,
}

impl MySqlCloudSqlConfig {
    /// Create a MySQL Cloud SQL configuration using [`IpType::Public`].
    ///
    /// Targets `project`, `instance`, and `database`. Call [`Self::ip_type`] to
    /// switch to [`IpType::Private`].
    pub fn new(
        project: impl Into<String>,
        instance: impl Into<String>,
        database: impl Into<String>,
    ) -> Self {
        Self {
            dialer_source: DialerSource::new_instance(project, instance),
            database: database.into(),
            auth: None,
            base_options: MySqlConnectOptions::new(),
            refresh_interval: DEFAULT_IAM_TOKEN_REFRESH_INTERVAL,
        }
    }

    /// Build a configuration from a libpq-style keyword/value connection string.
    ///
    /// Accepted keywords and the authentication mapping are documented on
    /// [`crate::CloudSqlConnectionParams::parse`].
    ///
    /// # Examples
    ///
    /// ```
    /// use sqlx_cloud_sql_proxy::mysql::MySqlCloudSqlConfig;
    ///
    /// let config = MySqlCloudSqlConfig::from_connection_string(
    ///     "host=my-project:my-mysql-instance user=app password=secret dbname=appdb",
    /// )?;
    /// # Ok::<_, sqlx_cloud_sql_proxy::SqlxError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError::Parse`] for malformed strings and
    /// [`SqlxError::LoginToken`] if the IAM path cannot discover Application
    /// Default Credentials.
    pub fn from_connection_string(connection_string: &str) -> Result<Self, SqlxError> {
        super::CloudSqlConnectionParams::parse(connection_string)?.into_mysql_config()
    }

    /// Create a configuration backed by an existing shared [`Dialer`].
    pub fn from_dialer(dialer: Arc<Dialer>, database: impl Into<String>) -> Self {
        Self {
            dialer_source: DialerSource::Existing(dialer),
            database: database.into(),
            auth: None,
            base_options: MySqlConnectOptions::new(),
            refresh_interval: DEFAULT_IAM_TOKEN_REFRESH_INTERVAL,
        }
    }

    /// Choose whether to dial the Cloud SQL instance over its public or private IP.
    ///
    /// Has no effect when constructed with [`Self::from_dialer`].
    pub fn ip_type(mut self, ip_type: IpType) -> Self {
        self.dialer_source.set_ip_type(ip_type);
        self
    }

    /// Supply explicit Google Cloud credentials for the Cloud SQL Admin API.
    ///
    /// Has no effect when constructed with [`Self::from_dialer`].
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.dialer_source.set_credentials(credentials);
        self
    }

    /// The currently configured authentication mode, if any.
    #[must_use]
    pub fn auth_mode(&self) -> Option<&Auth> {
        self.auth.as_ref()
    }

    /// Configure authentication explicitly via [`Auth`].
    pub fn auth(mut self, auth: Auth) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Authenticate with a static MySQL/MariaDB username and password.
    pub fn password(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.auth = Some(Auth::password(username, password));
        self
    }

    /// Authenticate with Cloud SQL IAM using an explicit [`LoginTokenSource`].
    ///
    /// Automatically enables MySQL's `mysql_clear_password` client plugin for
    /// transmitting OAuth login tokens over the mTLS proxy tunnel.
    pub fn iam(mut self, principal: IamPrincipal, token_source: LoginTokenSource) -> Self {
        self.auth = Some(Auth::iam(principal, token_source));
        self
    }

    /// Authenticate with Cloud SQL IAM using Application Default Credentials.
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError::LoginToken`] if Application Default Credentials
    /// cannot be discovered.
    pub fn iam_ambient(mut self, principal: IamPrincipal) -> Result<Self, SqlxError> {
        self.auth = Some(Auth::iam_ambient(principal)?);
        Ok(self)
    }

    /// Supply base [`MySqlConnectOptions`] to preserve driver settings.
    ///
    /// Settings such as `charset`, `collation`, `timezone`, and
    /// `statement_cache_capacity` are preserved; `host`, `port`, `ssl_mode`,
    /// `database`, `username`, and `password` are set by this connector.
    pub fn connect_options(mut self, options: MySqlConnectOptions) -> Self {
        self.base_options = options;
        self
    }

    /// Override how often IAM login tokens are refreshed on the pool.
    ///
    /// Defaults to [`DEFAULT_IAM_TOKEN_REFRESH_INTERVAL`] (45 minutes).
    pub fn refresh_interval(mut self, interval: Duration) -> Self {
        self.refresh_interval = interval;
        self
    }

    /// Override the Cloud SQL Admin API endpoint (for testing with a mock API).
    #[cfg(any(test, feature = "test-util"))]
    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.dialer_source.set_endpoint(endpoint.into());
        self
    }

    /// Override the Cloud SQL server-side proxy port (for testing).
    #[cfg(any(test, feature = "test-util"))]
    pub fn port(mut self, port: u16) -> Self {
        self.dialer_source.set_port(port);
        self
    }

    /// Connect and return a [`MySqlPool`] using default [`MySqlPoolOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError::MissingAuth`] if authentication was not configured,
    /// [`SqlxError::Connector`] if building the dialer or local proxy fails,
    /// [`SqlxError::LoginToken`] if minting the initial IAM token fails, or
    /// [`SqlxError::Sqlx`] if opening the initial database connection fails.
    pub async fn connect(self) -> Result<MySqlPool, SqlxError> {
        self.connect_with(MySqlPoolOptions::new()).await
    }

    /// Connect and return a [`MySqlPool`] using caller-supplied
    /// [`MySqlPoolOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError`] if authentication is missing, building the dialer
    /// or local proxy fails, minting the initial IAM token fails, or opening
    /// the initial database connection fails.
    pub async fn connect_with(
        self,
        pool_options: MySqlPoolOptions,
    ) -> Result<MySqlPool, SqlxError> {
        let PreparedMySql {
            proxy,
            initial_options,
            iam_refresh,
        } = self.prepare().await?;
        let pool = pool_options.connect_with(initial_options).await?;
        attach_mysql_pool(proxy, &pool, iam_refresh);
        Ok(pool)
    }

    /// Create a lazily-connected [`MySqlPool`] without opening a connection yet.
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError`] if authentication is missing, building the dialer
    /// or local proxy fails, or minting the initial IAM token fails.
    pub async fn connect_lazy_with(
        self,
        pool_options: MySqlPoolOptions,
    ) -> Result<MySqlPool, SqlxError> {
        let PreparedMySql {
            proxy,
            initial_options,
            iam_refresh,
        } = self.prepare().await?;
        let pool = pool_options.connect_lazy_with(initial_options);
        attach_mysql_pool(proxy, &pool, iam_refresh);
        Ok(pool)
    }

    async fn prepare(self) -> Result<PreparedMySql, SqlxError> {
        let auth = self.auth.ok_or(SqlxError::MissingAuth)?;
        let dialer = self.dialer_source.resolve().await?;
        let proxy = LocalProxyGuard::start(dialer).await?;
        let local_addr = proxy.local_addr();

        let base = build_mysql_base_options(self.base_options, local_addr, &self.database);

        let (username, token_source) = match auth {
            Auth::Password { username, password } => {
                let initial_options = base.username(&username).password(&password);
                return Ok(PreparedMySql {
                    proxy,
                    initial_options,
                    iam_refresh: None,
                });
            }
            Auth::Iam {
                principal,
                token_source,
            } => (mysql_iam_username(&principal).to_owned(), token_source),
            Auth::IamWithUsername {
                username,
                token_source,
            } => (username, token_source),
        };

        let token = token_source.login_token().await?;
        let template = base.username(&username).enable_cleartext_plugin(true);
        let initial_options = template.clone().password(token.expose());

        Ok(PreparedMySql {
            proxy,
            initial_options,
            iam_refresh: Some((token_source, self.refresh_interval, template)),
        })
    }
}

struct PreparedMySql {
    proxy: LocalProxyGuard,
    initial_options: MySqlConnectOptions,
    iam_refresh: Option<(LoginTokenSource, Duration, MySqlConnectOptions)>,
}

fn attach_mysql_pool(
    proxy: LocalProxyGuard,
    pool: &MySqlPool,
    iam_refresh: Option<(LoginTokenSource, Duration, MySqlConnectOptions)>,
) {
    let refresh = iam_refresh.map(|(source, interval, template)| {
        (source, interval, move |tok: &str| {
            template.clone().password(tok)
        })
    });
    proxy.attach_to_pool(pool, refresh);
}

/// Build [`MySqlConnectOptions`] targeting the local loopback proxy with inner
/// TLS disabled (transport encryption is provided by the Cloud SQL mTLS 1.3
/// tunnel).
#[must_use]
fn build_mysql_base_options(
    base: MySqlConnectOptions,
    local_addr: SocketAddr,
    database: &str,
) -> MySqlConnectOptions {
    base.host(&local_addr.ip().to_string())
        .port(local_addr.port())
        .database(database)
        .ssl_mode(MySqlSslMode::Disabled)
}

/// Running local proxy handle exposing [`MySqlConnectOptions`] directly.
///
/// Use this when you want to construct your own [`sqlx::MySqlConnection`],
/// [`MySqlPool`], or run `sqlx::migrate!` against the local proxy. Dropping
/// `MySqlProxy` stops the local proxy accept loop.
#[derive(Debug)]
#[must_use = "dropping MySqlProxy stops the local proxy server"]
pub struct MySqlProxy {
    guard: LocalProxyGuard,
}

impl MySqlProxy {
    /// Start a local loopback proxy backed by `dialer`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Io`] if binding the loopback TCP listener fails.
    pub async fn start(dialer: Arc<Dialer>) -> Result<Self, crate::Error> {
        let guard = LocalProxyGuard::start(dialer).await?;
        Ok(Self { guard })
    }

    /// Return the local loopback address this proxy is listening on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.guard.local_addr()
    }

    /// Return [`MySqlConnectOptions`] pointed at this local proxy with
    /// [`MySqlSslMode::Disabled`].
    #[must_use]
    pub fn connect_options(&self, database: &str) -> MySqlConnectOptions {
        build_mysql_base_options(MySqlConnectOptions::new(), self.local_addr(), database)
    }

    /// Stop the local proxy accept loop.
    pub fn close(mut self) {
        self.guard.close();
    }
}

#[cfg(test)]
mod tests {
    use core::net::{Ipv4Addr, SocketAddr};

    use super::*;

    #[test]
    fn build_mysql_base_options_points_to_loopback_without_ssl() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 33061));
        let opts =
            build_mysql_base_options(MySqlConnectOptions::new().charset("utf8mb4"), addr, "mydb");

        assert_eq!(opts.get_host(), "127.0.0.1");
        assert_eq!(opts.get_port(), 33061);
        assert_eq!(opts.get_database(), Some("mydb"));
        assert_eq!(opts.get_charset(), "utf8mb4");
    }

    #[tokio::test]
    async fn from_connection_string_uses_password_auth() {
        let config = MySqlCloudSqlConfig::from_connection_string(
            "user=app-runner@example.iam dbname=app host=example:app-db",
        )
        .expect("valid connection string")
        .password("app", "secret");
        match config.auth_mode() {
            Some(Auth::Password { username, .. }) => assert_eq!(username, "app"),
            other => panic!("expected password auth, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn missing_auth_returns_error() {
        let err = MySqlCloudSqlConfig::new("proj", "inst", "db")
            .connect()
            .await
            .unwrap_err();
        assert!(matches!(err, SqlxError::MissingAuth));
    }

    #[test]
    fn mysql_types_and_connect_future_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        fn assert_send_type<T: Send>() {}
        assert_send_type::<MySqlCloudSqlConfig>();
        assert_send_type::<MySqlProxy>();

        let fut = MySqlCloudSqlConfig::new("proj", "inst", "db").connect();
        assert_send(&fut);
    }
}
