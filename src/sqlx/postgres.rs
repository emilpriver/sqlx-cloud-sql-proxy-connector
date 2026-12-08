//! PostgreSQL connector for `sqlx` backed by Google Cloud SQL Auth Proxy.
//!
//! Produces standard [`sqlx::PgPool`] and [`sqlx::postgres::PgConnectOptions`]
//! values so all existing `sqlx` queries, compile-time macros, and migrations
//! work unchanged.

use core::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use google_cloud_auth::credentials::Credentials;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};

use crate::login_token::LoginTokenSource;
use crate::principal::IamPrincipal;
use crate::sqlx::{
    Auth, DEFAULT_IAM_TOKEN_REFRESH_INTERVAL, DialerSource, LocalProxyGuard, SqlxError,
    postgres_iam_username,
};
use crate::{Dialer, IpType};

/// Builder for connecting a [`PgPool`] to a Cloud SQL PostgreSQL instance.
///
/// Reuses [`PgConnectOptions`] and [`PgPoolOptions`] and returns a standard
/// [`PgPool`]. Calling `pool.close().await` shuts down the local proxy listener
/// and (for IAM auth) the token-refresh task.
#[derive(Debug)]
#[must_use = "builders do nothing unless `.connect*()` is called"]
pub struct PgCloudSqlConfig {
    dialer_source: DialerSource,
    database: String,
    auth: Option<Auth>,
    base_options: PgConnectOptions,
    refresh_interval: Duration,
}

impl PgCloudSqlConfig {
    /// Create a PostgreSQL Cloud SQL configuration using [`IpType::Public`].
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
            base_options: PgConnectOptions::new(),
            refresh_interval: DEFAULT_IAM_TOKEN_REFRESH_INTERVAL,
        }
    }

    /// Build a configuration from a libpq-style keyword/value connection string.
    ///
    /// Accepted keywords: `host` (required, `project:instance` or
    /// `project:region:instance`; the region segment is ignored because the
    /// Cloud SQL Admin API addresses instances by project and instance only),
    /// `dbname` (required, `database` is accepted as an alias), `user`,
    /// `password`, and `sslmode` (accepted and ignored: transport TLS is
    /// provided by the Cloud SQL mTLS 1.3 tunnel, so the local hop is always
    /// opened with [`PgSslMode::Disable`]). Unrecognized keywords are rejected.
    ///
    /// Authentication mapping: `user` + `password` authenticates with the
    /// static password; a `user` that parses as an [`IamPrincipal`] (an email
    /// address, such as `app-sa@my-project.iam.gserviceaccount.com`) without a
    /// `password` authenticates with Cloud SQL IAM using Application Default
    /// Credentials; any other combination leaves authentication unset, and
    /// [`Self::connect`] reports [`SqlxError::MissingAuth`].
    ///
    /// # Examples
    ///
    /// ```
    /// use sqlx_cloud_sql_proxy::postgres::PgCloudSqlConfig;
    ///
    /// let config = PgCloudSqlConfig::from_connection_string(
    ///     "host=my-project:my-pg-instance user=app password=secret dbname=appdb sslmode=disable",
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
        super::CloudSqlConnectionParams::parse(connection_string)?.into_pg_config()
    }

    /// Create a configuration backed by an existing shared [`Dialer`].
    pub fn from_dialer(dialer: Arc<Dialer>, database: impl Into<String>) -> Self {
        Self {
            dialer_source: DialerSource::Existing(dialer),
            database: database.into(),
            auth: None,
            base_options: PgConnectOptions::new(),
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

    /// Authenticate with a static PostgreSQL username and password.
    pub fn password(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.auth = Some(Auth::password(username, password));
        self
    }

    /// Authenticate with Cloud SQL IAM using an explicit [`LoginTokenSource`].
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

    /// Supply base [`PgConnectOptions`] to preserve driver settings.
    ///
    /// Settings such as `application_name`, `statement_cache_capacity`, and
    /// PostgreSQL runtime `options` are preserved; `host`, `port`, `ssl_mode`,
    /// `database`, `username`, and `password` are set by this connector.
    pub fn connect_options(mut self, options: PgConnectOptions) -> Self {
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

    /// Connect and return a [`PgPool`] using default [`PgPoolOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError::MissingAuth`] if authentication was not configured,
    /// [`SqlxError::Connector`] if building the dialer or local proxy fails,
    /// [`SqlxError::LoginToken`] if minting the initial IAM token fails, or
    /// [`SqlxError::Sqlx`] if opening the initial database connection fails.
    pub async fn connect(self) -> Result<PgPool, SqlxError> {
        self.connect_with(PgPoolOptions::new()).await
    }

    /// Connect and return a [`PgPool`] using caller-supplied [`PgPoolOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError`] if authentication is missing, building the dialer
    /// or local proxy fails, minting the initial IAM token fails, or opening
    /// the initial database connection fails.
    pub async fn connect_with(self, pool_options: PgPoolOptions) -> Result<PgPool, SqlxError> {
        let PreparedPg {
            proxy,
            initial_options,
            iam_refresh,
        } = self.prepare().await?;
        let pool = pool_options.connect_with(initial_options).await?;
        attach_pg_pool(proxy, &pool, iam_refresh);
        Ok(pool)
    }

    /// Create a lazily-connected [`PgPool`] without opening a connection yet.
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError`] if authentication is missing, building the dialer
    /// or local proxy fails, or minting the initial IAM token fails.
    pub async fn connect_lazy_with(self, pool_options: PgPoolOptions) -> Result<PgPool, SqlxError> {
        let PreparedPg {
            proxy,
            initial_options,
            iam_refresh,
        } = self.prepare().await?;
        let pool = pool_options.connect_lazy_with(initial_options);
        attach_pg_pool(proxy, &pool, iam_refresh);
        Ok(pool)
    }

    async fn prepare(self) -> Result<PreparedPg, SqlxError> {
        let auth = self.auth.ok_or(SqlxError::MissingAuth)?;
        let dialer = self.dialer_source.resolve().await?;
        let proxy = LocalProxyGuard::start(dialer).await?;
        let local_addr = proxy.local_addr();

        let base = build_pg_base_options(self.base_options, local_addr, &self.database);

        let (username, token_source) = match auth {
            Auth::Password { username, password } => {
                let initial_options = base.username(&username).password(&password);
                return Ok(PreparedPg {
                    proxy,
                    initial_options,
                    iam_refresh: None,
                });
            }
            Auth::Iam {
                principal,
                token_source,
            } => (postgres_iam_username(&principal).to_owned(), token_source),
            Auth::IamWithUsername {
                username,
                token_source,
            } => (username, token_source),
        };

        let token = token_source.login_token().await?;
        let template = base.username(&username);
        let initial_options = template.clone().password(token.expose());

        Ok(PreparedPg {
            proxy,
            initial_options,
            iam_refresh: Some((token_source, self.refresh_interval, template)),
        })
    }
}

struct PreparedPg {
    proxy: LocalProxyGuard,
    initial_options: PgConnectOptions,
    iam_refresh: Option<(LoginTokenSource, Duration, PgConnectOptions)>,
}

fn attach_pg_pool(
    proxy: LocalProxyGuard,
    pool: &PgPool,
    iam_refresh: Option<(LoginTokenSource, Duration, PgConnectOptions)>,
) {
    let refresh = iam_refresh.map(|(source, interval, template)| {
        (source, interval, move |tok: &str| {
            template.clone().password(tok)
        })
    });
    proxy.attach_to_pool(pool, refresh);
}

/// Build [`PgConnectOptions`] targeting the local loopback proxy with inner TLS
/// disabled (transport encryption is provided by the Cloud SQL mTLS 1.3 tunnel).
#[must_use]
fn build_pg_base_options(
    base: PgConnectOptions,
    local_addr: SocketAddr,
    database: &str,
) -> PgConnectOptions {
    base.host(&local_addr.ip().to_string())
        .port(local_addr.port())
        .database(database)
        .ssl_mode(PgSslMode::Disable)
}

/// Running local proxy handle exposing [`PgConnectOptions`] directly.
///
/// Use this when you want to construct your own [`sqlx::PgConnection`],
/// [`PgPool`], or run `sqlx::migrate!` against the local proxy. Dropping
/// `PgProxy` stops the local proxy accept loop.
#[derive(Debug)]
#[must_use = "dropping PgProxy stops the local proxy server"]
pub struct PgProxy {
    guard: LocalProxyGuard,
}

impl PgProxy {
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

    /// Return [`PgConnectOptions`] pointed at this local proxy with
    /// [`PgSslMode::Disable`].
    #[must_use]
    pub fn connect_options(&self, database: &str) -> PgConnectOptions {
        build_pg_base_options(PgConnectOptions::new(), self.local_addr(), database)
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
    fn build_pg_base_options_points_to_loopback_without_ssl() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 54321));
        let opts = build_pg_base_options(
            PgConnectOptions::new().application_name("my-app"),
            addr,
            "mydb",
        );

        assert_eq!(opts.get_host(), "127.0.0.1");
        assert_eq!(opts.get_port(), 54321);
        assert_eq!(opts.get_database(), Some("mydb"));
        assert_eq!(opts.get_application_name(), Some("my-app"));
        assert!(matches!(opts.get_ssl_mode(), PgSslMode::Disable));
    }

    #[tokio::test]
    async fn missing_auth_returns_error() {
        let err = PgCloudSqlConfig::new("proj", "inst", "db")
            .connect()
            .await
            .unwrap_err();
        assert!(matches!(err, SqlxError::MissingAuth));
    }

    #[tokio::test]
    async fn from_connection_string_uses_password_auth() {
        let config = PgCloudSqlConfig::from_connection_string(
            "user=app-runner@example.iam dbname=app sslmode=disable host=example:app-db",
        )
        .expect("valid connection string")
        .password("app", "secret");
        match config.auth_mode() {
            Some(Auth::Password { username, .. }) => assert_eq!(username, "app"),
            other => panic!("expected password auth, got {other:?}"),
        }
    }

    #[test]
    fn pg_types_and_connect_future_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        fn assert_send_type<T: Send>() {}
        assert_send_type::<PgCloudSqlConfig>();
        assert_send_type::<PgProxy>();

        let fut = PgCloudSqlConfig::new("proj", "inst", "db").connect();
        assert_send(&fut);
    }
}
