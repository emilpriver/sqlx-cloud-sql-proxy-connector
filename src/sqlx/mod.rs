//! First-class `sqlx` integration for Google Cloud SQL (PostgreSQL, MySQL, and MariaDB).
//!
//! Because `sqlx` drivers open TCP or Unix domain sockets directly without a
//! custom stream hook, this module runs an ephemeral loopback [`TcpServer`]
//! (`127.0.0.1:0`) backed by [`Dialer`] and returns standard [`sqlx::PgPool`]
//! and [`sqlx::MySqlPool`] instances so all existing `sqlx` queries, macros,
//! transactions, and migrations work without wrappers.
//!
//! Calling `pool.close().await` automatically shuts down the local proxy task
//! and, when using IAM authentication, the background token-refresh task.

#[cfg(feature = "mariadb")]
#[cfg_attr(docsrs, doc(cfg(feature = "mariadb")))]
pub mod mariadb;
#[cfg(feature = "mysql")]
#[cfg_attr(docsrs, doc(cfg(feature = "mysql")))]
pub mod mysql;
#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
pub mod postgres;

use core::fmt;
use core::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use google_cloud_auth::credentials::Credentials;
use tokio::sync::oneshot;

use crate::login_token::LoginTokenSource;
use crate::principal::IamPrincipal;
use crate::{Dialer, IpType, TcpServer};

/// Parsed fields of a Cloud SQL keyword/value connection string shared by the
/// PostgreSQL and MySQL connectors.
///
/// Convert into a runnable engine config with [`Self::into_pg_config`] or
/// [`Self::into_mysql_config`], or through
/// [`crate::postgres::PgCloudSqlConfig::from_connection_string`] /
/// [`crate::mysql::MySqlCloudSqlConfig::from_connection_string`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudSqlConnectionParams {
    /// Cloud SQL project ID.
    pub project: String,
    /// Cloud SQL instance ID.
    pub instance: String,
    /// Database name.
    pub database: String,
    /// Database username, when the string carried one.
    pub user: Option<String>,
    /// Database password, when the string carried one.
    pub password: Option<String>,
}

impl CloudSqlConnectionParams {
    /// Parse a libpq-style keyword/value connection string.
    ///
    /// Accepted keywords: `host` (required, `project:instance` or
    /// `project:region:instance`; the region segment is ignored because the
    /// Cloud SQL Admin API addresses instances by project and instance only),
    /// `dbname` (required, `database` is accepted as an alias), `user`,
    /// `password`, and `sslmode` (accepted and ignored: transport TLS is
    /// provided by the Cloud SQL mTLS 1.3 tunnel, so the local hop is always
    /// opened without SSL). Unrecognized keywords are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError::Parse`] if a token is not `key=value`, a required
    /// keyword (`host`, `dbname`) is missing, `host` is not a valid
    /// `project:instance` (optionally `project:region:instance`) connection
    /// name, or an unknown keyword is present.
    pub fn parse(connection_string: &str) -> Result<Self, SqlxError> {
        let pairs = split_connection_pairs(connection_string)?;
        let mut project: Option<String> = None;
        let mut instance: Option<String> = None;
        let mut database: Option<String> = None;
        let mut user: Option<String> = None;
        let mut password: Option<String> = None;

        for (key, value) in pairs {
            match key.as_str() {
                "host" => {
                    let segments: Vec<&str> = value.split(':').collect();
                    match segments.as_slice() {
                        [project_id, instance_id] => {
                            project = Some((*project_id).to_owned());
                            instance = Some((*instance_id).to_owned());
                        }
                        [project_id, _region, instance_id] => {
                            project = Some((*project_id).to_owned());
                            instance = Some((*instance_id).to_owned());
                        }
                        _ => {
                            return Err(SqlxError::Parse(format!(
                                "host must be project:instance or project:region:instance, got `{value}`"
                            )));
                        }
                    }
                }
                "dbname" | "database" => database = Some(value),
                "user" => user = Some(value),
                "password" => password = Some(value),
                "sslmode" => {}
                other => {
                    return Err(SqlxError::Parse(format!(
                        "unrecognized connection string keyword `{other}`"
                    )));
                }
            }
        }

        let missing = |name: &str| {
            SqlxError::Parse(format!(
                "missing required `{name}` keyword in connection string"
            ))
        };
        Ok(Self {
            project: project.ok_or_else(|| missing("host"))?,
            instance: instance.ok_or_else(|| missing("host"))?,
            database: database.ok_or_else(|| missing("dbname"))?,
            user,
            password,
        })
    }

    /// Convert the parsed fields into a runnable PostgreSQL
    /// [`crate::postgres::PgCloudSqlConfig`].
    ///
    /// `user` + `password` maps to static password authentication; a `user`
    /// without a `password` that parses as an [`IamPrincipal`] maps to Cloud
    /// SQL IAM authentication with Application Default Credentials; any other
    /// combination leaves authentication unset and `connect` on the returned
    /// config reports [`SqlxError::MissingAuth`].
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError::LoginToken`] if the IAM path cannot discover
    /// Application Default Credentials.
    #[cfg(feature = "postgres")]
    pub fn into_pg_config(self) -> Result<crate::postgres::PgCloudSqlConfig, SqlxError> {
        let config =
            crate::postgres::PgCloudSqlConfig::new(self.project, self.instance, self.database);
        apply_auth_to_config(
            self.user,
            self.password,
            config,
            |config, user, password| config.password(user, password),
            |config, principal| config.iam_ambient(principal),
        )
    }

    /// Convert the parsed fields into a runnable MySQL
    /// [`crate::mysql::MySqlCloudSqlConfig`].
    ///
    /// Authentication mapping is identical to [`Self::into_pg_config`]; IAM
    /// database usernames are derived per engine from the [`IamPrincipal`].
    ///
    /// # Errors
    ///
    /// Returns [`SqlxError::LoginToken`] if the IAM path cannot discover
    /// Application Default Credentials.
    #[cfg(any(feature = "mysql", feature = "mariadb"))]
    pub fn into_mysql_config(self) -> Result<crate::mysql::MySqlCloudSqlConfig, SqlxError> {
        let config =
            crate::mysql::MySqlCloudSqlConfig::new(self.project, self.instance, self.database);
        apply_auth_to_config(
            self.user,
            self.password,
            config,
            |config, user, password| config.password(user, password),
            |config, principal| config.iam_ambient(principal),
        )
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "mariadb"))]
fn apply_auth_to_config<C>(
    user: Option<String>,
    password: Option<String>,
    mut config: C,
    with_password: impl FnOnce(C, String, String) -> C,
    with_iam: impl FnOnce(C, IamPrincipal) -> Result<C, SqlxError>,
) -> Result<C, SqlxError> {
    if let (Some(user), Some(password)) = (&user, &password) {
        config = with_password(config, user.clone(), password.clone());
        return Ok(config);
    }
    if let Some(principal) = user
        .as_deref()
        .and_then(|user| user.parse::<IamPrincipal>().ok())
    {
        return with_iam(config, principal);
    }
    Ok(config)
}

impl FromStr for CloudSqlConnectionParams {
    type Err = SqlxError;

    fn from_str(connection_string: &str) -> Result<Self, Self::Err> {
        Self::parse(connection_string)
    }
}

impl fmt::Display for CloudSqlConnectionParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "host={}:{} dbname={}",
            self.project, self.instance, self.database
        )?;
        if let Some(user) = &self.user {
            write!(f, " user={user}")?;
        }
        if self.password.is_some() {
            write!(f, " password=<redacted>")?;
        }
        Ok(())
    }
}

/// Split a libpq-style keyword/value string into `(key, value)` pairs.
///
/// Values may be wrapped in single quotes; a backslash escapes the next
/// character inside and outside quotes.
fn split_connection_pairs(connection_string: &str) -> Result<Vec<(String, String)>, SqlxError> {
    let mut pairs = Vec::new();
    let mut rest = connection_string.trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else {
            return Err(SqlxError::Parse(format!(
                "expected `key=value` near `{rest}`"
            )));
        };
        let key = rest[..eq].trim_end();
        if key.is_empty() || key.chars().any(char::is_whitespace) {
            return Err(SqlxError::Parse(format!(
                "invalid key `{key}` (keys must not be empty or contain whitespace)"
            )));
        }
        rest = rest[eq + 1..].trim_start();
        let (value, remainder) = read_value(rest)?;
        pairs.push((key.to_owned(), value));
        rest = remainder.trim_start();
    }
    Ok(pairs)
}

fn read_value(rest: &str) -> Result<(String, &str), SqlxError> {
    if let Some(quoted) = rest.strip_prefix('\'') {
        let mut value = String::new();
        let mut chars = quoted.char_indices();
        while let Some((index, ch)) = chars.next() {
            match ch {
                '\\' => {
                    if let Some((_, escaped)) = chars.next() {
                        value.push(escaped);
                    } else {
                        return Err(SqlxError::Parse(
                            "unterminated escape in quoted connection string value".to_owned(),
                        ));
                    }
                }
                '\'' => return Ok((value, &quoted[index + 1..])),
                _ => value.push(ch),
            }
        }
        Err(SqlxError::Parse(
            "unterminated quoted connection string value".to_owned(),
        ))
    } else {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        Ok((rest[..end].to_owned(), &rest[end..]))
    }
}

/// Default interval between IAM login-token refreshes for `sqlx` pools.
///
/// Each refresh re-reads the token from the credentials' in-memory cache, which
/// renews it in the background a few minutes before expiry and retries
/// transient failures on its own. Polling that cache every minute keeps the
/// pool's password at most a minute behind it, so a token is never used past
/// its expiry even when the cached token was already partly aged when read.
pub const DEFAULT_IAM_TOKEN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Delay before retrying after a failed IAM login-token refresh.
const IAM_TOKEN_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Errors returned by the `sqlx` Cloud SQL connector helpers.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SqlxError {
    /// Core Cloud SQL connector error (dialing, certificates, Admin API, or proxy binding).
    #[error(transparent)]
    Connector(#[from] crate::Error),
    /// Failed to mint or initialize an IAM login token.
    #[error(transparent)]
    LoginToken(#[from] crate::login_token::Error),
    /// Underlying `sqlx` connection or pool error.
    #[error(transparent)]
    Sqlx(#[from] ::sqlx::Error),
    /// Neither static password nor IAM authentication was configured.
    #[error("authentication must be configured with password or IAM credentials")]
    MissingAuth,
    /// Malformed connection string passed to a parser.
    #[error("invalid connection string: {0}")]
    Parse(String),
}

/// Database authentication mode for a `sqlx` Cloud SQL connection.
#[derive(Clone)]
#[non_exhaustive]
pub enum Auth {
    /// Static database username and password.
    Password {
        /// Database username.
        username: String,
        /// Database password (redacted from [`fmt::Debug`]).
        password: String,
    },
    /// Cloud SQL IAM database authentication using an [`IamPrincipal`].
    ///
    /// The database username is automatically derived for the target engine:
    /// - PostgreSQL: `sa@project.iam` for service accounts, full email for users.
    /// - MySQL: `sa` (account id) for service accounts, local part for users.
    Iam {
        /// IAM principal (service account or human user email).
        principal: IamPrincipal,
        /// Self-refreshing source of short-lived OAuth login tokens.
        token_source: LoginTokenSource,
    },
    /// Cloud SQL IAM database authentication with an explicit database username.
    ///
    /// Useful when the database username differs from the default derivation
    /// (for example, IAM group authentication or custom role naming).
    IamWithUsername {
        /// Explicit database username.
        username: String,
        /// Self-refreshing source of short-lived OAuth login tokens.
        token_source: LoginTokenSource,
    },
}

impl Auth {
    /// Authenticate with a static database username and password.
    #[must_use]
    pub fn password(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::Password {
            username: username.into(),
            password: password.into(),
        }
    }

    /// Authenticate with Cloud SQL IAM using an explicit [`LoginTokenSource`].
    #[must_use]
    pub fn iam(principal: IamPrincipal, token_source: LoginTokenSource) -> Self {
        Self::Iam {
            principal,
            token_source,
        }
    }

    /// Authenticate with Cloud SQL IAM using Application Default Credentials.
    ///
    /// # Errors
    ///
    /// Returns [`crate::login_token::Error`] if Application Default Credentials
    /// cannot be discovered.
    pub fn iam_ambient(principal: IamPrincipal) -> Result<Self, crate::login_token::Error> {
        let token_source = LoginTokenSource::new()?;
        Ok(Self::Iam {
            principal,
            token_source,
        })
    }

    /// Authenticate with Cloud SQL IAM using an explicit database username and
    /// [`LoginTokenSource`].
    #[must_use]
    pub fn iam_with_username(username: impl Into<String>, token_source: LoginTokenSource) -> Self {
        Self::IamWithUsername {
            username: username.into(),
            token_source,
        }
    }
}

impl fmt::Debug for Auth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password { username, .. } => formatter
                .debug_struct("Password")
                .field("username", username)
                .field("password", &"***")
                .finish(),
            Self::Iam {
                principal,
                token_source,
            } => formatter
                .debug_struct("Iam")
                .field("principal", principal)
                .field("token_source", token_source)
                .finish(),
            Self::IamWithUsername {
                username,
                token_source,
            } => formatter
                .debug_struct("IamWithUsername")
                .field("username", username)
                .field("token_source", token_source)
                .finish(),
        }
    }
}

/// How to obtain the [`Dialer`] backing a `sqlx` connection.
#[derive(Debug)]
pub(crate) enum DialerSource {
    /// Reuse a caller-supplied [`Dialer`].
    Existing(Arc<Dialer>),
    /// Build a new [`Dialer`] from project/instance settings.
    Build {
        project: String,
        instance: String,
        ip_type: IpType,
        credentials: Option<Credentials>,
        #[cfg(any(test, feature = "test-util"))]
        endpoint: Option<String>,
        #[cfg(any(test, feature = "test-util"))]
        port: Option<u16>,
    },
}

impl DialerSource {
    pub(crate) fn new_instance(project: impl Into<String>, instance: impl Into<String>) -> Self {
        Self::Build {
            project: project.into(),
            instance: instance.into(),
            ip_type: IpType::Public,
            credentials: None,
            #[cfg(any(test, feature = "test-util"))]
            endpoint: None,
            #[cfg(any(test, feature = "test-util"))]
            port: None,
        }
    }

    pub(crate) fn set_ip_type(&mut self, new_ip_type: IpType) {
        if let Self::Build { ip_type, .. } = self {
            *ip_type = new_ip_type;
        }
    }

    pub(crate) fn set_credentials(&mut self, new_credentials: Credentials) {
        if let Self::Build { credentials, .. } = self {
            *credentials = Some(new_credentials);
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn set_endpoint(&mut self, new_endpoint: String) {
        if let Self::Build { endpoint, .. } = self {
            *endpoint = Some(new_endpoint);
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn set_port(&mut self, new_port: u16) {
        if let Self::Build { port, .. } = self {
            *port = Some(new_port);
        }
    }

    pub(crate) async fn resolve(self) -> Result<Arc<Dialer>, crate::Error> {
        match self {
            Self::Existing(dialer) => Ok(dialer),
            Self::Build {
                project,
                instance,
                ip_type,
                credentials,
                #[cfg(any(test, feature = "test-util"))]
                endpoint,
                #[cfg(any(test, feature = "test-util"))]
                port,
            } => {
                let mut builder = Dialer::builder(project, instance).ip_type(ip_type);
                if let Some(credentials) = credentials {
                    builder = builder.credentials(credentials);
                }
                #[cfg(any(test, feature = "test-util"))]
                if let Some(endpoint) = endpoint {
                    builder = builder.endpoint(endpoint);
                }
                #[cfg(any(test, feature = "test-util"))]
                if let Some(port) = port {
                    builder = builder.port(port);
                }
                Ok(Arc::new(builder.build().await?))
            }
        }
    }
}

/// Running loopback TCP proxy handle. Dropping shuts down the accept loop.
#[derive(Debug)]
pub(crate) struct LocalProxyGuard {
    local_addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
}

impl LocalProxyGuard {
    pub(crate) async fn start(dialer: Arc<Dialer>) -> Result<Self, crate::Error> {
        let server = TcpServer::new_localhost_v4(dialer).await?;
        let local_addr = server.local_addr();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            let shutdown = async move {
                // Intentional: either an explicit send or dropping the sender signals shutdown.
                let _ = shutdown_rx.await;
            };
            if let Err(error) = server.serve_until(shutdown).await {
                log::error!("Cloud SQL local proxy server exited with error: {error}");
            }
        });

        Ok(Self {
            local_addr,
            shutdown: Some(shutdown_tx),
        })
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Detach shutdown ownership onto `pool.close_event()`, optionally running
    /// a periodic IAM login-token refresh loop until the pool closes.
    pub(crate) fn attach_to_pool<DB, F>(
        mut self,
        pool: &::sqlx::Pool<DB>,
        iam_refresh: Option<(LoginTokenSource, Duration, F)>,
    ) where
        DB: ::sqlx::Database,
        F: Fn(&str) -> <DB::Connection as ::sqlx::Connection>::Options + Send + 'static,
    {
        let shutdown_tx = self.shutdown.take();
        let close_event = pool.close_event();

        match iam_refresh {
            Some((token_source, refresh_interval, build_options)) => {
                let pool = pool.clone();
                tokio::spawn(async move {
                    refresh_login_token(
                        || token_source.login_token(),
                        move |token| pool.set_connect_options(build_options(token.expose())),
                        refresh_interval,
                        close_event,
                    )
                    .await;
                    if let Some(tx) = shutdown_tx {
                        // Intentional: receiver may already be dropped if the proxy exited first.
                        let _ = tx.send(());
                    }
                });
            }
            None => {
                tokio::spawn(async move {
                    close_event.await;
                    if let Some(tx) = shutdown_tx {
                        // Intentional: receiver may already be dropped if the proxy exited first.
                        let _ = tx.send(());
                    }
                });
            }
        }
    }

    pub(crate) fn close(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            // Intentional: receiver may already be dropped if the proxy task already exited.
            let _ = tx.send(());
        }
    }
}

/// Re-fetch the IAM login token every `refresh_interval` and hand it to
/// `apply` until `close` resolves.
///
/// A failed fetch is retried after [`IAM_TOKEN_RETRY_DELAY`] instead of
/// waiting a full interval, so a transient failure cannot leave the pool
/// holding an expired token.
async fn refresh_login_token<T, E, Fut>(
    mut fetch: impl FnMut() -> Fut,
    mut apply: impl FnMut(T),
    refresh_interval: Duration,
    close: impl Future<Output = ()>,
) where
    Fut: Future<Output = Result<T, E>>,
    E: fmt::Display,
{
    tokio::pin!(close);
    let mut delay = refresh_interval;
    loop {
        let result = tokio::select! {
            () = &mut close => break,
            result = async {
                tokio::time::sleep(delay).await;
                fetch().await
            } => result,
        };
        delay = match result {
            Ok(token) => {
                apply(token);
                refresh_interval
            }
            Err(error) => {
                let retry = IAM_TOKEN_RETRY_DELAY.min(refresh_interval);
                log::warn!(
                    "Cloud SQL IAM login token refresh failed, retrying in {retry:?}: {error}"
                );
                retry
            }
        };
    }
}

impl Drop for LocalProxyGuard {
    fn drop(&mut self) {
        self.close();
    }
}

/// Derive the Cloud SQL for PostgreSQL IAM database username for `principal`.
///
/// - Service accounts strip the `.gserviceaccount.com` suffix (`sa@project.iam`).
/// - Human users keep their full email (`operator@example.com`).
#[must_use]
pub fn postgres_iam_username(principal: &IamPrincipal) -> &str {
    match principal {
        IamPrincipal::ServiceAccount(email) => email.without_domain_suffix(),
        IamPrincipal::User(email) => email.as_str(),
    }
}

/// Derive the Cloud SQL for MySQL IAM database username for `principal`.
///
/// - Service accounts use the account id before `@` (`sa`).
/// - Human users use the local part before `@` (`operator`).
#[must_use]
pub fn mysql_iam_username(principal: &IamPrincipal) -> &str {
    match principal {
        IamPrincipal::ServiceAccount(email) => email.id(),
        IamPrincipal::User(email) => email.local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connection_string_with_password() {
        let params = CloudSqlConnectionParams::parse(
            "user=app-runner@example.iam dbname=app sslmode=disable host=example:app-db",
        )
        .expect("valid connection string");
        assert_eq!(params.project, "example");
        assert_eq!(params.instance, "app-db");
        assert_eq!(params.database, "app");
        assert_eq!(params.user.as_deref(), Some("app-runner@example.iam"));
        assert_eq!(params.password, None);
    }

    #[test]
    fn parses_connection_string_with_quoted_values_and_region() {
        let params = CloudSqlConnectionParams::parse(
            "host='my-project:us-central1:my-instance' dbname='app db' user=app password='p \\\\ w'",
        )
        .expect("valid connection string");
        assert_eq!(params.project, "my-project");
        assert_eq!(params.instance, "my-instance");
        assert_eq!(params.database, "app db");
        assert_eq!(params.password.as_deref(), Some("p \\ w"));
    }

    #[test]
    fn database_alias_is_accepted() {
        let params = CloudSqlConnectionParams::parse("host=p:i database=appdb")
            .expect("valid connection string");
        assert_eq!(params.database, "appdb");
    }

    #[test]
    fn rejects_missing_host_and_unknown_keywords() {
        let missing_host = CloudSqlConnectionParams::parse("dbname=appdb").unwrap_err();
        assert!(missing_host.to_string().contains("host"));

        let unknown = CloudSqlConnectionParams::parse("host=p:i dbname=appdb bogus=1").unwrap_err();
        assert!(unknown.to_string().contains("bogus"));

        let bad_host =
            CloudSqlConnectionParams::parse("host=only-project dbname=appdb").unwrap_err();
        assert!(bad_host.to_string().contains("project:instance"));

        let missing_dbname = CloudSqlConnectionParams::parse("host=p:i").unwrap_err();
        assert!(missing_dbname.to_string().contains("dbname"));

        let no_eq = CloudSqlConnectionParams::parse("host=p:i dbname").unwrap_err();
        assert!(no_eq.to_string().contains("key=value"));
    }

    #[test]
    fn connection_string_display_redacts_password() {
        let params =
            CloudSqlConnectionParams::parse("host=p:i user=app password=secret dbname=appdb")
                .expect("valid connection string");
        assert_eq!(
            params.to_string(),
            "host=p:i dbname=appdb user=app password=<redacted>"
        );
    }

    #[test]
    fn postgres_iam_username_formats_service_account_and_user() {
        let sa: IamPrincipal = "app-sa@my-project.iam.gserviceaccount.com"
            .parse()
            .expect("valid service account");
        assert_eq!(postgres_iam_username(&sa), "app-sa@my-project.iam");

        let user: IamPrincipal = "alice@example.com".parse().expect("valid user");
        assert_eq!(postgres_iam_username(&user), "alice@example.com");
    }

    #[test]
    fn mysql_iam_username_formats_service_account_and_user() {
        let sa: IamPrincipal = "app-sa@my-project.iam.gserviceaccount.com"
            .parse()
            .expect("valid service account");
        assert_eq!(mysql_iam_username(&sa), "app-sa");

        let user: IamPrincipal = "alice@example.com".parse().expect("valid user");
        assert_eq!(mysql_iam_username(&user), "alice");
    }

    #[test]
    fn auth_password_debug_redacts_secret() {
        let auth = Auth::password("admin", "super-secret-value");
        let debug = format!("{auth:?}");
        assert!(debug.contains("admin"));
        assert!(!debug.contains("super-secret-value"));
        assert!(debug.contains("***"));
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_retries_quickly_after_failure() {
        let interval = Duration::from_secs(60);
        let mut results = vec![
            Ok("second"),
            Err("metadata server unavailable"),
            Ok("first"),
        ];
        let applied = std::sync::Mutex::new(Vec::new());
        let (close_tx, close_rx) = oneshot::channel::<()>();
        let started = tokio::time::Instant::now();

        let refresh = refresh_login_token(
            || {
                let next = results.pop().expect("no more scripted results");
                async move { next }
            },
            |token| {
                applied
                    .lock()
                    .expect("lock")
                    .push((token, started.elapsed()));
            },
            interval,
            async move {
                let _ = close_rx.await;
            },
        );
        let stop = async move {
            tokio::time::sleep(Duration::from_secs(150)).await;
            let _ = close_tx.send(());
        };
        tokio::join!(refresh, stop);

        assert_eq!(
            *applied.lock().expect("lock"),
            vec![
                ("first", interval),
                ("second", 2 * interval + IAM_TOKEN_RETRY_DELAY),
            ]
        );
    }

    #[test]
    fn sqlx_shared_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Auth>();
        assert_send_sync::<SqlxError>();
    }
}
