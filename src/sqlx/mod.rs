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
use std::sync::Arc;
use std::time::Duration;

use google_cloud_auth::credentials::Credentials;
use tokio::sync::oneshot;

use crate::login_token::LoginTokenSource;
use crate::principal::IamPrincipal;
use crate::{Dialer, IpType, TcpServer};

/// Default interval between IAM login-token refreshes for `sqlx` pools.
///
/// Cloud SQL OAuth login tokens are valid for roughly one hour; refreshing
/// every 45 minutes keeps newly opened pool connections well inside validity.
pub const DEFAULT_IAM_TOKEN_REFRESH_INTERVAL: Duration = Duration::from_secs(45 * 60);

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
                    let mut interval = tokio::time::interval(refresh_interval);
                    interval.tick().await; // skip immediate first tick
                    tokio::pin!(close_event);
                    loop {
                        tokio::select! {
                            () = &mut close_event => break,
                            _ = interval.tick() => {
                                match token_source.login_token().await {
                                    Ok(token) => {
                                        pool.set_connect_options(build_options(token.expose()));
                                    }
                                    Err(error) => {
                                        log::error!("Cloud SQL IAM login token refresh failed: {error}");
                                    }
                                }
                            }
                        }
                    }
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

    #[test]
    fn sqlx_shared_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Auth>();
        assert_send_sync::<SqlxError>();
    }
}
