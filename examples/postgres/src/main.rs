use std::env;

use sqlx::postgres::PgPoolOptions;
use sqlx_cloud_sql_proxy::{IpType, postgres::PgCloudSqlConfig, principal::IamPrincipal};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let project = env::var("GCP_PROJECT").unwrap_or_else(|_| "my-project".to_owned());
    let instance = env::var("CLOUD_SQL_INSTANCE").unwrap_or_else(|_| "my-pg-instance".to_owned());
    let database = env::var("PGDATABASE").unwrap_or_else(|_| "postgres".to_owned());
    let ip_type = match env::var("CLOUD_SQL_IP_TYPE").as_deref() {
        Ok("private") => IpType::Private,
        _ => IpType::Public,
    };

    let config = PgCloudSqlConfig::new(project, instance, database).ip_type(ip_type);

    // Use IAM database authentication when CLOUD_SQL_IAM_PRINCIPAL is set,
    // otherwise fall back to static username/password credentials.
    let config = if let Ok(principal_str) = env::var("CLOUD_SQL_IAM_PRINCIPAL") {
        let principal: IamPrincipal = principal_str.parse()?;
        config.iam_ambient(principal)?
    } else {
        let user = env::var("PGUSER").unwrap_or_else(|_| "postgres".to_owned());
        let password = env::var("PGPASSWORD").unwrap_or_else(|_| "password".to_owned());
        config.password(user, password)
    };

    let pool = config
        .connect_with(PgPoolOptions::new().max_connections(5))
        .await?;

    let (version,): (String,) = sqlx::query_as("SELECT version()").fetch_one(&pool).await?;
    println!("Connected to PostgreSQL: {version}");

    pool.close().await;
    Ok(())
}
