use std::env;

use sqlx_cloud_sql_proxy::{
    IpType,
    mariadb::{MariaDbCloudSqlConfig, MariaDbPoolOptions},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let project = env::var("GCP_PROJECT").unwrap_or_else(|_| "my-project".to_owned());
    let instance =
        env::var("CLOUD_SQL_INSTANCE").unwrap_or_else(|_| "my-mariadb-instance".to_owned());
    let database = env::var("MARIADB_DATABASE").unwrap_or_else(|_| "testdb".to_owned());
    let user = env::var("MARIADB_USER").unwrap_or_else(|_| "testuser".to_owned());
    let password = env::var("MARIADB_PASSWORD").unwrap_or_else(|_| "testpass".to_owned());
    let ip_type = match env::var("CLOUD_SQL_IP_TYPE").as_deref() {
        Ok("private") => IpType::Private,
        _ => IpType::Public,
    };

    let pool = MariaDbCloudSqlConfig::new(project, instance, database)
        .ip_type(ip_type)
        .password(user, password)
        .connect_with(MariaDbPoolOptions::new().max_connections(5))
        .await?;

    let (version,): (String,) = sqlx::query_as("SELECT VERSION()").fetch_one(&pool).await?;
    println!("Connected to MariaDB: {version}");

    pool.close().await;
    Ok(())
}
