use std::env;

use sqlx::mysql::MySqlPoolOptions;
use sqlx_cloud_sql_proxy::{IpType, mysql::MySqlCloudSqlConfig, principal::IamPrincipal};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let project = env::var("GCP_PROJECT").unwrap_or_else(|_| "my-project".to_owned());
    let instance =
        env::var("CLOUD_SQL_INSTANCE").unwrap_or_else(|_| "my-mysql-instance".to_owned());
    let database = env::var("MYSQL_DATABASE").unwrap_or_else(|_| "mysql".to_owned());
    let ip_type = match env::var("CLOUD_SQL_IP_TYPE").as_deref() {
        Ok("private") => IpType::Private,
        _ => IpType::Public,
    };

    let config = MySqlCloudSqlConfig::new(project, instance, database).ip_type(ip_type);

    let config = if let Ok(principal_str) = env::var("CLOUD_SQL_IAM_PRINCIPAL") {
        let principal: IamPrincipal = principal_str.parse()?;
        config.iam_ambient(principal)?
    } else {
        let user = env::var("MYSQL_USER").unwrap_or_else(|_| "root".to_owned());
        let password = env::var("MYSQL_PASSWORD").unwrap_or_else(|_| "password".to_owned());
        config.password(user, password)
    };

    let pool = config
        .connect_with(MySqlPoolOptions::new().max_connections(5))
        .await?;

    let (version,): (String,) = sqlx::query_as("SELECT VERSION()").fetch_one(&pool).await?;
    println!("Connected to MySQL: {version}");

    pool.close().await;
    Ok(())
}
