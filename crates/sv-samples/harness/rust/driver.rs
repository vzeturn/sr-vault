@db mod database;
@api mod api;
@cert mod certificate;
@ssh mod ssh_key;
@fields mod secret;

type Failure = Box<dyn std::error::Error + Send + Sync>;

async fn show(_fresh: bool) -> Result<(), Failure> {
@db     let sql = std::env::var("SQL")?;
@db     let mut connection = database::open_connection().await?;
@db,postgres|mysql     let sql = sqlx::AssertSqlSafe(sql);
@db,postgres|mysql     let line: String = sqlx::query_scalar(sql).fetch_one(&mut connection).await?;
@db,sql_server     let row = connection.simple_query(sql).await?.into_row().await?;
@db,sql_server     let line = row.ok_or("no row")?.get::<&str, _>(0).unwrap_or_default().to_owned();
@api     let value = api::call_api().await?;
@api     let line = match value.status().is_success() {
@api         true => value.text().await?,
@api         false => "refused".to_owned(),
@api     };
@cert,once     let (chain, _key) = certificate::load_certificate().await?;
@cert,rot     let (chain, _key) = certificate::load_certificate(_fresh).await?;
@cert     let line = String::from_utf8_lossy(&chain[0]).split("demo-client-").last().map(|t| format!("demo-client-{}", &t[..1])).ok_or("no name")?;
@ssh,once     let value = ssh_key::load_key().await?;
@ssh,rot     let value = ssh_key::load_key(_fresh).await?;
@ssh     let line = value.public_key().to_openssh()?.split(' ').nth(1).unwrap_or_default().to_owned();
@fields,once     let value = secret::read_fields().await?;
@fields,rot     let value = secret::read_fields(_fresh).await?;
@fields     let line = value.iter().map(|(k, v)| format!("{k}\t{v}")).collect::<Vec<_>>().join("\n");
    println!("==\n{line}");
    Ok(())
}

@rot fn tell(what: &str) -> Result<(), Failure> {
@rot     let done = std::process::Command::new("sh").arg("-c").arg(std::env::var(what)?).status()?;
@rot     if done.success() { Ok(()) } else { Err(what.into()) }
@rot }

#[tokio::main]
async fn main() -> Result<(), Failure> {
    show(false).await?;
@rot     show(false).await?;
@rot     tell("ROTATE")?;
@rot     show(false).await?;
@rot,value     show(true).await?;
@rot,signs     tell("BREAK")?;
@rot,signs     if let Err(error) = show(false).await {
@rot,signs         eprintln!("{error}");
@rot,signs         println!("==\nrefused");
@rot,signs     }
    Ok(())
}
