//! The `sentiread` binary: parse flags, load config, start the server.

use std::net::ToSocketAddrs;
use std::process;

use clap::Parser;
use tracing::error;

use sentinel::error::SentinelError;

#[derive(Parser, Debug)]
#[command(name = "sentiread", about = "Standalone telemetry read service")]
struct Cli {
    /// Path to configuration file (optional; defaults when missing)
    #[arg(short, long, default_value = "sentiread.yaml")]
    config: std::path::PathBuf,
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        error!("Fatal error: {e}");
        process::exit(1);
    }
}

async fn run() -> Result<(), SentinelError> {
    let cli = Cli::parse();
    load_dotenv();
    init_tracing();

    let config = load_config(&cli.config)?;
    config.validate_bind_security()?;

    // The read service connects with its own URL: in deployment this is a
    // read-only role, so the service cannot write even if it meant to.
    let database_url = std::env::var("DATABASE_URL").map_err(|_| {
        SentinelError::ConfigError("DATABASE_URL environment variable not set".into())
    })?;
    let pool = sentinel::db::pool::create_pool(&database_url).await?;

    let cancel = tokio_util::sync::CancellationToken::new();
    let addr = (config.host.as_str(), config.port)
        .to_socket_addrs()
        .map_err(|e| {
            SentinelError::ConfigError(format!("invalid bind {}:{}: {e}", config.host, config.port))
        })?
        .next()
        .ok_or_else(|| {
            SentinelError::ConfigError(format!("bind {}:{} unresolved", config.host, config.port))
        })?;
    sentiread::http::spawn(
        addr,
        std::sync::Arc::new(sentiread::http::HttpState::new(pool)),
        cancel,
    )?;
    Ok(())
}

fn load_dotenv() {
    if let Err(e) = dotenvy::from_filename(".env")
        && !matches!(e, dotenvy::Error::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound)
    {
        eprintln!("Warning: failed to load .env: {e}");
    }
}

/// Tracing for the read service: `sentiread=info` by default, `RUST_LOG`
/// overrides.
fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("sentiread=info".parse().unwrap()),
        )
        .with_target(false)
        .init();
}

/// Load the config file at `path`, falling back to defaults when missing.
fn load_config(path: &std::path::Path) -> Result<sentiread::config::Config, SentinelError> {
    if path.exists() {
        let Some(path_str) = path.to_str() else {
            return Err(SentinelError::ConfigError(format!(
                "config path '{}' is not valid UTF-8",
                path.display()
            )));
        };
        sentiread::config::Config::load(path_str)
    } else {
        tracing::info!(
            "Config file not found at '{}', using defaults",
            path.display()
        );
        Ok(sentiread::config::Config::default())
    }
}
