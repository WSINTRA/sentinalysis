//! Sentinel CLI: parses flags and starts the hub or daemon; `hub-key`
//! manages hub API keys.

use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};
use tracing::error;

use sentinel::db::pool::create_pool;
use sentinel::error::SentinelError;
use sentinel::hub::keys_cli::{HubKeyAction, run as run_hub_key};
use sentinel::setup::{init_tracing, load_config};

// One flag per mode is the documented CLI surface; a bool-per-mode is the
// clearest shape for clap here.
#[derive(Parser, Debug)]
#[command(name = "sentinel", about = "Log monitoring and security analysis tool")]
struct Cli {
    /// Run in hub mode (gRPC ingestion server; requires Postgres)
    #[arg(long, conflicts_with = "daemon")]
    hub: bool,

    /// Run in daemon mode (tail, parse, classify, forward to the hub)
    #[arg(long)]
    daemon: bool,

    /// Path to configuration file
    #[arg(short, long, default_value = "config.yaml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Manage hub API keys
    HubKey {
        #[command(subcommand)]
        action: HubKeyAction,
    },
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

    if !cli.hub && !cli.daemon && cli.command.is_none() {
        return Err(SentinelError::ConfigError(
            "no mode selected: pass --hub or --daemon (or a hub-key subcommand)".into(),
        ));
    }

    // The daemon is the only mode without local database access: it
    // forwards to the hub over gRPC and never touches Postgres.
    if cli.daemon {
        return sentinel::daemon::run(config).await;
    }

    // Hub mode (and the hub-key subcommand) needs the hub's database.
    let database_url = std::env::var("DATABASE_URL").map_err(|_| {
        SentinelError::ConfigError("DATABASE_URL environment variable not set".into())
    })?;

    if let Some(command) = &cli.command {
        let Command::HubKey { action } = command;
        return run_hub_key(action.clone(), &database_url).await;
    }

    let pool = create_pool(&database_url).await?;
    sentinel::hub::run_hub::run(pool, config).await
}

fn load_dotenv() {
    if let Err(e) = dotenvy::from_filename(".env")
        && !matches!(e, dotenvy::Error::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound)
    {
        eprintln!("Warning: failed to load .env: {e}");
    }
}
