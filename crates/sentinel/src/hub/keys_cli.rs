//! `sentinel hub-key` — manage hub API keys.
//!
//! Keys are generated here, shown exactly once, and stored only as an
//! argon2 hash plus the public `key_id` lookup prefix. Two kinds:
//!
//! - **daemon keys** (`create`): bound to one agent, carrying the trusted
//!   `agent_id`/`hostname`, the ingest permissions, and the apps the daemon
//!   may relay telemetry for (`--telemetry-app`, or later `allow-telemetry`);
//! - **reader keys** (`create-reader`): `read:telemetry` for the app
//!   telemetry read API; bound to no agent, can ingest nothing.
//!   `--telemetry-app` scopes the key to apps (the read service serves
//!   exactly that list; empty = no apps at all). `--ops` adds `read:ops`,
//!   which opens the dashboard's operational sections (hosts and metrics,
//!   nginx and Docker logs, security).

use clap::Subcommand;
use tracing::info;

use crate::db::pool::create_pool;
use crate::db::repositories::api_key_repo::{ApiKeyRepository, InsertApiKey};
use crate::error::SentinelError;
use sentinel_auth::{Permission, generate_key, hash_key};

#[derive(Debug, Clone, Subcommand)]
pub enum HubKeyAction {
    /// Create a new agent key; prints the raw key exactly once.
    Create {
        /// The agent id this key is bound to.
        agent: String,
        /// Hostname stored with the key (defaults to the agent id).
        #[arg(long)]
        hostname: Option<String>,
        /// An app this daemon may relay telemetry beacons for (repeatable);
        /// grants `ingest:telemetry`.
        #[arg(long = "telemetry-app")]
        telemetry_apps: Vec<String>,
    },
    /// Create a reader key (`read:telemetry`, plus `read:ops` with --ops).
    CreateReader {
        /// A name for the key (e.g. the person or tool using it).
        name: String,
        /// An app this key may read telemetry for (repeatable). Empty =
        /// the key sees no apps at all; pass every app it should serve.
        #[arg(long = "telemetry-app")]
        telemetry_apps: Vec<String>,
        /// Grant `read:ops`: the dashboard's hosts, logs and security
        /// sections (nginx, Docker, auth.log and host metrics).
        #[arg(long)]
        ops: bool,
    },
    /// Set the apps an existing daemon key may relay telemetry for
    /// (replaces the list; grants `ingest:telemetry`).
    AllowTelemetry {
        /// The 8-hex key id (the segment after `snt_`).
        key_id: String,
        /// App names, e.g. `demo-game`.
        #[arg(required = true)]
        apps: Vec<String>,
    },
    /// List keys (metadata only — secrets are never stored or shown).
    List,
    /// Revoke a key by its public `key_id`.
    Revoke {
        /// The 8-hex key id (the segment after `snt_`).
        key_id: String,
    },
}

/// Runs the `hub-key` subcommand. `database_url` comes from the caller
/// (which already resolved `DATABASE_URL`).
///
/// # Errors
/// Configuration, database, or key-management failures.
pub async fn run(action: HubKeyAction, database_url: &str) -> Result<(), SentinelError> {
    let pool = create_pool(database_url).await?;
    let repo = ApiKeyRepository::new(pool);

    match &action {
        HubKeyAction::Create {
            agent,
            hostname,
            telemetry_apps,
        } => {
            validate_apps(telemetry_apps)?;
            let (raw_key, key_id) = generate_key();
            let hash = hash_key(&raw_key).map_err(|e| SentinelError::Internal(e.to_string()))?;
            let mut permissions = vec![
                Permission::IngestMetrics.as_str().into(),
                Permission::IngestLogs.as_str().into(),
            ];
            if !telemetry_apps.is_empty() {
                permissions.push(Permission::IngestTelemetry.as_str().into());
            }
            let row = repo
                .create(&InsertApiKey {
                    name: agent.clone(),
                    hash,
                    permissions,
                    key_id: key_id.clone(),
                    agent_id: Some(agent.clone()),
                    hostname: Some(hostname.clone().unwrap_or_else(|| agent.clone())),
                    telemetry_apps: telemetry_apps.clone(),
                })
                .await?;

            println!("API key created for agent '{}'", row.name);
            println!("  key_id:   {key_id}");
            println!("  hostname: {}", row.hostname.clone().unwrap_or_default());
            if !row.telemetry_apps.is_empty() {
                println!("  telemetry apps: {}", row.telemetry_apps.join(", "));
            }
            println!("  key:      {raw_key}");
            println!();
            println!("Store this key now — it is shown exactly once and never again.");
            Ok(())
        }
        HubKeyAction::CreateReader {
            name,
            telemetry_apps,
            ops,
        } => create_reader(&repo, name, telemetry_apps, *ops).await,
        HubKeyAction::AllowTelemetry { key_id, apps } => allow_telemetry(&repo, key_id, apps).await,
        HubKeyAction::List => {
            let keys = repo.list().await?;
            if keys.is_empty() {
                println!("No API keys.");
                return Ok(());
            }
            println!(
                "{:<12} {:<20} {:<24} {:<10}",
                "KEY_ID", "NAME", "LAST_USED", "REVOKED"
            );
            for k in keys {
                let last_used = k.last_used_at.map_or_else(
                    || "never".into(),
                    |t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                );
                let revoked = if k.revoked_at.is_some() { "yes" } else { "no" };
                println!(
                    "{:<12} {:<20} {:<24} {:<10}",
                    k.key_id,
                    truncate(&k.name, 20),
                    last_used,
                    revoked
                );
            }
            Ok(())
        }
        HubKeyAction::Revoke { key_id } => {
            let revoked = repo.revoke(key_id).await?;
            if revoked {
                info!(key_id, "API key revoked");
                println!("Key '{key_id}' revoked.");
                println!("Note: the running hub may keep serving this key for up to 60s");
                println!("(verified-key cache TTL). Restart the hub to revoke immediately.");
            } else {
                println!("Key '{key_id}' not found or already revoked.");
            }
            Ok(())
        }
    }
}

/// `hub-key create-reader`.
async fn create_reader(
    repo: &ApiKeyRepository,
    name: &str,
    telemetry_apps: &[String],
    ops: bool,
) -> Result<(), SentinelError> {
    validate_apps(telemetry_apps)?;
    let (raw_key, key_id) = generate_key();
    let hash = hash_key(&raw_key).map_err(|e| SentinelError::Internal(e.to_string()))?;
    let mut permissions = vec![Permission::ReadTelemetry.as_str().to_string()];
    if ops {
        permissions.push(Permission::ReadOps.as_str().to_string());
    }
    repo.create(&InsertApiKey {
        name: name.to_string(),
        hash,
        permissions: permissions.clone(),
        key_id: key_id.clone(),
        agent_id: None,
        hostname: None,
        telemetry_apps: telemetry_apps.to_vec(),
    })
    .await?;
    println!("Reader key created '{name}' ({})", permissions.join(", "));
    println!("  key_id:   {key_id}");
    if telemetry_apps.is_empty() {
        println!("  apps:     (none — the key sees no apps; add --telemetry-app)");
    } else {
        println!("  apps:     {}", telemetry_apps.join(", "));
    }
    println!("  key:      {raw_key}");
    println!();
    println!("Use it in the dashboard's unlock screen, or as X-API-KEY / Bearer.");
    println!("Store this key now — it is shown exactly once and never again.");
    Ok(())
}

/// `hub-key allow-telemetry`.
async fn allow_telemetry(
    repo: &ApiKeyRepository,
    key_id: &str,
    apps: &[String],
) -> Result<(), SentinelError> {
    validate_apps(apps)?;
    if repo.set_telemetry_apps(key_id, apps).await? {
        println!(
            "Key '{key_id}' may now relay telemetry for: {}",
            apps.join(", ")
        );
        println!("Note: the running hub picks this up within 60s (key cache TTL).");
    } else {
        println!("No active daemon key '{key_id}'.");
    }
    Ok(())
}

/// App names follow the `telemetry_events.app` rule.
fn validate_apps(apps: &[String]) -> Result<(), SentinelError> {
    for app in apps {
        crate::telemetry::validate_app_name(app).map_err(SentinelError::ConfigError)?;
    }
    Ok(())
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        let cut: String = value.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn truncate_shortens() {
        assert_eq!(super::truncate("short", 20), "short");
        assert_eq!(
            super::truncate("0123456789012345678901", 20)
                .chars()
                .count(),
            20
        );
    }
}
