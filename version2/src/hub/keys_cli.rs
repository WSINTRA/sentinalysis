//! `sentinel hub-key` — manage hub API keys.
//!
//! Keys are generated here, shown exactly once, and stored only as an
//! argon2 hash plus the public `key_id` lookup prefix. Every key is bound
//! to one agent: it carries the trusted `agent_id`/`hostname` and the
//! ingest permissions.

use clap::Subcommand;
use tracing::info;

use crate::db::pool::create_pool;
use crate::db::repositories::api_key_repo::{ApiKeyRepository, InsertApiKey};
use crate::error::SentinelError;
use crate::hub::auth::{Permission, generate_key, hash_key};

#[derive(Debug, Clone, Subcommand)]
pub enum HubKeyAction {
    /// Create a new agent key; prints the raw key exactly once.
    Create {
        /// The agent id this key is bound to.
        agent: String,
        /// Hostname stored with the key (defaults to the agent id).
        #[arg(long)]
        hostname: Option<String>,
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
        HubKeyAction::Create { agent, hostname } => {
            let (raw_key, key_id) = generate_key();
            let hash = hash_key(&raw_key)?;
            let row = repo
                .create(&InsertApiKey {
                    name: agent.clone(),
                    hash,
                    permissions: vec![
                        Permission::IngestMetrics.as_str().into(),
                        Permission::IngestLogs.as_str().into(),
                    ],
                    key_id: key_id.clone(),
                    agent_id: Some(agent.clone()),
                    hostname: Some(hostname.clone().unwrap_or_else(|| agent.clone())),
                })
                .await?;

            println!("API key created for agent '{}'", row.name);
            println!("  key_id:   {key_id}");
            println!("  hostname: {}", row.hostname.clone().unwrap_or_default());
            println!("  key:      {raw_key}");
            println!();
            println!("Store this key now — it is shown exactly once and never again.");
            Ok(())
        }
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
