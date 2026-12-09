//! User configuration (YAML file, optional) and its defaults.
//!
//! Each section owns its own `Default` impl; `Config::default()` — and
//! therefore a missing config file — is exactly the sum of those
//! per-section defaults.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use crate::error::SentinelError;

/// `#[serde(default)]` makes partial config files valid: any omitted
/// section falls back to its own defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub log_watching: LogWatchingConfig,
    pub noise_filter: NoiseFilterConfig,
    pub hub: HubConfig,
    pub daemon: DaemonConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogWatchingConfig {
    pub directories: Vec<LogDirectoryConfig>,
    pub files: Vec<PathBuf>,
    /// File-name globs never tailed, even when a directory pattern or the
    /// `files` list would match (e.g. `choreagry.com-*` on a shared host:
    /// another site's visitors are not this daemon's business).
    #[serde(default)]
    pub exclude_files: Vec<String>,
    /// Virtual hosts whose lines are dropped before anything is parsed
    /// into an entry or forwarded (for a shared access log that mixes
    /// vhosts). Compared case-insensitively.
    #[serde(default)]
    pub exclude_vhosts: Vec<String>,
}

/// Default watch targets: every nginx vhost access log plus the system
/// auth log. The single source of truth for `Config::default()`.
impl Default for LogWatchingConfig {
    fn default() -> Self {
        Self {
            directories: vec![LogDirectoryConfig {
                path: PathBuf::from("/var/log/nginx"),
                pattern: "*.log".to_string(),
            }],
            files: vec![PathBuf::from("/var/log/auth.log")],
            exclude_files: Vec::new(),
            exclude_vhosts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogDirectoryConfig {
    pub path: PathBuf,
    pub pattern: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NoiseFilterConfig {
    pub excluded_ips: Vec<IpAddr>,
    pub health_check_paths: Vec<String>,
    pub static_asset_extensions: Vec<String>,
    pub known_bot_user_agents: Vec<String>,
}

impl Default for NoiseFilterConfig {
    fn default() -> Self {
        Self {
            excluded_ips: vec![IpAddr::from([127, 0, 0, 1])],
            health_check_paths: vec!["/health".to_string(), "/healthz".to_string()],
            static_asset_extensions: vec![
                "css".to_string(),
                "js".to_string(),
                "png".to_string(),
                "jpg".to_string(),
                "jpeg".to_string(),
                "gif".to_string(),
                "ico".to_string(),
                "svg".to_string(),
                "woff".to_string(),
                "woff2".to_string(),
                "ttf".to_string(),
                "eot".to_string(),
            ],
            known_bot_user_agents: vec![
                "Googlebot".to_string(),
                "Bingbot".to_string(),
                "YandexBot".to_string(),
                "Slurp".to_string(),
                "DuckDuckBot".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HubConfig {
    pub enabled: bool,
    pub grpc_host: String,
    pub grpc_port: u16,
    pub tls: TlsConfig,
    /// Retention window for `log_entries` (days; 0 disables).
    pub retention_days: u32,
    /// Retention window for `system_metrics` (days; 0 disables).
    pub metrics_retention_days: u32,
    /// Retention window for `telemetry_events` (days; 0 disables).
    #[serde(default = "default_telemetry_retention_days")]
    pub telemetry_retention_days: u32,
    /// The read API and dashboard (HTTP, behind nginx for TLS).
    #[serde(default)]
    pub http: HubHttpConfig,
}

/// The hub's HTTP side (telemetry read API and dashboard). It speaks
/// plain HTTP, so it binds loopback and nginx terminates TLS in front.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HubHttpConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    /// The public base URL nginx serves it at (logged at startup).
    pub public_url: Option<String>,
}

impl Default for HubHttpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "127.0.0.1".into(),
            port: 8080,
            public_url: None,
        }
    }
}

impl HubHttpConfig {
    /// The HTTP server has no TLS of its own: a public bind is refused
    /// (put nginx in front), Tailscale is allowed with a warning.
    ///
    /// # Errors
    /// `ConfigError` for a non-loopback, non-Tailscale host.
    pub fn validate_bind_security(&self) -> Result<(), SentinelError> {
        match HubConfig::parse_host(&self.host) {
            Some(ip) if ip.is_loopback() => Ok(()),
            Some(ip) if HubConfig::is_tailscale(ip) => {
                tracing::warn!(
                    host = %self.host,
                    "hub.http.host is a Tailscale address: plain HTTP inside WireGuard"
                );
                Ok(())
            }
            _ => Err(SentinelError::ConfigError(format!(
                "hub.http.host '{}' is not loopback; the HTTP server has no TLS of its own, \
                 so bind 127.0.0.1 and let nginx terminate TLS in front",
                self.host
            ))),
        }
    }
}

fn default_telemetry_retention_days() -> u32 {
    90
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            grpc_host: "127.0.0.1".into(),
            grpc_port: 50051,
            tls: TlsConfig::default(),
            retention_days: 90,
            metrics_retention_days: 30,
            telemetry_retention_days: default_telemetry_retention_days(),
            http: HubHttpConfig::default(),
        }
    }
}

impl HubConfig {
    fn parse_host(host: &str) -> Option<IpAddr> {
        if host == "localhost" {
            return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        host.parse::<IpAddr>().ok()
    }

    pub(crate) fn is_tailscale(ip: IpAddr) -> bool {
        // CGNAT 100.64.0.0/10 — the range Tailscale assigns. (`Ipv4Addr::
        // is_shared` covers this but is still nightly-gated.)
        matches!(ip, IpAddr::V4(v4) if {
            let [o1, o2, ..] = v4.octets();
            o1 == 100 && (64..=127).contains(&o2)
        })
    }

    /// Checks that an enabled TLS section can actually be used: both
    /// `cert` and `key` must name existing files. Without this the bind
    /// guard would pass on a config that cannot serve TLS.
    ///
    /// # Errors
    /// `ConfigError` when TLS is enabled but cert/key are unset or missing.
    pub fn validate_tls(&self) -> Result<(), SentinelError> {
        if !self.tls.enabled {
            return Ok(());
        }
        for (name, path) in [("cert", &self.tls.cert), ("key", &self.tls.key)] {
            if path.as_os_str().is_empty() {
                return Err(SentinelError::ConfigError(format!(
                    "hub.tls.enabled is true but hub.tls.{name} is not set"
                )));
            }
            if !path.is_file() {
                return Err(SentinelError::ConfigError(format!(
                    "hub.tls.{name} '{}' does not exist or is not a file",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    /// Startup guard for plaintext exposure:
    /// - loopback bind: fine.
    /// - Tailscale (CGNAT `100.64/10`) bind without TLS: allowed (`WireGuard`
    ///   encrypts), but a loud warning is logged so the choice is visible.
    /// - any other non-loopback bind without TLS: refused — an accidental
    ///   public plaintext exposure is exactly what this guard exists for.
    ///
    /// # Errors
    /// `ConfigError` when a public bind would run without TLS.
    pub fn validate_bind_security(&self) -> Result<(), SentinelError> {
        if self.tls.enabled {
            return Ok(());
        }
        let host = &self.grpc_host;
        let Some(ip) = Self::parse_host(host) else {
            // Unparseable host (e.g. a DNS name): allow only if it is
            // obviously loopback-ish; otherwise refuse without TLS.
            if host != "localhost" {
                return Err(SentinelError::ConfigError(format!(
                    "hub grpc_host '{host}' is not an IP or 'localhost'; refusing to bind \
                     without TLS (set hub.tls.enabled or use 127.0.0.1)"
                )));
            }
            return Ok(());
        };
        if ip.is_loopback() {
            return Ok(());
        }
        if Self::is_tailscale(ip) {
            tracing::warn!(
                host = %host,
                "hub grpc_host is a Tailscale address without TLS; transport is encrypted \
                 by WireGuard, but consider enabling hub.tls.enabled for defense in depth"
            );
            return Ok(());
        }
        Err(SentinelError::ConfigError(format!(
            "hub grpc_host '{host}' is a public address but hub.tls.enabled is false; \
             keys and payloads would travel in plaintext"
        )))
    }
}

/// True for hosts where plaintext is acceptable: loopback, `localhost`,
/// or a Tailscale (`WireGuard`) address. `host` may carry a port.
fn is_loopback_or_tailscale(host: &str) -> bool {
    let bare = if let Ok(addr) = host.parse::<std::net::SocketAddr>() {
        addr.ip().to_string()
    } else if let Some((h, port)) = host.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
        && !h.contains(':')
    {
        h.to_string()
    } else {
        host.to_string()
    };
    HubConfig::parse_host(&bare).is_some_and(|ip| ip.is_loopback() || HubConfig::is_tailscale(ip))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// Client-side TLS settings. The OS trust store is always used; `ca_cert`
/// only adds an extra (private) CA.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DaemonTlsConfig {
    /// Force TLS even when `hub_addr` has no `https://` prefix.
    pub enabled: bool,
    /// Extra PEM CA certificate to trust (private CA / self-signed hub).
    pub ca_cert: Option<PathBuf>,
    /// Name to verify the hub certificate against (when connecting by IP).
    pub server_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
    pub enabled: bool,
    pub hub_addr: String,
    pub tls: DaemonTlsConfig,
    /// Raw API key (`snt_...`), or a path loaded via `SENTINEL_API_KEY_FILE`.
    pub api_key: String,
    /// Docker container names to tail.
    pub containers: Vec<String>,
    /// Forward host logs (tail `log_watching` sources, parse/classify
    /// locally, ship structured entries to the hub).
    pub logs_enabled: bool,
    pub metrics_interval_secs: u64,
    pub log_batch_size: usize,
    pub log_flush_interval_secs: u64,
    /// Bounded in-memory log buffer; oldest lines drop on overflow.
    pub log_buffer_max: usize,
    pub connect_timeout_secs: u64,
    /// Final flush deadline on shutdown.
    pub flush_timeout_secs: u64,
    /// The local beacon route for app telemetry (off by default).
    pub telemetry: BeaconConfig,
}

/// The daemon's local beacon route: nginx on the same server proxies the
/// app's same-origin `/api/beacon` to it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BeaconConfig {
    pub enabled: bool,
    /// Bind address; must be loopback (or Tailscale): nginx is the only
    /// client and sets `X-Real-IP`.
    pub listen: String,
    /// Apps served by this route, each with its allowed page origins.
    pub apps: Vec<BeaconAppConfig>,
    /// Largest accepted body (bytes).
    pub max_body_bytes: usize,
    /// Beacons per client address per minute (address kept in memory only).
    pub rate_per_minute: u32,
    /// Take the client address from `X-Real-IP` (set by nginx). Off only
    /// when the route is reached directly.
    pub trust_x_real_ip: bool,
    /// Forward cadence. One `SendTelemetry` per tick at most, and only with
    /// events to send, so it costs at most 2 of the hub's 20 calls a minute.
    pub flush_interval_secs: u64,
    /// Events per `SendTelemetry` (the hub takes at most 500).
    pub batch_size: usize,
    /// Events buffered while the hub is away; the oldest drop beyond this.
    pub buffer_max: usize,
}

/// One app on the beacon route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BeaconAppConfig {
    /// The app name sent to the hub (must be on the daemon key's allowlist).
    pub name: String,
    /// Exact `Origin` values accepted, e.g. `https://choreagry.com`.
    pub origins: Vec<String>,
}

impl Default for BeaconConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:9100".into(),
            apps: Vec::new(),
            max_body_bytes: 8 * 1024,
            rate_per_minute: 30,
            trust_x_real_ip: true,
            flush_interval_secs: 30,
            batch_size: 500,
            buffer_max: 10_000,
        }
    }
}

impl BeaconConfig {
    /// Checks the bind is private and the apps are well formed.
    ///
    /// # Errors
    /// `ConfigError` naming the problem.
    pub fn validate(&self) -> Result<std::net::SocketAddr, SentinelError> {
        let err = |m: String| Err(SentinelError::ConfigError(m));
        let Ok(addr) = self.listen.parse::<std::net::SocketAddr>() else {
            return err(format!(
                "daemon.telemetry.listen '{}' must be ip:port",
                self.listen
            ));
        };
        if !(addr.ip().is_loopback() || HubConfig::is_tailscale(addr.ip())) {
            return err(format!(
                "daemon.telemetry.listen '{}' must be loopback (nginx proxies to it); \
                 the route trusts X-Real-IP and must not face the internet",
                self.listen
            ));
        }
        if self.apps.is_empty() {
            return err("daemon.telemetry.apps is empty".into());
        }
        for app in &self.apps {
            crate::hub::validate::telemetry_app(&app.name).map_err(SentinelError::ConfigError)?;
            if app.origins.is_empty() {
                return err(format!(
                    "daemon.telemetry app '{}' has no origins",
                    app.name
                ));
            }
            if let Some(bad) = app.origins.iter().find(|o| {
                !(o.starts_with("https://") || o.starts_with("http://localhost"))
                    || o.ends_with('/')
            }) {
                return err(format!(
                    "origin '{bad}' must be https://host (no trailing slash), or http://localhost:port"
                ));
            }
        }
        if self.batch_size == 0 || self.batch_size > crate::hub::validate::MAX_TELEMETRY_EVENTS {
            return err(format!(
                "daemon.telemetry.batch_size must be 1..={}",
                crate::hub::validate::MAX_TELEMETRY_EVENTS
            ));
        }
        if self.rate_per_minute == 0 {
            return err("daemon.telemetry.rate_per_minute must be > 0".into());
        }
        Ok(addr)
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hub_addr: "127.0.0.1:50051".into(),
            tls: DaemonTlsConfig::default(),
            api_key: String::new(),
            containers: vec!["app".into()],
            logs_enabled: false,
            metrics_interval_secs: 30,
            log_batch_size: 100,
            log_flush_interval_secs: 5,
            log_buffer_max: 10_000,
            connect_timeout_secs: 10,
            flush_timeout_secs: 5,
            telemetry: BeaconConfig::default(),
        }
    }
}

impl DaemonConfig {
    /// TLS is on when `tls.enabled` is set or `hub_addr` is `https://`.
    #[must_use]
    pub fn tls_enabled(&self) -> bool {
        self.tls.enabled || self.hub_addr.starts_with("https://")
    }

    /// Refuses to send the API key (carried in every request) over
    /// plaintext to anything but loopback or a Tailscale address.
    ///
    /// # Errors
    /// `ConfigError` for a plaintext connection to a public/DNS hub.
    pub fn validate_transport_security(&self) -> Result<(), SentinelError> {
        if self.tls_enabled() {
            return Ok(());
        }
        let host = self
            .hub_addr
            .trim_start_matches("http://")
            .trim_end_matches('/');
        if is_loopback_or_tailscale(host) {
            return Ok(());
        }
        Err(SentinelError::ConfigError(format!(
            "daemon.hub_addr '{}' is not loopback/Tailscale and TLS is off; refusing to send              the API key in plaintext (use an https:// address or set daemon.tls.enabled)",
            self.hub_addr
        )))
    }
}

impl Config {
    /// The built-in defaults used when no config file is present.
    ///
    /// Delegates to each section's own `Default` impl so the defaults live
    /// in exactly one place per section.
    #[must_use]
    pub fn default_config() -> Self {
        Self::default()
    }

    pub fn load(path: &str) -> Result<Self, SentinelError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            SentinelError::ConfigError(format!("failed to read config file '{path}': {e}"))
        })?;

        serde_yaml::from_str(&content).map_err(|e| {
            SentinelError::ConfigError(format!("failed to parse config file '{path}': {e}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_default_config() {
        let config = Config::default_config();
        assert!(!config.log_watching.directories.is_empty());
        assert!(!config.daemon.enabled);
        assert!(!config.hub.enabled);
    }

    /// `default_config` must agree with the per-section `Default` impls —
    /// the sections are the single source of truth for the defaults.
    #[test]
    fn test_default_config_matches_section_defaults() {
        let config = Config::default_config();
        assert_eq!(config, Config::default());
        assert_eq!(config.log_watching, LogWatchingConfig::default());
        assert_eq!(config.noise_filter, NoiseFilterConfig::default());
        assert_eq!(config.hub, HubConfig::default());
        assert_eq!(config.daemon, DaemonConfig::default());
    }

    #[test]
    fn test_load_valid_config() {
        let yaml = r#"
log_watching:
  directories:
    - path: /var/log/nginx
      pattern: "*.log"
  files:
    - /var/log/auth.log
noise_filter:
  excluded_ips:
    - 127.0.0.1
    - 10.0.0.1
  health_check_paths:
    - /health
"#;

        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, yaml.as_bytes()).unwrap();

        let config = Config::load(file.path().to_str().unwrap()).unwrap();
        assert!(
            config
                .noise_filter
                .excluded_ips
                .contains(&IpAddr::from([10, 0, 0, 1]))
        );
    }

    #[test]
    fn test_load_missing_file() {
        let result = Config::load("/nonexistent/config.yaml");
        assert!(result.is_err());
        match result {
            Err(SentinelError::ConfigError(msg)) => {
                assert!(msg.contains("failed to read config file"));
            }
            _ => panic!("Expected ConfigError"),
        }
    }

    #[test]
    fn test_load_invalid_yaml() {
        // Genuinely malformed YAML (an unclosed flow sequence).
        let yaml = "log_watching: [unclosed";

        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, yaml.as_bytes()).unwrap();

        let result = Config::load(file.path().to_str().unwrap());
        assert!(result.is_err());
        match result {
            Err(SentinelError::ConfigError(msg)) => {
                assert!(msg.contains("failed to parse config file"));
            }
            _ => panic!("Expected ConfigError"),
        }
    }

    /// Unknown keys are ignored and omitted sections keep their defaults,
    /// so a config file only needs to spell out what it overrides.
    #[test]
    fn test_load_partial_config_fills_defaults() {
        let yaml = "daemon:\n  enabled: true\n";

        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, yaml.as_bytes()).unwrap();

        let config = Config::load(file.path().to_str().unwrap()).unwrap();
        assert!(config.daemon.enabled);
        assert_eq!(config.log_watching, LogWatchingConfig::default());
        assert_eq!(config.noise_filter, NoiseFilterConfig::default());
    }

    /// Exclusions parse and default to empty.
    #[test]
    fn test_log_watching_exclusions_parse() {
        let yaml = "log_watching:\n  directories: []\n  files: []\n  exclude_files: [\"choreagry.com-*\"]\n  exclude_vhosts: [choreagry.com]\n";
        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, yaml.as_bytes()).unwrap();
        let config = Config::load(file.path().to_str().unwrap()).unwrap();
        assert_eq!(config.log_watching.exclude_files, vec!["choreagry.com-*"]);
        assert_eq!(config.log_watching.exclude_vhosts, vec!["choreagry.com"]);
        assert!(LogWatchingConfig::default().exclude_files.is_empty());
    }

    /// Daemon section: `logs_enabled` opt-in for host logs.
    #[test]
    fn test_daemon_logs_enabled_parses() {
        let yaml = "daemon:\n  enabled: true\n  logs_enabled: true\n";
        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, yaml.as_bytes()).unwrap();

        let config = Config::load(file.path().to_str().unwrap()).unwrap();
        assert!(config.daemon.enabled);
        assert!(config.daemon.logs_enabled);
        // Omitted => off (existing deployments unaffected).
        let yaml_off = "daemon:\n  enabled: true\n";
        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, yaml_off.as_bytes()).unwrap();
        assert!(
            !Config::load(file.path().to_str().unwrap())
                .unwrap()
                .daemon
                .logs_enabled
        );
    }

    // ---- Hub bind-security guard ----

    #[test]
    fn test_hub_guard_loopback_ok() {
        HubConfig::default().validate_bind_security().unwrap();
    }

    #[test]
    fn test_hub_guard_localhost_string_ok() {
        let config = HubConfig {
            grpc_host: "localhost".into(),
            ..HubConfig::default()
        };
        config.validate_bind_security().unwrap();
    }

    #[test]
    fn test_hub_guard_tls_anywhere_ok() {
        let config = HubConfig {
            grpc_host: "0.0.0.0".into(),
            tls: TlsConfig {
                enabled: true,
                ..TlsConfig::default()
            },
            ..HubConfig::default()
        };
        config.validate_bind_security().unwrap();
    }

    #[test]
    fn test_hub_guard_public_bind_refused() {
        let config = HubConfig {
            grpc_host: "203.0.113.10".into(), // TEST-NET public address
            ..HubConfig::default()
        };
        let err = config.validate_bind_security().unwrap_err();
        assert!(err.to_string().contains("plaintext"), "{err}");
    }

    #[test]
    fn test_hub_guard_dns_name_refused_without_tls() {
        let config = HubConfig {
            grpc_host: "hub.example.com".into(),
            ..HubConfig::default()
        };
        let err = config.validate_bind_security().unwrap_err();
        assert!(err.to_string().contains("not an IP"), "{err}");
    }

    #[test]
    fn test_hub_guard_tailscale_allowed() {
        let config = HubConfig {
            grpc_host: "100.64.0.5".into(),
            // Allowed (WireGuard encrypts), only warns.
            ..HubConfig::default()
        };
        config.validate_bind_security().unwrap();
    }

    #[test]
    fn test_hub_partial_config() {
        let yaml = "hub:\n  enabled: true\n";
        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, yaml.as_bytes()).unwrap();

        let config = Config::load(file.path().to_str().unwrap()).unwrap();
        assert!(config.hub.enabled);
        assert_eq!(config.hub.grpc_port, 50051);
        assert_eq!(config.hub.retention_days, 90);
        assert_eq!(config.hub.metrics_retention_days, 30);
        assert!(!config.hub.tls.enabled);
    }

    // ---- TLS ----

    #[test]
    fn test_validate_tls_disabled_ok() {
        HubConfig::default().validate_tls().unwrap();
    }

    #[test]
    fn test_validate_tls_requires_paths_and_files() {
        let mut config = HubConfig {
            tls: TlsConfig {
                enabled: true,
                ..TlsConfig::default()
            },
            ..HubConfig::default()
        };
        let err = config.validate_tls().unwrap_err();
        assert!(err.to_string().contains("tls.cert is not set"), "{err}");

        config.tls.cert = PathBuf::from("/nonexistent/cert.pem");
        config.tls.key = PathBuf::from("/nonexistent/key.pem");
        let err = config.validate_tls().unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");

        let dir = tempfile::tempdir().unwrap();
        config.tls.cert = dir.path().join("c.pem");
        config.tls.key = dir.path().join("k.pem");
        std::fs::write(&config.tls.cert, "x").unwrap();
        std::fs::write(&config.tls.key, "x").unwrap();
        config.validate_tls().unwrap();
    }

    fn daemon_with(addr: &str, tls: bool) -> DaemonConfig {
        DaemonConfig {
            hub_addr: addr.into(),
            tls: DaemonTlsConfig {
                enabled: tls,
                ..DaemonTlsConfig::default()
            },
            ..DaemonConfig::default()
        }
    }

    #[test]
    fn test_daemon_tls_enabled_by_https_scheme() {
        assert!(daemon_with("https://hub.example.com:443", false).tls_enabled());
        assert!(daemon_with("hub.example.com:443", true).tls_enabled());
        assert!(!daemon_with("127.0.0.1:50051", false).tls_enabled());
    }

    #[test]
    fn test_daemon_plaintext_guard() {
        for ok in [
            "127.0.0.1:50051",
            "localhost:50051",
            "http://localhost:50051",
            "[::1]:50051",
            "100.64.0.5:50051",
        ] {
            daemon_with(ok, false)
                .validate_transport_security()
                .unwrap();
        }
        for bad in ["203.0.113.10:50051", "hub.example.com:50051", "0.0.0.0:1"] {
            let err = daemon_with(bad, false)
                .validate_transport_security()
                .unwrap_err();
            assert!(err.to_string().contains("plaintext"), "{bad}: {err}");
        }
        // TLS lifts the restriction.
        daemon_with("hub.example.com:443", true)
            .validate_transport_security()
            .unwrap();
        daemon_with("https://203.0.113.10:443", false)
            .validate_transport_security()
            .unwrap();
    }

    #[test]
    fn test_daemon_tls_section_parses() {
        let yaml = "daemon:\n  tls:\n    ca_cert: /etc/ca.pem\n    server_name: hub.example.com\n";
        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, yaml.as_bytes()).unwrap();
        let config = Config::load(file.path().to_str().unwrap()).unwrap();
        assert_eq!(
            config.daemon.tls.ca_cert,
            Some(PathBuf::from("/etc/ca.pem"))
        );
        assert_eq!(
            config.daemon.tls.server_name.as_deref(),
            Some("hub.example.com")
        );
    }
}
