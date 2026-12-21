//! `sentiread` configuration (YAML file, optional) and its defaults.
//!
//! A missing config file is exactly the sum of the defaults below: the
//! service binds loopback and nginx terminates TLS in front, the same
//! posture as the hub's gRPC bind guard.

use serde::{Deserialize, Serialize};

use sentinel::error::SentinelError;
use sentinel::net;

/// `#[serde(default)]` makes partial config files valid: any omitted
/// field falls back to its default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Bind address; loopback by default (nginx proxies to it).
    pub host: String,
    pub port: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 8081,
        }
    }
}

impl Config {
    /// The HTTP server has no TLS of its own: a public bind is refused
    /// (put nginx in front), Tailscale is allowed with a warning.
    ///
    /// # Errors
    /// `ConfigError` for a non-loopback, non-Tailscale host.
    pub fn validate_bind_security(&self) -> Result<(), SentinelError> {
        match net::parse_host(&self.host) {
            Some(ip) if ip.is_loopback() => Ok(()),
            Some(ip) if net::is_tailscale(ip) => {
                tracing::warn!(
                    host = %self.host,
                    "sentiread host is a Tailscale address: plain HTTP inside WireGuard"
                );
                Ok(())
            }
            _ => Err(SentinelError::ConfigError(format!(
                "host '{}' is not loopback; the read service has no TLS of its own, \
                 so bind 127.0.0.1 and let nginx terminate TLS in front",
                self.host
            ))),
        }
    }

    /// Reads and parses the config file.
    ///
    /// # Errors
    /// Read or parse failure.
    pub fn load(path: &str) -> Result<Self, SentinelError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            SentinelError::ConfigError(format!("failed to read config '{path}': {e}"))
        })?;
        serde_yaml::from_str(&content).map_err(|e| {
            SentinelError::ConfigError(format!("failed to parse config '{path}': {e}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_binds_loopback() {
        let config = Config::default();
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 8081);
        config.validate_bind_security().unwrap();
    }

    #[test]
    fn test_public_bind_refused() {
        let config = Config {
            host: "203.0.113.10".into(),
            ..Config::default()
        };
        let err = config.validate_bind_security().unwrap_err();
        assert!(err.to_string().contains("not loopback"), "{err}");
    }

    #[test]
    fn test_tailscale_bind_allowed() {
        let config = Config {
            host: "100.64.0.5".into(),
            ..Config::default()
        };
        config.validate_bind_security().unwrap();
    }

    #[test]
    fn test_partial_config_fills_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.yaml");
        std::fs::write(&path, "port: 9090\n").unwrap();
        let config = Config::load(path.to_str().unwrap()).unwrap();
        assert_eq!(config.port, 9090);
        assert_eq!(config.host, "127.0.0.1");
    }
}
