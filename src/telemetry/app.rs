//! The app-name rule shared by the daemon's beacon config, the hub's
//! ingestion, key allowlists and the insights API (`telemetry_events.app`).

use regex::Regex;
use std::sync::OnceLock;

/// Longest app name.
pub const MAX_APP_NAME_LEN: usize = 64;

fn app_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}$").expect("valid regex"))
}

/// Checks a telemetry app name (`demo-game`).
///
/// # Errors
/// A message naming the rule.
pub fn validate_app_name(value: &str) -> Result<(), String> {
    if !app_name_re().is_match(value) {
        return Err(format!(
            "app '{value}' must match [a-z0-9][a-z0-9._-] and be 1..={MAX_APP_NAME_LEN} chars"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_name_rules() {
        assert!(validate_app_name("demo-game").is_ok());
        assert!(validate_app_name("my-app.v2_x").is_ok());
        assert!(validate_app_name("9lives").is_ok());
        assert!(validate_app_name(&"a".repeat(MAX_APP_NAME_LEN)).is_ok());
        assert!(validate_app_name(&"a".repeat(MAX_APP_NAME_LEN + 1)).is_err());
        assert!(validate_app_name("").is_err());
        assert!(validate_app_name("Demo-Game").is_err());
        assert!(validate_app_name("-app").is_err());
        assert!(validate_app_name("a b").is_err());
        assert!(validate_app_name("../x").is_err());
    }
}
