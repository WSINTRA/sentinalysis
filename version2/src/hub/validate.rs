//! Shared input validation for the hub's gRPC ingestion path.
//!
//! Validation happens in Rust before any DB write and is mirrored by
//! Postgres `CHECK` constraints as defense in depth. Rejections are always
//! explicit (a reason is returned); data is never silently dropped.

use chrono::{DateTime, TimeZone, Utc};
use regex::Regex;
use std::sync::OnceLock;

/// Maximum characters for a name/token (service, unit type, container).
pub const MAX_TOKEN_LEN: usize = 64;
/// Maximum characters for a short free-text field (noise reason, vhost).
pub const MAX_SHORT_TEXT_LEN: usize = 128;
/// Maximum `message` length for a forwarded log line (truncated
/// server-side).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;
/// Maximum log lines accepted per `SendLogs` request.
pub const MAX_LINES_PER_REQUEST: usize = 1000;
/// Maximum characters for a request path / client IP / noise reason.
pub const MAX_PATH_LEN: usize = 2048;
/// Accepted `level` values for forwarded parsed entries (the daemon's
/// `LogLevel::as_str` vocabulary — validation only, no classification).
pub const LEVELS: [&str; 6] = ["debug", "info", "warn", "error", "critical", "security"];
/// Accepted `threat_level` values (the daemon's `ThreatLevel::as_str`).
pub const THREAT_LEVELS: [&str; 5] = ["none", "low", "medium", "high", "critical"];
/// Maximum threat categories per entry.
pub const MAX_THREAT_CATEGORIES: usize = 16;
/// Timestamp acceptance window: reject far-future (clock skew) and
/// ancient (stale replay / garbage) timestamps.
pub const MAX_FUTURE_SKEW_SECS: i64 = 5 * 60;
pub const MAX_PAST_AGE_DAYS: i64 = 30;

fn container_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{1,64}$").expect("valid regex"))
}

/// Checks a Docker container name.
pub fn container(value: &str) -> Result<(), String> {
    if !container_re().is_match(value) {
        return Err(format!(
            "container '{value}' must match [A-Za-z0-9._-] and be 1..={MAX_TOKEN_LEN} chars"
        ));
    }
    Ok(())
}

/// Checks a log stream name.
pub fn stream(value: &str) -> Result<(), String> {
    if value != "stdout" && value != "stderr" {
        return Err(format!(
            "stream must be 'stdout' or 'stderr', got '{value}'"
        ));
    }
    Ok(())
}

/// Checks a service name coming from an agent (vhost or log file name).
pub fn service_name(value: &str) -> Result<(), String> {
    if !container_re().is_match(value) {
        return Err(format!(
            "service_name '{value}' must match [A-Za-z0-9._-] and be 1..={MAX_TOKEN_LEN} chars"
        ));
    }
    Ok(())
}

/// Checks a service `unit_type` token (e.g. `nginx-vhost`).
pub fn unit_type(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > MAX_TOKEN_LEN
        || !value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(format!(
            "unit_type '{value}' must be lowercase [a-z0-9-], 1..={MAX_TOKEN_LEN} chars"
        ));
    }
    Ok(())
}

/// Checks a stored `level` token against the daemon vocabulary.
pub fn level(value: &str) -> Result<(), String> {
    if !LEVELS.contains(&value) {
        return Err(format!("level '{value}' not in {LEVELS:?}"));
    }
    Ok(())
}

/// Checks a stored `threat_level` token against the daemon vocabulary.
pub fn threat_level(value: &str) -> Result<(), String> {
    if !THREAT_LEVELS.contains(&value) {
        return Err(format!("threat_level '{value}' not in {THREAT_LEVELS:?}"));
    }
    Ok(())
}

/// Checks threat categories: bounded count and safe tokens.
pub fn threat_categories(values: &[String]) -> Result<(), String> {
    if values.len() > MAX_THREAT_CATEGORIES {
        return Err("too many threat categories".to_string());
    }
    for value in values {
        if value.is_empty()
            || value.len() > MAX_TOKEN_LEN
            || !value
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(format!(
                "threat category '{value}' must be lowercase [a-z0-9-]"
            ));
        }
    }
    Ok(())
}

/// Checks a client IP string.
pub fn client_ip(value: &str) -> Result<(), String> {
    if value.parse::<std::net::IpAddr>().is_ok() {
        Ok(())
    } else {
        Err(format!("client_ip '{value}' is not an IP address"))
    }
}

/// Checks a request path: bounded length, no control characters.
pub fn request_path(value: &str) -> Result<(), String> {
    if value.len() > MAX_PATH_LEN {
        return Err(format!("request_path exceeds {MAX_PATH_LEN} chars"));
    }
    if value.chars().any(char::is_control) {
        return Err("request_path contains control characters".to_string());
    }
    Ok(())
}

/// Checks an optional short free-text field (noise reason, vhost).
pub fn short_text(value: &str, name: &str) -> Result<(), String> {
    if value.len() > MAX_SHORT_TEXT_LEN {
        return Err(format!("{name} exceeds {MAX_SHORT_TEXT_LEN} chars"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{name} contains control characters"));
    }
    Ok(())
}

/// Validates an event timestamp against the acceptance window
/// (no more than 5 minutes in the future, no more than 30 days old).
pub fn timestamp(ts: DateTime<Utc>, now: DateTime<Utc>) -> Result<(), String> {
    let skew = (ts - now).num_seconds();
    if skew > MAX_FUTURE_SKEW_SECS {
        return Err(format!(
            "timestamp is {skew}s in the future (max {MAX_FUTURE_SKEW_SECS}s)"
        ));
    }
    let age = -(ts - now).num_seconds();
    let max_age_secs = MAX_PAST_AGE_DAYS * 24 * 3600;
    if age > max_age_secs {
        return Err(format!(
            "timestamp is {age}s old (max {max_age_secs}s = {MAX_PAST_AGE_DAYS} days)"
        ));
    }
    Ok(())
}

/// Normalizes a forwarded log message: strips the trailing newline, truncates
/// to `MAX_MESSAGE_BYTES` at a char boundary, and marks truncation.
#[must_use]
pub fn sanitize_message(raw: &str) -> String {
    let trimmed = raw.strip_suffix('\n').unwrap_or(raw);
    if trimmed.len() <= MAX_MESSAGE_BYTES {
        return trimmed.to_string();
    }
    // Truncate on a UTF-8 char boundary: walk back from the byte cap until
    // the slice is valid.
    let mut end = MAX_MESSAGE_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &trimmed[..end])
}

/// Most events accepted in one `SendTelemetry` call.
pub const MAX_TELEMETRY_EVENTS: usize = 500;

fn telemetry_app_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}$").expect("valid regex"))
}

/// Checks a telemetry app name (`choreagry`).
pub fn telemetry_app(value: &str) -> Result<(), String> {
    if !telemetry_app_re().is_match(value) {
        return Err(format!(
            "app '{value}' must match [a-z0-9][a-z0-9._-] and be 1..=64 chars"
        ));
    }
    Ok(())
}

/// Checks one relayed telemetry event against the same limits the
/// daemon's beacon route applies (a daemon is trusted to relay, not to be
/// correct). Never echoes label values in the error.
pub fn telemetry_event(
    event: &crate::hub::pb::TelemetryEvent,
    now: DateTime<Utc>,
) -> Result<(), String> {
    use crate::telemetry::envelope::{Limits, is_valid_key, is_valid_name, is_valid_session};
    use crate::telemetry::visitor::is_valid_visitor;
    let limits = Limits::default();
    telemetry_app(&event.app)?;
    if !is_valid_session(&event.session) {
        return Err("bad session id".into());
    }
    if !is_valid_name(&event.name, limits.max_name_len) {
        return Err("bad event name".into());
    }
    if event.app_version.is_empty()
        || event.app_version.len() > limits.max_version_len
        || event.app_version.chars().any(char::is_control)
    {
        return Err("bad app_version".into());
    }
    if event
        .visitor
        .as_deref()
        .is_some_and(|v| !is_valid_visitor(v))
    {
        return Err("bad visitor hash".into());
    }
    for family in [&event.browser, &event.os] {
        if family.is_empty() || family.len() > 16 || !family.bytes().all(|b| b.is_ascii_lowercase())
        {
            return Err("bad browser/os family".into());
        }
    }
    if event.labels.len() > limits.max_labels || event.measures.len() > limits.max_measures {
        return Err("too many labels or measures".into());
    }
    if event
        .labels
        .iter()
        .any(|(k, v)| !is_valid_key(k) || v.chars().count() > limits.max_label_chars)
    {
        return Err("bad label".into());
    }
    if event
        .measures
        .iter()
        .any(|(k, v)| !is_valid_key(k) || !v.is_finite())
    {
        return Err("bad measure".into());
    }
    let ts = Utc
        .timestamp_millis_opt(event.timestamp_ms)
        .single()
        .ok_or("bad timestamp")?;
    timestamp(ts, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 9, 9, 12, 0, 0).unwrap()
    }

    // ---- container / stream ----

    #[test]
    fn container_rules() {
        assert!(container("app").is_ok());
        assert!(container("my-app_1.2").is_ok());
        assert!(container("../etc/passwd").is_err());
        assert!(container("a b").is_err());
        assert!(container(&"x".repeat(65)).is_err());
    }

    #[test]
    fn stream_rules() {
        assert!(stream("stdout").is_ok());
        assert!(stream("stderr").is_ok());
        assert!(stream("STDOUT").is_err());
        assert!(stream("").is_err());
        assert!(stream("x").is_err());
    }

    // ---- timestamp ----

    #[test]
    fn timestamp_accepts_recent() {
        let past = now() - chrono::Duration::hours(1);
        assert!(timestamp(past, now()).is_ok());
        let future = now() + chrono::Duration::minutes(4);
        assert!(timestamp(future, now()).is_ok());
        assert!(timestamp(now(), now()).is_ok());
    }

    #[test]
    fn timestamp_rejects_far_future() {
        let future = now() + chrono::Duration::hours(2);
        assert!(timestamp(future, now()).is_err());
        let year = now() + chrono::Duration::days(365);
        assert!(timestamp(year, now()).is_err());
    }

    #[test]
    fn timestamp_rejects_stale() {
        let old = now() - chrono::Duration::days(31);
        assert!(timestamp(old, now()).is_err());
        let ok = now() - chrono::Duration::days(29);
        assert!(timestamp(ok, now()).is_ok());
    }

    // ---- message sanitization ----

    #[test]
    fn sanitize_strips_trailing_newline() {
        assert_eq!(sanitize_message("hello\n"), "hello");
        assert_eq!(sanitize_message("hello"), "hello");
    }

    #[test]
    fn sanitize_short_message_unchanged() {
        assert_eq!(sanitize_message("ok"), "ok");
    }

    #[test]
    fn sanitize_truncates_overlong_ascii() {
        let long = "x".repeat(MAX_MESSAGE_BYTES + 100);
        let out = sanitize_message(&long);
        // Truncated body + ellipsis marker.
        assert_eq!(out.len(), MAX_MESSAGE_BYTES + '…'.len_utf8());
        assert!(out.ends_with('…'));
    }

    #[test]
    fn sanitize_truncates_on_char_boundary() {
        // Fill with multi-byte chars so the byte cap lands mid-char.
        let long = "ü".repeat(MAX_MESSAGE_BYTES);
        let out = sanitize_message(&long);
        assert!(out.ends_with('…'));
        assert!(out.chars().all(|c| c == 'ü' || c == '…'));
    }

    // ---- parsed-entry field validators ----

    #[test]
    fn service_name_rules() {
        assert!(service_name("api.example.com").is_ok());
        assert!(service_name("auth.log").is_ok());
        assert!(service_name("").is_err());
        assert!(service_name("bad name").is_err());
        assert!(service_name("../etc").is_err());
        assert!(service_name(&"x".repeat(65)).is_err());
    }

    #[test]
    fn unit_type_rules() {
        assert!(unit_type("nginx-vhost").is_ok());
        assert!(unit_type("system-log").is_ok());
        assert!(unit_type("Docker").is_err());
        assert!(unit_type("has space").is_err());
        assert!(unit_type("").is_err());
    }

    #[test]
    fn level_and_threat_vocabularies() {
        assert!(level("security").is_ok());
        assert!(level("info").is_ok());
        assert!(level("SECURITY").is_err());
        assert!(level("bogus").is_err());
        assert!(threat_level("none").is_ok());
        assert!(threat_level("critical").is_ok());
        assert!(threat_level("extreme").is_err());
    }

    #[test]
    fn threat_categories_rules() {
        assert!(threat_categories(&["sql-injection".into(), "xss".into()]).is_ok());
        assert!(threat_categories(&[]).is_ok());
        assert!(threat_categories(&["SQLi".into()]).is_err());
        assert!(threat_categories(&["ok".repeat(70)]).is_err());
        let many = vec!["xss".to_string(); MAX_THREAT_CATEGORIES + 1];
        assert!(threat_categories(&many).is_err());
    }

    #[test]
    fn client_ip_and_path_rules() {
        assert!(client_ip("203.0.113.9").is_ok());
        assert!(client_ip("::1").is_ok());
        assert!(client_ip("not-an-ip").is_err());
        assert!(request_path("/users?id=1").is_ok());
        assert!(request_path(&"a".repeat(MAX_PATH_LEN + 1)).is_err());
        assert!(request_path("bad\npath").is_err());
    }

    #[test]
    fn short_text_rules() {
        assert!(short_text("health check", "noise_reason").is_ok());
        assert!(short_text(&"x".repeat(MAX_SHORT_TEXT_LEN + 1), "x").is_err());
        assert!(short_text("bad\0", "x").is_err());
    }
}
