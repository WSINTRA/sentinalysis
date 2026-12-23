//! Window and parameter validation shared by the read endpoints.
//!
//! Every window is UTC: `days` counts back from now, or `from`/`to` are
//! inclusive UTC dates. Bad parameters are refused with a message before
//! any query runs.

use chrono::{DateTime, Duration, NaiveDate, NaiveTime, Utc};
use serde::Deserialize;
use uuid::Uuid;

/// Longest window the telemetry insights endpoint serves.
pub const MAX_DAYS: i64 = 366;
/// Longest window the operational endpoints serve.
pub const MAX_OPS_DAYS: i64 = 30;
/// Longest window a log text search may span.
pub const MAX_SEARCH_DAYS: i64 = 7;
/// Longest accepted search string, in characters.
pub const MAX_SEARCH_CHARS: usize = 200;
/// Longest accepted raw-event name filter (the stored name rule).
pub const MAX_EVENT_NAME_CHARS: usize = 32;
/// Longest page the raw events endpoint serves.
pub const MAX_EVENT_LIMIT: i64 = 500;
/// Default page size for raw events.
pub const DEFAULT_EVENT_LIMIT: i64 = 200;
/// Stored `log_entries.level` vocabulary.
pub const LEVELS: [&str; 6] = ["debug", "info", "warn", "error", "critical", "security"];
/// Stored `log_entries.threat_level` vocabulary.
pub const THREAT_LEVELS: [&str; 5] = ["none", "low", "medium", "high", "critical"];
/// Service names follow the hub's rule for vhosts and containers.
const MAX_SERVICE_CHARS: usize = 64;
/// Hostnames come from key rows: printable text up to this length.
const MAX_HOST_CHARS: usize = 128;

/// The telemetry insights query (`?app=demo-game&days=7`, or
/// `?app=…&from=2026-12-01&to=2026-12-08`).
#[derive(Debug, Deserialize)]
pub struct InsightsQuery {
    pub app: String,
    pub days: Option<i64>,
    pub from: Option<NaiveDate>,
    pub to: Option<NaiveDate>,
}

impl InsightsQuery {
    /// The `[from, to)` window, or why it is refused.
    ///
    /// # Errors
    /// A message for a bad app or window.
    pub fn window(&self, now: DateTime<Utc>) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
        sentinel::telemetry::validate_app_name(&self.app)?;
        window(self.days, self.from, self.to, 7, MAX_DAYS, now)
    }
}

/// The raw events endpoint's resolved query: the `[from, to)` window, the
/// validated name filter and the page size.
pub type EventsWindow = (DateTime<Utc>, DateTime<Utc>, Option<String>, i64);

/// The raw telemetry events query (`?app=…&days=7[&name=read][&limit=200]`).
#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    pub app: String,
    pub days: Option<i64>,
    pub from: Option<NaiveDate>,
    pub to: Option<NaiveDate>,
    pub name: Option<String>,
    pub limit: Option<i64>,
}

impl EventsQuery {
    /// The `[from, to)` window, the validated name filter and the page
    /// size, or why they are refused.
    ///
    /// # Errors
    /// A message for a bad app, window, name or limit.
    pub fn window(&self, now: DateTime<Utc>) -> Result<EventsWindow, String> {
        sentinel::telemetry::validate_app_name(&self.app)?;
        let (from, to) = window(self.days, self.from, self.to, 7, MAX_DAYS, now)?;
        let name = match self.name.as_deref() {
            None => None,
            Some(name) => {
                let name = name.trim();
                if !sentinel::telemetry::envelope::is_valid_name(name, MAX_EVENT_NAME_CHARS) {
                    return Err(format!(
                        "name must match [a-z][a-z0-9_.:-]* and be 1..={MAX_EVENT_NAME_CHARS} characters"
                    ));
                }
                Some(name.to_string())
            }
        };
        let limit = self.limit.unwrap_or(DEFAULT_EVENT_LIMIT);
        if !(1..=MAX_EVENT_LIMIT).contains(&limit) {
            return Err(format!("limit must be 1..={MAX_EVENT_LIMIT}"));
        }
        Ok((from, to, name, limit))
    }
}

/// Resolves `[from, to)`: `days` back from `now`, or the inclusive UTC
/// dates `from`..=`to`. `days` defaults to `default_days` and is
/// `1..=max_days`; the window is at most `max_days` long, and `from` must
/// precede `to`.
///
/// # Errors
/// A message for a bad window.
pub fn window(
    days: Option<i64>,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    default_days: i64,
    max_days: i64,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
    let (from, to) = match (from, to, days) {
        (Some(from), Some(to), None) => {
            let next = to
                .checked_add_signed(Duration::days(1))
                .ok_or_else(|| "to is out of range".to_string())?;
            (
                from.and_time(NaiveTime::MIN).and_utc(),
                next.and_time(NaiveTime::MIN).and_utc(),
            )
        }
        (None, None, days) => {
            let days = days.unwrap_or(default_days);
            if !(1..=max_days).contains(&days) {
                return Err(format!("days must be 1..={max_days}"));
            }
            (now - Duration::days(days), now)
        }
        _ => return Err("give either days, or both from and to".into()),
    };
    if from >= to || to - from > Duration::days(max_days) {
        return Err(format!(
            "window must be 1..={max_days} days, from before to"
        ));
    }
    Ok((from, to))
}

/// Checks a host name from the URL: non-empty, bounded, no control
/// characters. Hostnames come from key rows, so the rule is printable
/// text rather than a DNS charset.
///
/// # Errors
/// A message for a bad host name.
pub fn host(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > MAX_HOST_CHARS {
        return Err(format!("host must be 1..={MAX_HOST_CHARS} characters"));
    }
    if value.chars().any(char::is_control) {
        return Err("host contains control characters".into());
    }
    Ok(value.to_string())
}

/// Checks a service name (vhost or container): `[A-Za-z0-9._-]`,
/// 1..=64 characters, the hub's rule for service identities.
///
/// # Errors
/// A message for a bad service name.
pub fn service(value: &str) -> Result<String, String> {
    let ok = !value.is_empty()
        && value.chars().count() <= MAX_SERVICE_CHARS
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !ok {
        return Err(format!(
            "service must match [A-Za-z0-9._-] and be 1..={MAX_SERVICE_CHARS} characters"
        ));
    }
    Ok(value.to_string())
}

/// Checks a stored log level against the vocabulary.
///
/// # Errors
/// A message for an unknown level.
pub fn level(value: &str) -> Result<String, String> {
    if LEVELS.contains(&value) {
        Ok(value.to_string())
    } else {
        Err(format!("level must be one of {}", LEVELS.join(", ")))
    }
}

/// Checks a stored threat level against the vocabulary.
///
/// # Errors
/// A message for an unknown threat level.
pub fn threat_level(value: &str) -> Result<String, String> {
    if THREAT_LEVELS.contains(&value) {
        Ok(value.to_string())
    } else {
        Err(format!(
            "threat must be one of {}",
            THREAT_LEVELS.join(", ")
        ))
    }
}

/// Checks a search string: trimmed, non-empty, at most
/// [`MAX_SEARCH_CHARS`] characters, no control characters.
///
/// # Errors
/// A message for a bad search string.
pub fn search(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > MAX_SEARCH_CHARS {
        return Err(format!("q must be 1..={MAX_SEARCH_CHARS} characters"));
    }
    if value.chars().any(char::is_control) {
        return Err("q contains control characters".into());
    }
    Ok(value.to_string())
}

/// Encodes a keyset cursor `(timestamp, id)` as `next_before`.
#[must_use]
pub fn encode_cursor(timestamp: DateTime<Utc>, id: Uuid) -> String {
    use base64::Engine as _;
    let raw = format!("{}:{id}", timestamp.timestamp_millis());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

/// Decodes a `before` cursor: `(timestamp, id)` of the last row of the
/// previous page.
///
/// # Errors
/// A message when the cursor is malformed.
pub fn decode_cursor(value: &str) -> Result<(DateTime<Utc>, Uuid), String> {
    use base64::Engine as _;
    let bad = || "invalid cursor".to_string();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value.trim())
        .map_err(|_| bad())?;
    let text = String::from_utf8(bytes).map_err(|_| bad())?;
    let (ms, id) = text.split_once(':').ok_or_else(bad)?;
    let ms: i64 = ms.parse().map_err(|_| bad())?;
    let id = Uuid::parse_str(id).map_err(|_| bad())?;
    let timestamp = DateTime::from_timestamp_millis(ms).ok_or_else(bad)?;
    Ok((timestamp, id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap()
    }

    fn q(days: Option<i64>, from: Option<&str>, to: Option<&str>) -> InsightsQuery {
        InsightsQuery {
            app: "demo-game".into(),
            days,
            from: from.map(|d| d.parse().unwrap()),
            to: to.map(|d| d.parse().unwrap()),
        }
    }

    fn events(name: Option<&str>, limit: Option<i64>) -> EventsQuery {
        EventsQuery {
            app: "demo-game".into(),
            days: None,
            from: None,
            to: None,
            name: name.map(str::to_string),
            limit,
        }
    }

    #[test]
    fn test_window_days_and_dates() {
        let (from, to) = q(None, None, None).window(now()).unwrap();
        assert_eq!((to - from).num_days(), 7);
        let (from, to) = q(None, Some("2026-12-01"), Some("2026-12-01"))
            .window(now())
            .unwrap();
        assert_eq!((to - from).num_hours(), 24);
        assert!(q(Some(0), None, None).window(now()).is_err());
        assert!(q(Some(400), None, None).window(now()).is_err());
        assert!(q(Some(3), Some("2026-12-01"), None).window(now()).is_err());
        assert!(
            q(None, Some("2026-12-05"), Some("2026-12-01"))
                .window(now())
                .is_err()
        );
        let mut bad = q(None, None, None);
        bad.app = "Bad App".into();
        assert!(bad.window(now()).is_err());
    }

    #[test]
    fn test_events_query_name_and_limit() {
        let (from, to, name, limit) = events(None, None).window(now()).unwrap();
        assert_eq!((to - from).num_days(), 7);
        assert_eq!(name, None);
        assert_eq!(limit, DEFAULT_EVENT_LIMIT);
        let (_, _, name, limit) = events(Some(" read "), Some(50)).window(now()).unwrap();
        assert_eq!(name.as_deref(), Some("read"));
        assert_eq!(limit, 50);
        assert!(events(Some("Read"), None).window(now()).is_err());
        assert!(events(Some(""), None).window(now()).is_err());
        assert!(
            events(Some(&"x".repeat(MAX_EVENT_NAME_CHARS + 1)), None)
                .window(now())
                .is_err()
        );
        assert!(events(None, Some(0)).window(now()).is_err());
        assert!(
            events(None, Some(MAX_EVENT_LIMIT + 1))
                .window(now())
                .is_err()
        );
        assert!(events(None, Some(MAX_EVENT_LIMIT)).window(now()).is_ok());
    }

    #[test]
    fn test_window_ops_bounds_and_overflow() {
        // Default is one day; more than 30 days is refused.
        let (from, to) = window(None, None, None, 1, MAX_OPS_DAYS, now()).unwrap();
        assert_eq!((to - from).num_days(), 1);
        assert!(window(Some(31), None, None, 1, MAX_OPS_DAYS, now()).is_err());
        assert!(window(Some(30), None, None, 1, MAX_OPS_DAYS, now()).is_ok());
        // A date whose next day overflows is refused, not a panic.
        let max = NaiveDate::MAX;
        assert!(window(None, Some(max), Some(max), 1, MAX_OPS_DAYS, now()).is_err());
    }

    #[test]
    fn test_host_service_level_and_threat_validation() {
        assert_eq!(host(" 198.51.100.13 ").unwrap(), "198.51.100.13");
        assert!(host("").is_err());
        assert!(host(&"h".repeat(129)).is_err());
        assert!(host("bad\nhost").is_err());

        assert_eq!(service("shop.example.com").unwrap(), "shop.example.com");
        assert!(service("my-app_1.2").is_ok());
        assert!(service("../etc").is_err());
        assert!(service("a b").is_err());
        assert!(service(&"s".repeat(65)).is_err());

        assert!(level("security").is_ok());
        assert!(level("SECURITY").is_err());
        assert!(threat_level("high").is_ok());
        assert!(threat_level("extreme").is_err());
    }

    #[test]
    fn test_search_validation() {
        assert_eq!(search("  login ").unwrap(), "login");
        assert!(search("   ").is_err());
        assert!(search(&"x".repeat(MAX_SEARCH_CHARS + 1)).is_err());
        assert!(search("bad\u{7}bell").is_err());
    }

    #[test]
    fn test_cursor_roundtrip_and_rejects_garbage() {
        let ts = Utc.timestamp_millis_opt(1_800_000_000_123).unwrap();
        let id = Uuid::new_v4();
        let cursor = encode_cursor(ts, id);
        assert_eq!(decode_cursor(&cursor).unwrap(), (ts, id));
        assert!(decode_cursor("not-a-cursor").is_err());
        assert!(decode_cursor("").is_err());
        let wrong_shape = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            "123:not-a-uuid",
        );
        assert!(decode_cursor(&wrong_shape).is_err());
    }
}
