//! Limits of the `sentinel.v1` wire protocol that both roles agree on.
//!
//! The hub refuses requests over these sizes; the daemon sizes its batches
//! to fit. Neither role owns them, so they live here rather than in
//! `hub` or `daemon`.

/// Maximum log lines (raw plus parsed) accepted per `SendLogs` request.
pub const MAX_LINES_PER_REQUEST: usize = 1000;
/// Most events accepted in one `SendTelemetry` call.
pub const MAX_TELEMETRY_EVENTS: usize = 500;
/// Most bytes of one log message the hub keeps. The daemon cuts longer
/// messages before sending, so one line cannot make a request too large.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;
/// Most bytes of a request path the hub keeps.
pub const MAX_REQUEST_PATH_BYTES: usize = 2048;
/// Largest request body the daemon builds. The hub's message decoder
/// accepts 4 MiB, so a batch within this bound is never refused for its size.
pub const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024;

/// `value` cut to at most `max_bytes`, on a UTF-8 character boundary.
#[must_use]
pub fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// `value` cut to at most `max_bytes`, ending in `…` when anything was cut.
#[must_use]
pub fn clamp_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let marker = '…';
    format!(
        "{}{marker}",
        truncate_utf8(value, max_bytes.saturating_sub(marker.len_utf8()))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_truncate_utf8_short_value_is_unchanged() {
        assert_eq!(truncate_utf8("hello", 5), "hello");
        assert_eq!(truncate_utf8("hello", 4), "hell");
    }

    #[test]
    fn test_truncate_utf8_cuts_on_a_character_boundary() {
        let text = "ü".repeat(10);
        assert_eq!(truncate_utf8(&text, 7), &"ü".repeat(3));
        assert_eq!(truncate_utf8("é", 0), "");
    }

    #[test]
    fn test_clamp_utf8_marks_only_actual_cuts() {
        assert_eq!(clamp_utf8("short", 10), "short");
        assert_eq!(clamp_utf8("exact", 5), "exact");
        let clamped = clamp_utf8(&"x".repeat(100), 10);
        assert_eq!(clamped, format!("{}…", "x".repeat(7)));
        assert!(clamped.len() <= 10);
    }
}
