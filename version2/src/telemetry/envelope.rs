//! The page's beacon envelope (schema v1) and its validation.
//!
//! ```json
//! { "v": 1, "sid": "q7Z2mX0bYk4uTn1a", "seq": 0, "ver": "beta1+a1b2c3d", "t": 2050,
//!   "evs": [ { "k": "start", "t": 412, "m": { "dpr": 3 }, "l": { "ref": "ig" } } ] }
//! ```
//!
//! - `v` must be 1. `sid` is random per page load (8–64 of `[A-Za-z0-9_-]`;
//!   Chore-A-Gry sends 16 base62), never stored by the page. `seq` counts the
//!   session's batches from 0; with an event's position it makes a retried
//!   beacon a duplicate the hub ignores.
//! - `t` (batch) and `t` (event) are the page's milliseconds since load
//!   (`performance.now()`). The page's wall clock is never trusted: an
//!   event's time is the receive time minus `(batch t − event t)`, clamped
//!   to `[0, 6 h]`.
//! - `k` is the event name; `m` numeric measures; `l` string labels.
//!
//! One bad event is dropped and counted; a bad envelope refuses the batch.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

/// The only envelope version accepted.
pub const SCHEMA_VERSION: u64 = 1;

/// Size and count limits. The defaults are the documented client contract
/// (`docs/telemetry-client.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Events kept per batch; the rest are dropped as `over_batch_cap`.
    pub max_events: usize,
    pub max_labels: usize,
    pub max_measures: usize,
    /// Longer label values are cut to this many characters.
    pub max_label_chars: usize,
    pub max_name_len: usize,
    pub max_version_len: usize,
    /// How far back from receipt an event may be placed.
    pub max_age_ms: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_events: 30,
            max_labels: 16,
            max_measures: 16,
            max_label_chars: 200,
            max_name_len: 32,
            max_version_len: 40,
            max_age_ms: 6 * 60 * 60 * 1000,
        }
    }
}

/// One validated event, ready to forward. No field can hold an address or
/// a user-agent string.
#[derive(Debug, Clone, PartialEq)]
pub struct BeaconEvent {
    pub app: String,
    pub session: String,
    pub seq: Option<u32>,
    pub idx: u32,
    pub name: String,
    pub timestamp_ms: i64,
    pub app_version: String,
    pub visitor: Option<String>,
    pub browser: String,
    pub os: String,
    pub bot: bool,
    pub measures: BTreeMap<String, f64>,
    pub labels: BTreeMap<String, String>,
}

/// What the edge (the daemon) derived from the request, applied to every
/// event of the batch.
#[derive(Debug, Clone, Copy)]
pub struct EdgeContext<'a> {
    pub app: &'a str,
    pub received_ms: i64,
    pub visitor: Option<&'a str>,
    pub browser: &'a str,
    pub os: &'a str,
    pub bot: bool,
}

/// Why a whole batch was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    BadJson,
    UnsupportedVersion,
    BadSession,
    BadAppVersion,
}

impl Refused {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadJson => "bad_json",
            Self::UnsupportedVersion => "unsupported_version",
            Self::BadSession => "bad_session",
            Self::BadAppVersion => "bad_app_version",
        }
    }
}

/// Why one event was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    Malformed,
    BadName,
    TooManyLabels,
    BadLabel,
    TooManyMeasures,
    BadMeasure,
    OverBatchCap,
}

impl Dropped {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::BadName => "bad_name",
            Self::TooManyLabels => "too_many_labels",
            Self::BadLabel => "bad_label",
            Self::TooManyMeasures => "too_many_measures",
            Self::BadMeasure => "bad_measure",
            Self::OverBatchCap => "over_batch_cap",
        }
    }
}

/// The envelope as sent. Events stay raw so each is judged on its own.
#[derive(Debug, Deserialize)]
pub struct Envelope {
    pub sid: String,
    #[serde(default)]
    pub seq: Option<u32>,
    #[serde(default)]
    pub ver: String,
    #[serde(default)]
    pub t: Option<f64>,
    #[serde(default)]
    pub evs: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct WireEvent {
    k: String,
    #[serde(default)]
    t: Option<f64>,
    #[serde(default)]
    m: BTreeMap<String, Value>,
    #[serde(default)]
    l: BTreeMap<String, Value>,
}

/// Parses a body (any content type: `sendBeacon` may send `text/plain`).
///
/// # Errors
/// [`Refused`] for a body that is not a v1 envelope.
pub fn parse_envelope(body: &[u8]) -> Result<Envelope, Refused> {
    let value: Value = serde_json::from_slice(body).map_err(|_| Refused::BadJson)?;
    match value.get("v").and_then(Value::as_u64) {
        Some(SCHEMA_VERSION) => {}
        Some(_) => return Err(Refused::UnsupportedVersion),
        None => return Err(Refused::BadJson),
    }
    serde_json::from_value(value).map_err(|_| Refused::BadJson)
}

/// The events worth forwarding, and why the rest were dropped.
#[derive(Debug, Clone, PartialEq)]
pub struct Validated {
    pub events: Vec<BeaconEvent>,
    pub dropped: Vec<Dropped>,
}

/// Checks the envelope and each event against `limits`.
///
/// # Errors
/// [`Refused`] for a bad session id or app version.
pub fn validate_envelope(
    envelope: Envelope,
    ctx: &EdgeContext<'_>,
    limits: &Limits,
) -> Result<Validated, Refused> {
    if !is_valid_session(&envelope.sid) {
        return Err(Refused::BadSession);
    }
    let version = valid_version(&envelope.ver, limits).ok_or(Refused::BadAppVersion)?;
    let mut out = Validated {
        events: Vec::new(),
        dropped: Vec::new(),
    };
    for (idx, raw) in envelope.evs.into_iter().enumerate() {
        if idx >= limits.max_events {
            out.dropped.push(Dropped::OverBatchCap);
            continue;
        }
        match validate_event(raw, envelope.t, ctx, limits) {
            Ok((name, timestamp_ms, measures, labels)) => out.events.push(BeaconEvent {
                app: ctx.app.to_string(),
                session: envelope.sid.clone(),
                seq: envelope.seq,
                idx: u32::try_from(idx).unwrap_or(u32::MAX),
                name,
                timestamp_ms,
                app_version: version.clone(),
                visitor: ctx.visitor.map(str::to_string),
                browser: ctx.browser.to_string(),
                os: ctx.os.to_string(),
                bot: ctx.bot,
                measures,
                labels,
            }),
            Err(why) => out.dropped.push(why),
        }
    }
    Ok(out)
}

/// A session id is 8–64 of `[A-Za-z0-9_-]`.
#[must_use]
pub fn is_valid_session(sid: &str) -> bool {
    (8..=64).contains(&sid.len())
        && sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// An empty version is `unknown`; a long one or one with control
/// characters is refused.
fn valid_version(ver: &str, limits: &Limits) -> Option<String> {
    let ver = ver.trim();
    if ver.len() > limits.max_version_len || ver.chars().any(char::is_control) {
        return None;
    }
    Some(if ver.is_empty() {
        "unknown".into()
    } else {
        ver.into()
    })
}

/// An event name is `[a-z][a-z0-9_.:-]*`, at most `max_len` bytes.
#[must_use]
pub fn is_valid_name(name: &str, max_len: usize) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_lowercase())
        && name.len() <= max_len
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
        })
}

/// A label or measure key is `[a-z][a-z0-9_]{0,31}`.
#[must_use]
pub fn is_valid_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_lowercase())
        && key.len() <= 32
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

type Checked = (String, i64, BTreeMap<String, f64>, BTreeMap<String, String>);

fn validate_event(
    raw: Value,
    batch_t: Option<f64>,
    ctx: &EdgeContext<'_>,
    limits: &Limits,
) -> Result<Checked, Dropped> {
    let ev: WireEvent = serde_json::from_value(raw).map_err(|_| Dropped::Malformed)?;
    if !is_valid_name(&ev.k, limits.max_name_len) {
        return Err(Dropped::BadName);
    }
    let labels = labels_of(ev.l, limits)?;
    let measures = measures_of(ev.m, limits)?;
    let timestamp_ms = ctx.received_ms - age_ms(batch_t, ev.t, limits.max_age_ms);
    Ok((ev.k, timestamp_ms, measures, labels))
}

fn labels_of(
    raw: BTreeMap<String, Value>,
    limits: &Limits,
) -> Result<BTreeMap<String, String>, Dropped> {
    if raw.len() > limits.max_labels {
        return Err(Dropped::TooManyLabels);
    }
    let mut labels = BTreeMap::new();
    for (key, value) in raw {
        if !is_valid_key(&key) {
            return Err(Dropped::BadLabel);
        }
        let text = match value {
            Value::Null => continue,
            Value::String(s) => s,
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Array(_) | Value::Object(_) => return Err(Dropped::BadLabel),
        };
        labels.insert(key, text.chars().take(limits.max_label_chars).collect());
    }
    Ok(labels)
}

fn measures_of(
    raw: BTreeMap<String, Value>,
    limits: &Limits,
) -> Result<BTreeMap<String, f64>, Dropped> {
    if raw.len() > limits.max_measures {
        return Err(Dropped::TooManyMeasures);
    }
    let mut measures = BTreeMap::new();
    for (key, value) in raw {
        if !is_valid_key(&key) {
            return Err(Dropped::BadMeasure);
        }
        let x = match value {
            Value::Null => continue,
            Value::Bool(b) => f64::from(u8::from(b)),
            Value::Number(n) => n.as_f64().ok_or(Dropped::BadMeasure)?,
            _ => return Err(Dropped::BadMeasure),
        };
        if !x.is_finite() {
            return Err(Dropped::BadMeasure);
        }
        measures.insert(key, x);
    }
    Ok(measures)
}

/// The client's relative age of an event, clamped to `[0, max_age_ms]`.
fn age_ms(batch_t: Option<f64>, event_t: Option<f64>, max_age_ms: i64) -> i64 {
    match (batch_t, event_t) {
        (Some(sent), Some(at)) if sent.is_finite() && at.is_finite() => {
            // Clamped in float space first, so the cast is always in range.
            (sent - at).round().clamp(0.0, max_age_ms as f64) as i64
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const RECEIVED: i64 = 1_765_281_600_000;

    fn run(body: &Value) -> Result<Validated, Refused> {
        let ctx = EdgeContext {
            app: "choreagry",
            received_ms: RECEIVED,
            visitor: Some("0123456789abcdef"),
            browser: "chrome",
            os: "ios",
            bot: false,
        };
        validate_envelope(
            parse_envelope(body.to_string().as_bytes())?,
            &ctx,
            &Limits::default(),
        )
    }

    fn batch(evs: &Value) -> Value {
        json!({ "v": 1, "sid": "q7Z2mX0bYk4uTn1a", "seq": 2, "ver": "beta1", "t": 10_000, "evs": evs })
    }

    #[test]
    fn test_valid_event_kept_with_edge_fields_and_relative_time() {
        let out = run(&batch(&json!([
            { "k": "start", "t": 4_000, "m": { "load_s": 4.2, "ret": true }, "l": { "ref": "ig", "dpr": 2 } }
        ])))
        .unwrap();
        assert!(out.dropped.is_empty());
        let e = &out.events[0];
        assert_eq!(e.name, "start");
        assert!((e.measures["load_s"] - 4.2).abs() < f64::EPSILON);
        assert!((e.measures["ret"] - 1.0).abs() < f64::EPSILON);
        assert_eq!(e.labels["ref"], "ig");
        assert_eq!(e.labels["dpr"], "2");
        assert_eq!(e.timestamp_ms, RECEIVED - 6_000);
        assert_eq!((e.seq, e.idx), (Some(2), 0));
        assert_eq!(e.visitor.as_deref(), Some("0123456789abcdef"));
        assert_eq!((e.browser.as_str(), e.os.as_str()), ("chrome", "ios"));
    }

    #[test]
    fn test_event_time_clamped_never_future_never_over_six_hours() {
        assert_eq!(age_ms(Some(1.0), Some(5.0), 1000), 0);
        assert_eq!(age_ms(Some(1e15), Some(0.0), 1000), 1000);
        assert_eq!(age_ms(None, Some(5.0), 1000), 0);
        assert_eq!(age_ms(Some(f64::NAN), Some(5.0), 1000), 0);
    }

    #[test]
    fn test_bad_envelopes_refused() {
        assert_eq!(parse_envelope(b"not json").unwrap_err(), Refused::BadJson);
        assert_eq!(
            run(&json!({ "v": 2, "sid": "q7Z2mX0bYk4uTn1a", "evs": [] })).unwrap_err(),
            Refused::UnsupportedVersion
        );
        assert_eq!(
            run(&json!({ "sid": "q7Z2mX0bYk4uTn1a", "evs": [] })).unwrap_err(),
            Refused::BadJson
        );
        assert_eq!(
            run(&json!({ "v": 1, "sid": "short", "evs": [] })).unwrap_err(),
            Refused::BadSession
        );
        assert_eq!(
            run(&json!({ "v": 1, "sid": "q7Z2mX0bYk4uTn1a", "ver": "x\ny", "evs": [] }))
                .unwrap_err(),
            Refused::BadAppVersion
        );
    }

    #[test]
    fn test_bad_events_dropped_with_reason_rest_kept() {
        let many: serde_json::Map<String, Value> =
            (0..17).map(|i| (format!("k{i}"), json!(1))).collect();
        let out = run(&batch(&json!([
            { "k": "ok" },
            "not an object",
            { "k": "Bad Name" },
            { "k": "ok", "l": { "Bad": "x" } },
            { "k": "ok", "l": { "x": { "nested": 1 } } },
            { "k": "ok", "l": many.clone() },
            { "k": "ok", "m": many },
            { "k": "ok", "m": { "x": "1" } },
        ])))
        .unwrap();
        assert_eq!(out.events.len(), 1);
        assert_eq!(
            out.dropped,
            vec![
                Dropped::Malformed,
                Dropped::BadName,
                Dropped::BadLabel,
                Dropped::BadLabel,
                Dropped::TooManyLabels,
                Dropped::TooManyMeasures,
                Dropped::BadMeasure,
            ]
        );
    }

    #[test]
    fn test_events_over_cap_dropped() {
        let evs: Vec<Value> = (0..35).map(|_| json!({ "k": "tick" })).collect();
        let out = run(&batch(&Value::Array(evs))).unwrap();
        assert_eq!(out.events.len(), 30);
        assert_eq!(out.dropped, vec![Dropped::OverBatchCap; 5]);
    }

    #[test]
    fn test_long_label_cut_and_empty_version_unknown() {
        let out = run(&json!({ "v": 1, "sid": "q7Z2mX0bYk4uTn1a",
            "evs": [ { "k": "err", "l": { "msg": "x".repeat(500) } } ] }))
        .unwrap();
        assert_eq!(out.events[0].labels["msg"].len(), 200);
        assert_eq!(out.events[0].app_version, "unknown");
    }
}
