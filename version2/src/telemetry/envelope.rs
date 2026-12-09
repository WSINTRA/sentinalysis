//! The page's beacon envelope (schema v1) and its validation.
//!
//! ```json
//! { "v": 1, "sid": "q7Z2mX0bYk4uTn1a", "seq": 0, "ver": "beta1+a1b2c3d", "t": 2050,
//!   "evs": [ { "k": "start", "t": 412, "dpr": 3, "src": { "s": "instagram", "c": "launch" } },
//!            { "k": "load", "t": 1900, "ok": true, "ms": { "wasm": 1020, "assets": 1880 } } ] }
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
//! - `k` is the event name. Every other field is flattened: numbers become
//!   measures, strings and booleans labels; one level of nesting becomes a
//!   dotted key (`ms.wasm`, `src.s`, `fps.p50`); an array of scalars becomes
//!   one comma-joined label (`eggs`). Deeper nesting is refused.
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
            max_labels: 24,
            max_measures: 24,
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
    /// A field with a bad key, a non-finite number or too deep nesting.
    BadField,
    TooManyLabels,
    TooManyMeasures,
    OverBatchCap,
}

impl Dropped {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::BadName => "bad_name",
            Self::BadField => "bad_field",
            Self::TooManyLabels => "too_many_labels",
            Self::TooManyMeasures => "too_many_measures",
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

/// A label or measure key: a field name `[a-z][a-z0-9_]*`, optionally
/// followed by one `.` and a child name `[a-z0-9_]+` (`ms.wasm`,
/// `errs.9f3c21aa`); 48 bytes at most.
#[must_use]
pub fn is_valid_key(key: &str) -> bool {
    let (field, child) = match key.split_once('.') {
        Some((f, c)) => (f, Some(c)),
        None => (key, None),
    };
    let word = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    key.len() <= 48
        && field.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && word(field)
        && child.is_none_or(word)
}

type Checked = (String, i64, BTreeMap<String, f64>, BTreeMap<String, String>);

fn validate_event(
    raw: Value,
    batch_t: Option<f64>,
    ctx: &EdgeContext<'_>,
    limits: &Limits,
) -> Result<Checked, Dropped> {
    let Value::Object(mut fields) = raw else {
        return Err(Dropped::Malformed);
    };
    let Some(Value::String(name)) = fields.remove("k") else {
        return Err(Dropped::Malformed);
    };
    if !is_valid_name(&name, limits.max_name_len) {
        return Err(Dropped::BadName);
    }
    let event_t = match fields.remove("t") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => n.as_f64(),
        Some(_) => return Err(Dropped::Malformed),
    };
    let mut flat = Flat::default();
    for (key, value) in fields {
        if !is_valid_key(&key) || key.contains('.') {
            return Err(Dropped::BadField);
        }
        match value {
            Value::Object(children) => {
                for (child, value) in children {
                    let dotted = format!("{key}.{child}");
                    if !is_valid_key(&dotted) || matches!(value, Value::Object(_)) {
                        return Err(Dropped::BadField);
                    }
                    flat.add(dotted, value, limits)?;
                }
            }
            value => flat.add(key, value, limits)?,
        }
    }
    if flat.labels.len() > limits.max_labels {
        return Err(Dropped::TooManyLabels);
    }
    if flat.measures.len() > limits.max_measures {
        return Err(Dropped::TooManyMeasures);
    }
    let timestamp_ms = ctx.received_ms - age_ms(batch_t, event_t, limits.max_age_ms);
    Ok((name, timestamp_ms, flat.measures, flat.labels))
}

#[derive(Default)]
struct Flat {
    measures: BTreeMap<String, f64>,
    labels: BTreeMap<String, String>,
}

impl Flat {
    fn add(&mut self, key: String, value: Value, limits: &Limits) -> Result<(), Dropped> {
        let cut = |s: &str| s.chars().take(limits.max_label_chars).collect::<String>();
        match value {
            Value::Null => {}
            Value::Number(n) => {
                let x = n
                    .as_f64()
                    .filter(|x| x.is_finite())
                    .ok_or(Dropped::BadField)?;
                self.measures.insert(key, x);
            }
            Value::Bool(b) => {
                self.labels.insert(key, b.to_string());
            }
            Value::String(s) => {
                self.labels.insert(key, cut(&s));
            }
            Value::Array(items) => {
                let mut parts = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Value::String(s) => parts.push(s),
                        Value::Number(n) => parts.push(n.to_string()),
                        Value::Bool(b) => parts.push(b.to_string()),
                        _ => return Err(Dropped::BadField),
                    }
                }
                self.labels.insert(key, cut(&parts.join(",")));
            }
            Value::Object(_) => return Err(Dropped::BadField),
        }
        Ok(())
    }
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
    fn test_plan_shaped_events_flattened() {
        let out = run(&batch(&json!([
            { "k": "start", "t": 4_000, "dpr": 2, "src": { "s": "instagram", "ref": "l.instagram.com" } },
            { "k": "load", "t": 5_000, "ok": true, "ms": { "wasm": 4020, "assets": 9100 } },
            { "k": "end", "t": 9_000, "eggs": ["clocks", "derby"], "errs": { "9f3c21aa": 3 } }
        ])))
        .unwrap();
        assert!(out.dropped.is_empty(), "{:?}", out.dropped);
        let start = &out.events[0];
        assert_eq!(start.name, "start");
        assert!((start.measures["dpr"] - 2.0).abs() < f64::EPSILON);
        assert_eq!(start.labels["src.s"], "instagram");
        assert_eq!(start.labels["src.ref"], "l.instagram.com");
        assert_eq!(start.timestamp_ms, RECEIVED - 6_000);
        assert_eq!((start.seq, start.idx), (Some(2), 0));
        assert_eq!(start.visitor.as_deref(), Some("0123456789abcdef"));
        assert_eq!(
            (start.browser.as_str(), start.os.as_str()),
            ("chrome", "ios")
        );
        let load = &out.events[1];
        assert_eq!(load.labels["ok"], "true");
        assert!((load.measures["ms.assets"] - 9100.0).abs() < f64::EPSILON);
        let end = &out.events[2];
        assert_eq!(end.labels["eggs"], "clocks,derby");
        assert!((end.measures["errs.9f3c21aa"] - 3.0).abs() < f64::EPSILON);
        assert_eq!(end.idx, 2);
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
            (0..25).map(|i| (format!("k{i}"), json!(1))).collect();
        let many_labels: serde_json::Map<String, Value> =
            (0..25).map(|i| (format!("k{i}"), json!("x"))).collect();
        let out = run(&batch(&json!([
            { "k": "ok" },
            "not an object",
            { "t": 5 },
            { "k": "Bad Name" },
            { "k": "ok", "Bad": "x" },
            { "k": "ok", "a": { "b": { "c": 1 } } },
            { "k": "ok", "a": [ { "b": 1 } ] },
            { "k": "ok", "t": "soon" },
            Value::Object({ let mut m = many_labels; m.insert("k".into(), json!("ok")); m }),
            Value::Object({ let mut m = many; m.insert("k".into(), json!("ok")); m }),
        ])))
        .unwrap();
        assert_eq!(out.events.len(), 1);
        assert_eq!(
            out.dropped,
            vec![
                Dropped::Malformed,
                Dropped::Malformed,
                Dropped::BadName,
                Dropped::BadField,
                Dropped::BadField,
                Dropped::BadField,
                Dropped::Malformed,
                Dropped::TooManyLabels,
                Dropped::TooManyMeasures,
            ]
        );
    }

    #[test]
    fn test_keys_allow_one_dotted_level() {
        assert!(is_valid_key("ms.wasm"));
        assert!(is_valid_key("errs.9f3c21aa"));
        assert!(!is_valid_key("9lives"));
        assert!(!is_valid_key("a.b.c"));
        assert!(!is_valid_key("a."));
        assert!(!is_valid_key("Ref"));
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
            "evs": [ { "k": "err", "msg": "x".repeat(500) } ] }))
        .unwrap();
        assert_eq!(out.events[0].labels["msg"].len(), 200);
        assert_eq!(out.events[0].app_version, "unknown");
    }
}
