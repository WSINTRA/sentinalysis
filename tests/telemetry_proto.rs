//! The `SendTelemetry` wire contract: round-trips through protobuf, and
//! carries no identity, address or user-agent field.

use prost::Message;
use sentinel::hub::pb::{EdgeStats, TelemetryEvent, TelemetryRequest};

fn request() -> TelemetryRequest {
    TelemetryRequest {
        events: vec![TelemetryEvent {
            app: "choreagry".into(),
            session: "q7Z2mX0bYk4uTn1a".into(),
            seq: Some(0),
            idx: 3,
            name: "load".into(),
            timestamp_ms: 1_765_281_600_000,
            app_version: "beta1+a1b2c3d".into(),
            visitor: Some("0123456789abcdef".into()),
            browser: "safari".into(),
            os: "ios".into(),
            bot: false,
            measures: [("ms.assets".to_string(), 9100.0)].into(),
            labels: [("ok".to_string(), "true".to_string())].into(),
        }],
        edge: Some(EdgeStats {
            beacons_accepted: 4,
            events_accepted: 9,
            refused: [("origin".to_string(), 1)].into(),
            dropped: [("bad_field".to_string(), 2)].into(),
            buffer_dropped: 0,
        }),
    }
}

#[test]
fn test_telemetry_request_round_trips() {
    let original = request();
    let bytes = original.encode_to_vec();
    let decoded = TelemetryRequest::decode(bytes.as_slice()).unwrap();
    assert_eq!(decoded, original);
}

#[test]
fn test_seq_absent_stays_absent() {
    let mut original = request();
    original.events[0].seq = None;
    let decoded = TelemetryRequest::decode(original.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded.events[0].seq, None);
}

#[test]
fn test_telemetry_messages_have_no_identity_or_address_fields() {
    let proto = include_str!("../proto/sentinel.proto");
    for message in ["TelemetryRequest", "TelemetryEvent", "EdgeStats"] {
        let start = proto.find(&format!("message {message} {{")).unwrap();
        let body = &proto[start..start + proto[start..].find("\n}").unwrap()];
        let fields: Vec<&str> = body
            .lines()
            .skip(1)
            .map(|l| l.split("//").next().unwrap().trim())
            .filter(|l| !l.is_empty())
            .collect();
        for field in fields {
            let name = field
                .split('=')
                .next()
                .unwrap()
                .split_whitespace()
                .last()
                .unwrap();
            for banned in [
                "ip",
                "addr",
                "agent",
                "user_agent",
                "ua",
                "host",
                "key",
                "token",
            ] {
                assert!(
                    name != banned
                        && !name.starts_with(&format!("{banned}_"))
                        && !name.ends_with(&format!("_{banned}")),
                    "{message}.{name} looks like an identity/address field"
                );
            }
        }
    }
}
