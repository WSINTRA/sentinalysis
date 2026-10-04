//! Row models mirroring the Postgres schema.
//!
//! `*` structs with `FromRow` are read models; `Insert*` structs are the
//! write side.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct Service {
    pub id: Uuid,
    pub name: String,
    pub unit_type: String,
    pub log_paths: Option<Vec<String>>,
    pub virtual_host: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InsertLogEntry {
    pub service_id: Option<Uuid>,
    pub timestamp: DateTime<Utc>,
    pub level: String,
    pub message: String,
    pub raw_line: Option<String>,
    pub client_ip: Option<String>,
    pub request_path: Option<String>,
    pub status_code: Option<i16>,
    pub response_time_ms: Option<i64>,
    pub is_noise: bool,
    pub noise_reason: Option<String>,
    /// Stored threat level (see `ThreatLevel::as_str`); `'none'` when clean.
    pub threat_level: String,
    /// Stored threat categories (see `ThreatCategory::as_str`).
    pub threat_categories: Vec<String>,
    /// Hostname of the agent that forwarded this entry (hub ingestion
    /// only; `None` for locally scanned entries).
    pub source_host: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InsertService {
    pub name: String,
    pub unit_type: String,
    pub log_paths: Option<Vec<String>>,
    pub virtual_host: Option<String>,
}
