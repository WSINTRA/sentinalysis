// Response types mirroring the Rust structs in `sentiread` and the hub
// crate's read models (snake_case JSON, as serde emits them).

export type ReadPermission = "read:telemetry" | "read:ops";

export interface StatusResponse {
  now: string;
  version: string;
  permissions: ReadPermission[];
}

export type MetricRange = "1h" | "6h" | "24h" | "7d";

export type Days = 1 | 7 | 14 | 30 | 90;

export interface HostMetrics {
  timestamp: string;
  cpu_usage_percent: number;
  memory_used_bytes: number;
  memory_total_bytes: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
  load_avg_1m: number;
  load_avg_5m: number;
}

export interface HostRow {
  agent_id: string;
  hostname: string;
  online: boolean;
  first_seen_at: string;
  last_seen_at: string;
  telemetry_active: boolean;
  metrics: HostMetrics | null;
}

export interface HostsResponse {
  now: string;
  hosts: HostRow[];
}

export interface MetricSeriesPoint {
  at: string;
  cpu_percent: number;
  mem_used_bytes: number;
  mem_total_bytes: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
  load_1m: number;
  load_5m: number;
  net_rx_bytes_per_s: number | null;
  net_tx_bytes_per_s: number | null;
}

export interface HostMetricsResponse {
  host: string;
  range: MetricRange;
  from: string;
  to: string;
  bucket_seconds: number;
  points: MetricSeriesPoint[];
}

export interface VhostStat {
  host: string;
  service: string;
  requests: number;
  errors: number;
  noise: number;
  unique_client_ips: number;
  p95_ms: number | null;
  threats: number;
  last_at: string;
}

export interface VhostsResponse {
  from: string;
  to: string;
  services: VhostStat[];
}

export interface NginxSummary {
  requests: number;
  noise: number;
  unique_client_ips: number;
  status_2xx: number;
  status_3xx: number;
  status_4xx: number;
  status_5xx: number;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
  threats: number;
}

export interface TrafficBucket {
  at: string;
  requests: number;
  errors: number;
  noise: number;
}

export interface PathStat {
  path: string;
  requests: number;
  errors: number;
}

export interface ClientStat {
  client_ip: string;
  requests: number;
  errors: number;
  threats: number;
}

export interface ReasonStat {
  reason: string;
  count: number;
}

export interface NginxDetailResponse {
  host: string;
  service: string;
  from: string;
  to: string;
  bucket_seconds: number;
  summary: NginxSummary;
  traffic: TrafficBucket[];
  top_paths: PathStat[];
  top_clients: ClientStat[];
  noise_reasons: ReasonStat[];
}

export interface ContainerStat {
  host: string;
  service: string;
  lines: number;
  errors: number;
  last_at: string;
}

export interface ContainersResponse {
  from: string;
  to: string;
  containers: ContainerStat[];
}

export interface LevelCount {
  level: string;
  count: number;
}

export interface CategoryCount {
  category: string;
  count: number;
}

export interface SourceStat {
  client_ip: string;
  events: number;
}

export interface LogEntryRow {
  id: string;
  timestamp: string;
  host: string | null;
  service: string | null;
  unit_type: string | null;
  level: string;
  message: string;
  raw_line: string | null;
  client_ip: string | null;
  request_path: string | null;
  status_code: number | null;
  response_time_ms: number | null;
  is_noise: boolean;
  noise_reason: string | null;
  threat_level: string;
  threat_categories: string[];
}

export interface SecuritySummaryResponse {
  from: string;
  to: string;
  events: number;
  by_level: LevelCount[];
  by_category: CategoryCount[];
  top_sources: SourceStat[];
  latest: LogEntryRow[];
}

export interface LogsResponse {
  entries: LogEntryRow[];
  next_before: string | null;
}

export type LogKind = "nginx" | "docker" | "system";
export type NoiseScope = "exclude" | "include" | "only";

export interface SecurityParams {
  days?: Days;
  host?: string;
  service?: string;
}

export interface LogsParams {
  kind?: LogKind;
  host?: string;
  service?: string;
  level?: string;
  threat?: "any" | string;
  status?: number;
  noise?: NoiseScope;
  q?: string;
  days?: Days;
  before?: string;
  limit?: number;
  security?: boolean;
}

export interface Totals {
  events: number;
  sessions: number;
  visitor_days: number;
  bot_sessions: number;
  played_sessions: number;
}

export interface DailyRow {
  day: string;
  sessions: number;
  visitors: number;
  played: number;
  events: number;
}

export interface SourceRow {
  source: string;
  campaign: string;
  sessions: number;
  visitors: number;
}

export interface EventRow {
  name: string;
  events: number;
  sessions: number;
}

export interface MeasureRow {
  name: string;
  measure: string;
  n: number;
  p50: number | null;
  p75: number | null;
  p90: number | null;
  p95: number | null;
}

export interface ErrorRow {
  fingerprint: string;
  kind: string;
  message: string;
  events: number;
  sessions: number;
  last_version: string | null;
  last_seen: string | null;
}

export interface VersionRow {
  version: string;
  sessions: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface PlatformRow {
  browser: string;
  os: string;
  sessions: number;
}

export interface OutcomeRow {
  name: string;
  outcome: string;
  why: string;
  sessions: number;
}

export interface MilestoneRow {
  kind: string;
  id: string;
  sessions: number;
}

export interface Insights {
  app: string;
  from: string;
  to: string;
  totals: Totals;
  daily: DailyRow[];
  sources: SourceRow[];
  events: EventRow[];
  measures: MeasureRow[];
  errors: ErrorRow[];
  versions: VersionRow[];
  platforms: PlatformRow[];
  outcomes: OutcomeRow[];
  milestones: MilestoneRow[];
}

/** One stored telemetry event as the raw browser shows it. */
export interface TelemetryEventRow {
  id: string;
  timestamp: string;
  name: string;
  session: string;
  seq: number | null;
  idx: number;
  app_version: string;
  visitor: string | null;
  browser: string;
  os: string;
  bot: boolean;
  labels: Record<string, string>;
  measures: Record<string, number>;
}
