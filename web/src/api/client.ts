import { clearKey, getKey } from "./keyStore";
import type {
  ContainersResponse,
  Days,
  HostMetricsResponse,
  HostsResponse,
  Insights,
  LogsParams,
  LogsResponse,
  MetricRange,
  NginxDetailResponse,
  ReadPermission,
  SecurityParams,
  SecuritySummaryResponse,
  StatusResponse,
  TelemetryEventRow,
  VhostsResponse,
} from "./types";

/** The stored key was missing or rejected (401); it has been cleared. */
export class AuthError extends Error {
  constructor(message = "the key was rejected") {
    super(message);
    this.name = "AuthError";
  }
}

/** The per-address request budget is spent (429). */
export class RateLimitError extends Error {
  constructor(message = "too many requests") {
    super(message);
    this.name = "RateLimitError";
  }
}

/** Any other non-2xx answer, with the server's message when it sent one. */
export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function errorMessage(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { error?: unknown };
    if (typeof body.error === "string") return body.error;
  } catch {
    // Not a JSON error body; fall through to the status line.
  }
  return `HTTP ${res.status}`;
}

/** One authenticated GET against the read service. */
export async function request<T>(path: string, signal?: AbortSignal): Promise<T> {
  const key = getKey();
  if (!key) throw new AuthError("locked");
  const res = await fetch(path, {
    headers: { "X-API-KEY": key },
    credentials: "same-origin",
    cache: "no-store",
    signal,
  });
  if (res.status === 401) {
    clearKey();
    throw new AuthError();
  }
  if (res.status === 429) throw new RateLimitError();
  if (!res.ok) throw new ApiError(res.status, await errorMessage(res));
  return (await res.json()) as T;
}

export type VerifyOutcome =
  | { kind: "ok"; permissions: ReadPermission[]; version: string }
  | { kind: "invalid" }
  | { kind: "rate-limited" }
  | { kind: "unreachable" };

/** Checks a candidate key without storing it (the unlock screen). */
export async function verifyKey(key: string): Promise<VerifyOutcome> {
  try {
    const res = await fetch("/api/v1/status", {
      headers: { "X-API-KEY": key },
      cache: "no-store",
    });
    if (res.status === 200) {
      const body = (await res.json()) as StatusResponse;
      return { kind: "ok", permissions: body.permissions, version: body.version };
    }
    if (res.status === 401) return { kind: "invalid" };
    if (res.status === 429) return { kind: "rate-limited" };
    return { kind: "unreachable" };
  } catch {
    return { kind: "unreachable" };
  }
}

function queryString(params: Record<string, string | number | boolean | undefined>): string {
  const search = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") search.set(name, String(value));
  }
  const text = search.toString();
  return text === "" ? "" : `?${text}`;
}

const segment = encodeURIComponent;

export const api = {
  status: (signal?: AbortSignal) => request<StatusResponse>("/api/v1/status", signal),
  hosts: (signal?: AbortSignal) => request<HostsResponse>("/api/v1/hosts", signal),
  hostMetrics: (host: string, range: MetricRange, signal?: AbortSignal) =>
    request<HostMetricsResponse>(
      `/api/v1/hosts/${segment(host)}/metrics${queryString({ range })}`,
      signal,
    ),
  nginxServices: (days: Days, signal?: AbortSignal) =>
    request<VhostsResponse>(`/api/v1/nginx/services${queryString({ days })}`, signal),
  nginxSummary: (host: string, service: string, days: Days, signal?: AbortSignal) =>
    request<NginxDetailResponse>(
      `/api/v1/nginx/${segment(host)}/${segment(service)}/summary${queryString({ days })}`,
      signal,
    ),
  dockerContainers: (days: Days, signal?: AbortSignal) =>
    request<ContainersResponse>(`/api/v1/docker/containers${queryString({ days })}`, signal),
  securitySummary: (params: SecurityParams, signal?: AbortSignal) =>
    request<SecuritySummaryResponse>(
      `/api/v1/security/summary${queryString({
        days: params.days,
        host: params.host,
        service: params.service,
      })}`,
      signal,
    ),
  logs: (params: LogsParams, signal?: AbortSignal) =>
    request<LogsResponse>(
      `/api/v1/logs${queryString({
        kind: params.kind,
        host: params.host,
        service: params.service,
        level: params.level,
        threat: params.threat,
        status: params.status,
        noise: params.noise,
        q: params.q,
        days: params.days,
        before: params.before,
        limit: params.limit,
        security: params.security,
      })}`,
      signal,
    ),
  telemetryApps: (signal?: AbortSignal) => request<string[]>("/api/v1/telemetry/apps", signal),
  telemetryInsights: (app: string, days: Days, signal?: AbortSignal) =>
    request<Insights>(`/api/v1/telemetry/insights${queryString({ app, days })}`, signal),
  telemetryEvents: (
    app: string,
    params: { days: Days; name?: string; limit?: number },
    signal?: AbortSignal,
  ) =>
    request<TelemetryEventRow[]>(
      `/api/v1/telemetry/events${queryString({
        app,
        days: params.days,
        name: params.name,
        limit: params.limit,
      })}`,
      signal,
    ),
};
