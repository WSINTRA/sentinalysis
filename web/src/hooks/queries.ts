import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import type { Days, LogsParams, MetricRange, SecurityParams } from "../api/types";

/** Live tail poll interval: 4 requests a minute, under the 20/min budget. */
const LIVE_INTERVAL_MS = 15_000;

export function useStatus() {
  return useQuery({
    queryKey: ["status"],
    queryFn: ({ signal }) => api.status(signal),
    staleTime: 5 * 60_000,
  });
}

/** The key's read permissions from the status endpoint. */
export function usePermissions() {
  const status = useStatus();
  const permissions = status.data?.permissions ?? [];
  return {
    status,
    canOps: permissions.includes("read:ops"),
    canTelemetry: permissions.includes("read:telemetry"),
  };
}

export function useHosts() {
  return useQuery({ queryKey: ["hosts"], queryFn: ({ signal }) => api.hosts(signal) });
}

export function useHostMetrics(host: string, range: MetricRange) {
  return useQuery({
    queryKey: ["host-metrics", host, range],
    queryFn: ({ signal }) => api.hostMetrics(host, range, signal),
    placeholderData: keepPreviousData,
  });
}

export function useNginxServices(days: Days) {
  return useQuery({
    queryKey: ["nginx-services", days],
    queryFn: ({ signal }) => api.nginxServices(days, signal),
    placeholderData: keepPreviousData,
  });
}

export function useNginxSummary(host: string, service: string, days: Days) {
  return useQuery({
    queryKey: ["nginx-summary", host, service, days],
    queryFn: ({ signal }) => api.nginxSummary(host, service, days, signal),
    placeholderData: keepPreviousData,
  });
}

export function useDockerContainers(days: Days) {
  return useQuery({
    queryKey: ["docker-containers", days],
    queryFn: ({ signal }) => api.dockerContainers(days, signal),
    placeholderData: keepPreviousData,
  });
}

export function useSecuritySummary(params: SecurityParams) {
  return useQuery({
    queryKey: ["security-summary", params],
    queryFn: ({ signal }) => api.securitySummary(params, signal),
    placeholderData: keepPreviousData,
  });
}

/** The log browser: cursor pages; while live, polls the first page only. */
export function useLogs(params: LogsParams, live: boolean) {
  return useInfiniteQuery({
    queryKey: ["logs", params, live],
    queryFn: ({ pageParam, signal }) => api.logs({ ...params, before: pageParam }, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_before ?? undefined,
    refetchInterval: live ? LIVE_INTERVAL_MS : false,
    refetchIntervalInBackground: false,
    placeholderData: keepPreviousData,
  });
}

export function useTelemetryApps() {
  return useQuery({
    queryKey: ["telemetry-apps"],
    queryFn: ({ signal }) => api.telemetryApps(signal),
    staleTime: 5 * 60_000,
  });
}

export function useTelemetryInsights(app: string, days: Days) {
  return useQuery({
    queryKey: ["telemetry-insights", app, days],
    queryFn: ({ signal }) => api.telemetryInsights(app, days, signal),
    placeholderData: keepPreviousData,
  });
}

/** The raw event browser: the newest events of one app in the window. */
export function useTelemetryEvents(app: string, days: Days) {
  return useQuery({
    queryKey: ["telemetry-events", app, days],
    queryFn: ({ signal }) => api.telemetryEvents(app, { days }, signal),
    placeholderData: keepPreviousData,
  });
}
