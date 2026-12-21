import { Badge, Group } from "@mantine/core";
import { Link } from "@tanstack/react-router";
import type { HostRow } from "../api/types";
import { formatBytes, formatPercent, formatTime } from "../util/format";
import { type Column, DataTable } from "./DataTable";

/** Online / telemetry badges for one daemon. */
export function HostState({ host }: { host: HostRow }) {
  return (
    <Group gap={4} wrap="nowrap">
      <Badge size="xs" color={host.online ? "green" : "gray"}>
        {host.online ? "online" : "offline"}
      </Badge>
      {host.telemetry_active && (
        <Badge size="xs" color="blue" variant="light">
          telemetry
        </Badge>
      )}
    </Group>
  );
}

const COLUMNS: Column<HostRow>[] = [
  {
    header: "Host",
    render: (h) => (
      <Link to="/hosts/$host" params={{ host: h.hostname }} search={{ range: "24h" }}>
        {h.hostname}
      </Link>
    ),
  },
  { header: "Agent", render: (h) => h.agent_id },
  { header: "State", render: (h) => <HostState host={h} /> },
  { header: "CPU", numeric: true, render: (h) => formatPercent(h.metrics?.cpu_usage_percent) },
  {
    header: "Memory",
    numeric: true,
    render: (h) =>
      h.metrics
        ? `${formatBytes(h.metrics.memory_used_bytes)} / ${formatBytes(h.metrics.memory_total_bytes)}`
        : "–",
  },
  {
    header: "Disk",
    numeric: true,
    render: (h) =>
      h.metrics
        ? `${formatBytes(h.metrics.disk_used_bytes)} / ${formatBytes(h.metrics.disk_total_bytes)}`
        : "–",
  },
  {
    header: "Load 1m",
    numeric: true,
    render: (h) => (h.metrics ? h.metrics.load_avg_1m.toFixed(2) : "–"),
  },
  { header: "Last seen", render: (h) => formatTime(h.last_seen_at) },
  { header: "First seen", render: (h) => formatTime(h.first_seen_at) },
];

export function HostTable({ rows }: { rows: HostRow[] }) {
  return (
    <DataTable
      rows={rows}
      rowKey={(h) => h.agent_id}
      columns={COLUMNS}
      empty="No daemons have reported yet."
    />
  );
}
