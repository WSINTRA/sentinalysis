import { LineChart } from "@mantine/charts";
import { Group, SimpleGrid, Stack, Text, Title } from "@mantine/core";
import { useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { ChartCard } from "../components/ChartCard";
import { HostState } from "../components/HostTable";
import { RangeSelect } from "../components/Selects";
import { PageError, PageLoader } from "../components/Status";
import { StatTiles } from "../components/Tiles";
import { useHostMetrics, useHosts } from "../hooks/queries";
import {
  formatAxisTime,
  formatBytes,
  formatPercent,
  formatRate,
  toGiB,
  toMiB,
} from "../util/format";

export function HostDetailPage() {
  const { host } = useParams({ from: "/hosts/$host" });
  const { range } = useSearch({ from: "/hosts/$host" });
  const navigate = useNavigate();
  const hosts = useHosts();
  const metrics = useHostMetrics(host, range);

  const row = hosts.data?.hosts.find((candidate) => candidate.hostname === host);
  const latest = row?.metrics ?? null;
  const withDate = range === "7d";
  const data = (metrics.data?.points ?? []).map((point) => ({
    label: formatAxisTime(point.at, withDate),
    cpu: point.cpu_percent,
    memUsed: toGiB(point.mem_used_bytes),
    memTotal: toGiB(point.mem_total_bytes),
    diskUsed: toGiB(point.disk_used_bytes),
    diskTotal: toGiB(point.disk_total_bytes),
    load1: point.load_1m,
    load5: point.load_5m,
    netRx: point.net_rx_bytes_per_s === null ? null : toMiB(point.net_rx_bytes_per_s),
    netTx: point.net_tx_bytes_per_s === null ? null : toMiB(point.net_tx_bytes_per_s),
  }));
  const latestPoint = metrics.data?.points.at(-1);
  const chartProps = { h: 220, data, dataKey: "label", withLegend: true, withDots: false };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <Group gap="sm">
          <Title order={3}>{host}</Title>
          {row && <HostState host={row} />}
        </Group>
        <RangeSelect
          value={range}
          onChange={(next) =>
            navigate({ to: "/hosts/$host", params: { host }, search: { range: next } })
          }
        />
      </Group>
      {latest && (
        <StatTiles
          items={[
            { label: "CPU", value: formatPercent(latest.cpu_usage_percent) },
            {
              label: "Memory",
              value: `${formatBytes(latest.memory_used_bytes)} / ${formatBytes(latest.memory_total_bytes)}`,
            },
            {
              label: "Disk",
              value: `${formatBytes(latest.disk_used_bytes)} / ${formatBytes(latest.disk_total_bytes)}`,
            },
            { label: "Load 1m", value: latest.load_avg_1m.toFixed(2) },
            { label: "Load 5m", value: latest.load_avg_5m.toFixed(2) },
          ]}
        />
      )}
      {latestPoint && (
        <Text size="xs" c="dimmed">
          Network: rx {formatRate(latestPoint.net_rx_bytes_per_s)} · tx{" "}
          {formatRate(latestPoint.net_tx_bytes_per_s)}
        </Text>
      )}
      {metrics.isPending ? (
        <PageLoader />
      ) : metrics.isError ? (
        <PageError error={metrics.error} />
      ) : data.length === 0 ? (
        <Text c="dimmed">No metric samples in this window.</Text>
      ) : (
        <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="md">
          <ChartCard title="CPU (%)">
            <LineChart
              {...chartProps}
              unit="%"
              series={[{ name: "cpu", label: "CPU %", color: "blue.6" }]}
            />
          </ChartCard>
          <ChartCard title="Memory (GiB)">
            <LineChart
              {...chartProps}
              unit=" GiB"
              series={[
                { name: "memUsed", label: "Used", color: "grape.6" },
                { name: "memTotal", label: "Total", color: "gray.5" },
              ]}
            />
          </ChartCard>
          <ChartCard title="Disk (GiB)">
            <LineChart
              {...chartProps}
              unit=" GiB"
              series={[
                { name: "diskUsed", label: "Used", color: "teal.6" },
                { name: "diskTotal", label: "Total", color: "gray.5" },
              ]}
            />
          </ChartCard>
          <ChartCard title="Load average">
            <LineChart
              {...chartProps}
              series={[
                { name: "load1", label: "1 min", color: "orange.6" },
                { name: "load5", label: "5 min", color: "cyan.6" },
              ]}
            />
          </ChartCard>
          <ChartCard title="Network (MiB/s)">
            <LineChart
              {...chartProps}
              unit=" MiB/s"
              series={[
                { name: "netRx", label: "In", color: "green.6" },
                { name: "netTx", label: "Out", color: "red.6" },
              ]}
            />
          </ChartCard>
        </SimpleGrid>
      )}
    </Stack>
  );
}
