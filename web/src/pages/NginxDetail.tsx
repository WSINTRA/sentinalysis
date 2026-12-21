import { BarChart } from "@mantine/charts";
import { Group, SimpleGrid, Stack, Text, Title } from "@mantine/core";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import type { NginxDetailResponse } from "../api/types";
import { ChartCard } from "../components/ChartCard";
import { DataTable } from "../components/DataTable";
import { LogBrowser } from "../components/LogBrowser";
import { DaysSelect } from "../components/Selects";
import { PageError, PageLoader } from "../components/Status";
import { StatTiles } from "../components/Tiles";
import { useNginxSummary } from "../hooks/queries";
import { formatAxisTime, formatMs, formatNumber } from "../util/format";

function DetailBody({ detail, days }: { detail: NginxDetailResponse; days: number }) {
  const { summary } = detail;
  const withDate = days > 1;
  const traffic = detail.traffic.map((bucket) => ({
    label: formatAxisTime(bucket.at, withDate),
    requests: bucket.requests,
    errors: bucket.errors,
  }));
  const statusClasses = [
    { name: "2xx", count: summary.status_2xx },
    { name: "3xx", count: summary.status_3xx },
    { name: "4xx", count: summary.status_4xx },
    { name: "5xx", count: summary.status_5xx },
  ];
  return (
    <Stack gap="md">
      <StatTiles
        items={[
          { label: "requests", value: formatNumber(summary.requests) },
          { label: "client IPs", value: formatNumber(summary.unique_client_ips) },
          { label: "5xx", value: formatNumber(summary.status_5xx) },
          { label: "p95 response", value: formatMs(summary.p95_ms) },
          { label: "security threats", value: formatNumber(summary.threats) },
          { label: "noise", value: formatNumber(summary.noise) },
        ]}
      />
      <ChartCard title="Requests">
        {traffic.length === 0 ? (
          <Text c="dimmed" size="sm">
            No requests in this window.
          </Text>
        ) : (
          <BarChart
            h={220}
            data={traffic}
            dataKey="label"
            withLegend
            series={[
              { name: "requests", label: "Requests", color: "blue.6" },
              { name: "errors", label: "5xx", color: "red.6" },
            ]}
          />
        )}
      </ChartCard>
      <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="md">
        <ChartCard title="Status classes">
          <DataTable
            rows={statusClasses}
            rowKey={(row) => row.name}
            columns={[
              { header: "Class", render: (row) => row.name },
              { header: "Requests", numeric: true, render: (row) => formatNumber(row.count) },
            ]}
          />
        </ChartCard>
        <ChartCard title="Response times">
          <DataTable
            rows={[
              { name: "p50", value: summary.p50_ms },
              { name: "p95", value: summary.p95_ms },
              { name: "p99", value: summary.p99_ms },
            ]}
            rowKey={(row) => row.name}
            columns={[
              { header: "Percentile", render: (row) => row.name },
              { header: "Response", numeric: true, render: (row) => formatMs(row.value) },
            ]}
          />
        </ChartCard>
        <ChartCard title="Top paths">
          <DataTable
            rows={detail.top_paths}
            rowKey={(row) => row.path}
            empty="No non-noise requests."
            columns={[
              {
                header: "Path",
                render: (row) => (
                  <Text size="sm" ff="monospace" style={{ wordBreak: "break-all" }}>
                    {row.path}
                  </Text>
                ),
              },
              { header: "Requests", numeric: true, render: (row) => formatNumber(row.requests) },
              { header: "5xx", numeric: true, render: (row) => formatNumber(row.errors) },
            ]}
          />
        </ChartCard>
        <ChartCard title="Top client addresses">
          <DataTable
            rows={detail.top_clients}
            rowKey={(row) => row.client_ip}
            empty="No non-noise requests."
            columns={[
              { header: "Client IP", render: (row) => row.client_ip },
              { header: "Requests", numeric: true, render: (row) => formatNumber(row.requests) },
              { header: "5xx", numeric: true, render: (row) => formatNumber(row.errors) },
              { header: "Threats", numeric: true, render: (row) => formatNumber(row.threats) },
            ]}
          />
        </ChartCard>
        <ChartCard title="Noise">
          <DataTable
            rows={detail.noise_reasons}
            rowKey={(row) => row.reason}
            empty="No noise in this window."
            columns={[
              { header: "Reason", render: (row) => row.reason },
              { header: "Entries", numeric: true, render: (row) => formatNumber(row.count) },
            ]}
          />
        </ChartCard>
      </SimpleGrid>
    </Stack>
  );
}

export function NginxDetailPage() {
  const { host, service } = useParams({ from: "/nginx/$host/$service" });
  const { days } = useSearch({ from: "/nginx/$host/$service" });
  const navigate = useNavigate();
  const detail = useNginxSummary(host, service, days);

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <Stack gap={0}>
          <Title order={3}>{service}</Title>
          <Text size="sm" c="dimmed">
            {host} ·{" "}
            <Link to="/security" search={{ days, host, service }}>
              security events
            </Link>
          </Text>
        </Stack>
        <DaysSelect
          value={days}
          onChange={(next) =>
            navigate({
              to: "/nginx/$host/$service",
              params: { host, service },
              search: { days: next },
            })
          }
        />
      </Group>
      {detail.isPending ? (
        <PageLoader />
      ) : detail.isError ? (
        <PageError error={detail.error} />
      ) : (
        <>
          <DetailBody detail={detail.data} days={days} />
          <ChartCard title="Requests">
            <LogBrowser kind="nginx" host={host} service={service} days={days} variant="request" />
          </ChartCard>
        </>
      )}
    </Stack>
  );
}
