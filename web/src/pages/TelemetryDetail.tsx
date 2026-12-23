import { BarChart } from "@mantine/charts";
import { Group, SimpleGrid, Stack, Text, Title } from "@mantine/core";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import type { Days, Insights } from "../api/types";
import { ChartCard } from "../components/ChartCard";
import { DataTable } from "../components/DataTable";
import { DaysSelect } from "../components/Selects";
import { PageError, PageLoader } from "../components/Status";
import { TelemetryEventsTable } from "../components/TelemetryEventsTable";
import { StatTiles } from "../components/Tiles";
import { useTelemetryEvents, useTelemetryInsights } from "../hooks/queries";
import { formatNumber, formatTime } from "../util/format";

const DAY_OPTIONS = [1, 7, 14, 30, 90] as const;

export function TelemetryDetailPage() {
  const { app } = useParams({ from: "/telemetry/$app" });
  const { days } = useSearch({ from: "/telemetry/$app" });
  const navigate = useNavigate();
  const insights = useTelemetryInsights(app, days);

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <Stack gap={0}>
          <Title order={3}>{app}</Title>
          <Text size="sm" c="dimmed">
            <Link to="/telemetry">all apps</Link>
          </Text>
        </Stack>
        <DaysSelect
          value={days}
          options={[...DAY_OPTIONS]}
          onChange={(next) =>
            navigate({ to: "/telemetry/$app", params: { app }, search: { days: next } })
          }
        />
      </Group>
      {insights.isPending ? (
        <PageLoader />
      ) : insights.isError ? (
        <PageError error={insights.error} />
      ) : (
        <TelemetryBody data={insights.data} days={days} />
      )}
    </Stack>
  );
}

function TelemetryBody({ data, days }: { data: Insights; days: Days }) {
  const { totals } = data;
  const dailyChart = data.daily.map((row) => ({ day: row.day, visitors: row.visitors }));
  const events = useTelemetryEvents(data.app, days);

  return (
    <Stack gap="md">
      <StatTiles
        items={[
          { label: "sessions (page loads)", value: formatNumber(totals.sessions) },
          { label: "visitor-days", value: formatNumber(totals.visitor_days) },
          { label: "sessions that pressed play", value: formatNumber(totals.played_sessions) },
          { label: "events", value: formatNumber(totals.events) },
          { label: "bot sessions (excluded)", value: formatNumber(totals.bot_sessions) },
        ]}
      />
      <ChartCard title="Unique visitors per day">
        {dailyChart.length === 0 ? (
          <Text c="dimmed" size="sm">
            No data in this window.
          </Text>
        ) : (
          <BarChart
            h={200}
            data={dailyChart}
            dataKey="day"
            series={[{ name: "visitors", label: "Visitors", color: "blue.6" }]}
          />
        )}
        <DataTable
          rows={[...data.daily].reverse()}
          rowKey={(row) => row.day}
          empty="No data in this window."
          columns={[
            { header: "Day (UTC)", render: (row) => row.day },
            { header: "Visitors", numeric: true, render: (row) => formatNumber(row.visitors) },
            { header: "Sessions", numeric: true, render: (row) => formatNumber(row.sessions) },
            { header: "Played", numeric: true, render: (row) => formatNumber(row.played) },
            { header: "Events", numeric: true, render: (row) => formatNumber(row.events) },
          ]}
        />
      </ChartCard>
      <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="md">
        <ChartCard title="Where visits come from">
          <DataTable
            rows={data.sources}
            rowKey={(row) => `${row.source}|${row.campaign}`}
            columns={[
              { header: "Source", render: (row) => row.source },
              { header: "Campaign", render: (row) => row.campaign || "–" },
              { header: "Sessions", numeric: true, render: (row) => formatNumber(row.sessions) },
              { header: "Visitors", numeric: true, render: (row) => formatNumber(row.visitors) },
            ]}
          />
        </ChartCard>
        <ChartCard title="WebGPU and loading">
          <DataTable
            rows={data.outcomes}
            rowKey={(row) => `${row.name}|${row.outcome}|${row.why}`}
            columns={[
              { header: "Event", render: (row) => row.name },
              { header: "OK", render: (row) => row.outcome },
              { header: "Why", render: (row) => row.why || "–" },
              { header: "Sessions", numeric: true, render: (row) => formatNumber(row.sessions) },
            ]}
          />
        </ChartCard>
        <ChartCard title="Timings and frame rate (percentiles)">
          <DataTable
            rows={data.measures}
            rowKey={(row) => `${row.name}|${row.measure}`}
            columns={[
              { header: "Event", render: (row) => row.name },
              { header: "Measure", render: (row) => row.measure },
              { header: "n", numeric: true, render: (row) => formatNumber(row.n) },
              { header: "p50", numeric: true, render: (row) => formatNumber(row.p50, 1) },
              { header: "p75", numeric: true, render: (row) => formatNumber(row.p75, 1) },
              { header: "p90", numeric: true, render: (row) => formatNumber(row.p90, 1) },
              { header: "p95", numeric: true, render: (row) => formatNumber(row.p95, 1) },
            ]}
          />
        </ChartCard>
        <ChartCard title="Versions">
          <DataTable
            rows={data.versions}
            rowKey={(row) => row.version}
            columns={[
              { header: "Version", render: (row) => row.version },
              { header: "Sessions", numeric: true, render: (row) => formatNumber(row.sessions) },
              { header: "First seen", render: (row) => formatTime(row.first_seen) },
              { header: "Last seen", render: (row) => formatTime(row.last_seen) },
            ]}
          />
        </ChartCard>
        <ChartCard title="Browsers and systems">
          <DataTable
            rows={data.platforms}
            rowKey={(row) => `${row.browser}|${row.os}`}
            columns={[
              { header: "Browser", render: (row) => row.browser },
              { header: "OS", render: (row) => row.os },
              { header: "Sessions", numeric: true, render: (row) => formatNumber(row.sessions) },
            ]}
          />
        </ChartCard>
        <ChartCard title="Milestones">
          <DataTable
            rows={data.milestones}
            rowKey={(row) => `${row.kind}|${row.id}`}
            columns={[
              { header: "Kind", render: (row) => row.kind },
              { header: "ID", render: (row) => row.id },
              { header: "Sessions", numeric: true, render: (row) => formatNumber(row.sessions) },
            ]}
          />
        </ChartCard>
      </SimpleGrid>
      <ChartCard title="Top errors">
        <DataTable
          rows={data.errors}
          rowKey={(row) => row.fingerprint}
          empty="No errors in this window."
          columns={[
            { header: "Fingerprint", render: (row) => row.fingerprint },
            { header: "Kind", render: (row) => row.kind || "–" },
            {
              header: "Message",
              render: (row) => (
                <Text size="sm" style={{ wordBreak: "break-word", maxWidth: 420 }}>
                  {row.message}
                </Text>
              ),
            },
            { header: "Sessions", numeric: true, render: (row) => formatNumber(row.sessions) },
            { header: "Events", numeric: true, render: (row) => formatNumber(row.events) },
            { header: "Last version", render: (row) => row.last_version || "–" },
            { header: "Last seen", render: (row) => formatTime(row.last_seen) },
          ]}
        />
      </ChartCard>
      <ChartCard title="Events">
        <DataTable
          rows={data.events}
          rowKey={(row) => row.name}
          columns={[
            { header: "Event", render: (row) => row.name },
            { header: "Events", numeric: true, render: (row) => formatNumber(row.events) },
            { header: "Sessions", numeric: true, render: (row) => formatNumber(row.sessions) },
          ]}
        />
      </ChartCard>
      <ChartCard title="Raw events">
        {events.isPending ? (
          <PageLoader />
        ) : events.isError ? (
          <PageError error={events.error} />
        ) : (
          <TelemetryEventsTable events={events.data} />
        )}
      </ChartCard>
    </Stack>
  );
}
