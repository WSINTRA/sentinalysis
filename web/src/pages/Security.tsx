import { Group, SimpleGrid, Stack, Text, Title } from "@mantine/core";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { ChartCard } from "../components/ChartCard";
import { DataTable } from "../components/DataTable";
import { LogBrowser } from "../components/LogBrowser";
import { DaysSelect } from "../components/Selects";
import { PageError, PageLoader } from "../components/Status";
import { StatTiles } from "../components/Tiles";
import { useSecuritySummary } from "../hooks/queries";
import { formatNumber } from "../util/format";

export function SecurityPage() {
  const { days, host, service } = useSearch({ from: "/security" });
  const navigate = useNavigate();
  const summary = useSecuritySummary({ days, host, service });
  const scope = host ? (service ? `${service} on ${host}` : host) : null;

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <Stack gap={0}>
          <Title order={3}>Security</Title>
          {scope && (
            <Text size="sm" c="dimmed">
              {scope} ·{" "}
              <Link to="/security" search={{ days }}>
                all hosts
              </Link>
            </Text>
          )}
        </Stack>
        <DaysSelect
          value={days}
          onChange={(next) => navigate({ to: "/security", search: { days: next, host, service } })}
        />
      </Group>
      {summary.isPending ? (
        <PageLoader />
      ) : summary.isError ? (
        <PageError error={summary.error} />
      ) : (
        <>
          <StatTiles
            items={[
              { label: "security events", value: formatNumber(summary.data.events) },
              ...summary.data.by_level.map((row) => ({
                label: `threat level: ${row.level}`,
                value: formatNumber(row.count),
              })),
            ]}
          />
          <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="md">
            <ChartCard title="By category">
              <DataTable
                rows={summary.data.by_category}
                rowKey={(row) => row.category}
                empty="No classified threats in this window."
                columns={[
                  { header: "Category", render: (row) => row.category },
                  { header: "Events", numeric: true, render: (row) => formatNumber(row.count) },
                ]}
              />
            </ChartCard>
            <ChartCard title="Top source addresses">
              <DataTable
                rows={summary.data.top_sources}
                rowKey={(row) => row.client_ip}
                empty="No source addresses in this window."
                columns={[
                  { header: "Client IP", render: (row) => row.client_ip },
                  { header: "Events", numeric: true, render: (row) => formatNumber(row.events) },
                ]}
              />
            </ChartCard>
          </SimpleGrid>
          <ChartCard title="Events">
            <LogBrowser
              host={host}
              service={service}
              days={days}
              security
              variant="line"
              showOrigin
            />
          </ChartCard>
        </>
      )}
    </Stack>
  );
}
