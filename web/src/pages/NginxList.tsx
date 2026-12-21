import { Group, Stack, Title } from "@mantine/core";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { ChartCard } from "../components/ChartCard";
import { DataTable } from "../components/DataTable";
import { DaysSelect } from "../components/Selects";
import { PageError, PageLoader } from "../components/Status";
import { useNginxServices } from "../hooks/queries";
import { formatMs, formatNumber, formatTime } from "../util/format";

export function NginxListPage() {
  const { days } = useSearch({ from: "/nginx" });
  const navigate = useNavigate();
  const services = useNginxServices(days);

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <Title order={3}>Nginx vhosts</Title>
        <DaysSelect
          value={days}
          onChange={(next) => navigate({ to: "/nginx", search: { days: next } })}
        />
      </Group>
      <ChartCard title="Vhosts">
        {services.isPending ? (
          <PageLoader />
        ) : services.isError ? (
          <PageError error={services.error} />
        ) : (
          <DataTable
            rows={services.data.services}
            rowKey={(row) => `${row.host}|${row.service}`}
            empty="No nginx logs in this window."
            columns={[
              { header: "Host", render: (row) => row.host },
              {
                header: "Vhost",
                render: (row) => (
                  <Link
                    to="/nginx/$host/$service"
                    params={{ host: row.host, service: row.service }}
                    search={{ days }}
                  >
                    {row.service}
                  </Link>
                ),
              },
              { header: "Requests", numeric: true, render: (row) => formatNumber(row.requests) },
              { header: "5xx", numeric: true, render: (row) => formatNumber(row.errors) },
              { header: "Noise", numeric: true, render: (row) => formatNumber(row.noise) },
              {
                header: "Client IPs",
                numeric: true,
                render: (row) => formatNumber(row.unique_client_ips),
              },
              { header: "p95", numeric: true, render: (row) => formatMs(row.p95_ms) },
              { header: "Threats", numeric: true, render: (row) => formatNumber(row.threats) },
              { header: "Last request", render: (row) => formatTime(row.last_at) },
            ]}
          />
        )}
      </ChartCard>
    </Stack>
  );
}
