import { Group, Stack, Title } from "@mantine/core";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { ChartCard } from "../components/ChartCard";
import { DataTable } from "../components/DataTable";
import { DaysSelect } from "../components/Selects";
import { PageError, PageLoader } from "../components/Status";
import { useDockerContainers } from "../hooks/queries";
import { formatNumber, formatTime } from "../util/format";

export function DockerListPage() {
  const { days } = useSearch({ from: "/docker" });
  const navigate = useNavigate();
  const containers = useDockerContainers(days);

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <Title order={3}>Docker containers</Title>
        <DaysSelect
          value={days}
          onChange={(next) => navigate({ to: "/docker", search: { days: next } })}
        />
      </Group>
      <ChartCard title="Containers">
        {containers.isPending ? (
          <PageLoader />
        ) : containers.isError ? (
          <PageError error={containers.error} />
        ) : (
          <DataTable
            rows={containers.data.containers}
            rowKey={(row) => `${row.host}|${row.service}`}
            empty="No Docker logs in this window."
            columns={[
              { header: "Host", render: (row) => row.host },
              {
                header: "Container",
                render: (row) => (
                  <Link
                    to="/docker/$host/$service"
                    params={{ host: row.host, service: row.service }}
                    search={{ days }}
                  >
                    {row.service}
                  </Link>
                ),
              },
              { header: "Lines", numeric: true, render: (row) => formatNumber(row.lines) },
              { header: "Errors", numeric: true, render: (row) => formatNumber(row.errors) },
              { header: "Last line", render: (row) => formatTime(row.last_at) },
            ]}
          />
        )}
      </ChartCard>
    </Stack>
  );
}
