import { Group, Stack, Text, Title } from "@mantine/core";
import { useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { ChartCard } from "../components/ChartCard";
import { LogBrowser } from "../components/LogBrowser";
import { DaysSelect } from "../components/Selects";
import { StatTiles } from "../components/Tiles";
import { useDockerContainers } from "../hooks/queries";
import { formatNumber, formatTime } from "../util/format";

export function DockerDetailPage() {
  const { host, service } = useParams({ from: "/docker/$host/$service" });
  const { days } = useSearch({ from: "/docker/$host/$service" });
  const navigate = useNavigate();
  const containers = useDockerContainers(days);
  const stat = containers.data?.containers.find(
    (row) => row.host === host && row.service === service,
  );

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <Stack gap={0}>
          <Title order={3}>{service}</Title>
          <Text size="sm" c="dimmed">
            {host}
          </Text>
        </Stack>
        <DaysSelect
          value={days}
          onChange={(next) =>
            navigate({
              to: "/docker/$host/$service",
              params: { host, service },
              search: { days: next },
            })
          }
        />
      </Group>
      {stat && (
        <StatTiles
          items={[
            { label: "lines", value: formatNumber(stat.lines) },
            { label: "errors (stderr)", value: formatNumber(stat.errors) },
            { label: "last line", value: formatTime(stat.last_at) },
          ]}
        />
      )}
      <ChartCard title="Lines">
        <LogBrowser kind="docker" host={host} service={service} days={days} variant="line" />
      </ChartCard>
    </Stack>
  );
}
