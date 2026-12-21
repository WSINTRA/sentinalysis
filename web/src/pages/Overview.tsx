import { Stack } from "@mantine/core";
import { ChartCard } from "../components/ChartCard";
import { HostTable } from "../components/HostTable";
import { LogsTable } from "../components/LogsTable";
import { PageError, PageLoader } from "../components/Status";
import { StatTiles } from "../components/Tiles";
import {
  useDockerContainers,
  useHosts,
  useNginxServices,
  useSecuritySummary,
} from "../hooks/queries";
import { formatNumber } from "../util/format";

const sum = (values: number[]) => values.reduce((total, value) => total + value, 0);

export function OverviewPage() {
  const hosts = useHosts();
  const nginx = useNginxServices(1);
  const docker = useDockerContainers(1);
  const security = useSecuritySummary({ days: 1 });

  if (hosts.isPending) return <PageLoader />;
  if (hosts.isError) return <PageError error={hosts.error} />;

  const error = nginx.error ?? docker.error ?? security.error;
  const hostRows = hosts.data.hosts;
  const online = hostRows.filter((host) => host.online).length;
  const requests = nginx.data ? sum(nginx.data.services.map((s) => s.requests)) : null;
  const serverErrors = nginx.data ? sum(nginx.data.services.map((s) => s.errors)) : null;
  const dockerErrors = docker.data ? sum(docker.data.containers.map((c) => c.errors)) : null;
  const securityEvents = security.data ? security.data.events : null;
  const show = (value: number | null) => (value === null ? "…" : formatNumber(value));

  return (
    <Stack gap="md">
      {error && <PageError error={error} />}
      <StatTiles
        items={[
          { label: "hosts online", value: `${online}/${hostRows.length}` },
          { label: "nginx requests (24 h)", value: show(requests) },
          { label: "nginx 5xx (24 h)", value: show(serverErrors) },
          { label: "docker errors (24 h)", value: show(dockerErrors) },
          { label: "security events (24 h)", value: show(securityEvents) },
        ]}
      />
      <ChartCard title="Hosts">
        <HostTable rows={hostRows} />
      </ChartCard>
      {security.data && security.data.latest.length > 0 && (
        <ChartCard title="Latest security events">
          <LogsTable entries={security.data.latest} variant="line" showOrigin />
        </ChartCard>
      )}
    </Stack>
  );
}
