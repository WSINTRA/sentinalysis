import { Stack, Title } from "@mantine/core";
import { ChartCard } from "../components/ChartCard";
import { HostTable } from "../components/HostTable";
import { PageError, PageLoader } from "../components/Status";
import { useHosts } from "../hooks/queries";

export function HostsPage() {
  const hosts = useHosts();

  return (
    <Stack gap="md">
      <Title order={3}>Hosts</Title>
      <ChartCard title="Daemons">
        {hosts.isPending ? (
          <PageLoader />
        ) : hosts.isError ? (
          <PageError error={hosts.error} />
        ) : (
          <HostTable rows={hosts.data.hosts} />
        )}
      </ChartCard>
    </Stack>
  );
}
