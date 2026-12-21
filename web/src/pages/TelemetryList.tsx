import { Stack, Text, Title } from "@mantine/core";
import { Link } from "@tanstack/react-router";
import { ChartCard } from "../components/ChartCard";
import { PageError, PageLoader } from "../components/Status";
import { useTelemetryApps } from "../hooks/queries";

export function TelemetryListPage() {
  const apps = useTelemetryApps();

  return (
    <Stack gap="md">
      <Title order={3}>App telemetry</Title>
      <ChartCard title="Apps">
        {apps.isPending ? (
          <PageLoader />
        ) : apps.isError ? (
          <PageError error={apps.error} />
        ) : apps.data.length === 0 ? (
          <Text c="dimmed" size="sm">
            This key can read no apps. Create it with --telemetry-app for each app it should serve.
          </Text>
        ) : (
          <Stack gap={4}>
            {apps.data.map((app) => (
              <Link key={app} to="/telemetry/$app" params={{ app }} search={{ days: 7 }}>
                {app}
              </Link>
            ))}
          </Stack>
        )}
      </ChartCard>
    </Stack>
  );
}
