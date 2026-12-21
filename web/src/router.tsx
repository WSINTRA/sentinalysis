import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  type RouterHistory,
  redirect,
  useRouterState,
} from "@tanstack/react-router";
import { getKey } from "./api/keyStore";
import type { Days, MetricRange } from "./api/types";
import { AppShell } from "./components/AppShell";
import { RequirePermission } from "./components/Status";
import { DockerDetailPage } from "./pages/DockerDetail";
import { DockerListPage } from "./pages/DockerList";
import { HostDetailPage } from "./pages/HostDetail";
import { HostsPage } from "./pages/Hosts";
import { NginxDetailPage } from "./pages/NginxDetail";
import { NginxListPage } from "./pages/NginxList";
import { OverviewPage } from "./pages/Overview";
import { SecurityPage } from "./pages/Security";
import { TelemetryDetailPage } from "./pages/TelemetryDetail";
import { TelemetryListPage } from "./pages/TelemetryList";
import { UnlockPage } from "./pages/Unlock";

/** Ops windows the read service serves (1..=30 days). */
function opsDays(value: unknown): Days {
  return value === 7 || value === 30 ? value : 1;
}

/** Telemetry windows: 1, 7, 14, 30 or 90 days (default 7). */
function telemetryDays(value: unknown): Days {
  return value === 1 || value === 14 || value === 30 || value === 90 ? value : 7;
}

function metricRange(value: unknown): MetricRange {
  return value === "1h" || value === "6h" || value === "7d" ? value : "24h";
}

function optionalText(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
}

const rootRoute = createRootRoute({
  beforeLoad: ({ location }) => {
    if (location.pathname !== "/unlock" && getKey() === null) {
      throw redirect({ to: "/unlock", search: { redirect: location.href } });
    }
  },
  component: RootLayout,
});

/** The shell wraps every page except the unlock screen. */
function RootLayout() {
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  if (pathname === "/unlock") return <Outlet />;
  return (
    <AppShell>
      <Outlet />
    </AppShell>
  );
}

const unlockRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/unlock",
  validateSearch: (search: Record<string, unknown>): { redirect?: string } => ({
    redirect: optionalText(search.redirect),
  }),
  component: UnlockPage,
});

const overviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: () => (
    <RequirePermission permission="read:ops">
      <OverviewPage />
    </RequirePermission>
  ),
});

const hostsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/hosts",
  component: () => (
    <RequirePermission permission="read:ops">
      <HostsPage />
    </RequirePermission>
  ),
});

const hostDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/hosts/$host",
  validateSearch: (search: Record<string, unknown>): { range: MetricRange } => ({
    range: metricRange(search.range),
  }),
  component: () => (
    <RequirePermission permission="read:ops">
      <HostDetailPage />
    </RequirePermission>
  ),
});

const nginxListRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/nginx",
  validateSearch: (search: Record<string, unknown>): { days: Days } => ({
    days: opsDays(search.days),
  }),
  component: () => (
    <RequirePermission permission="read:ops">
      <NginxListPage />
    </RequirePermission>
  ),
});

const nginxDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/nginx/$host/$service",
  validateSearch: (search: Record<string, unknown>): { days: Days } => ({
    days: opsDays(search.days),
  }),
  component: () => (
    <RequirePermission permission="read:ops">
      <NginxDetailPage />
    </RequirePermission>
  ),
});

const dockerListRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/docker",
  validateSearch: (search: Record<string, unknown>): { days: Days } => ({
    days: opsDays(search.days),
  }),
  component: () => (
    <RequirePermission permission="read:ops">
      <DockerListPage />
    </RequirePermission>
  ),
});

const dockerDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/docker/$host/$service",
  validateSearch: (search: Record<string, unknown>): { days: Days } => ({
    days: opsDays(search.days),
  }),
  component: () => (
    <RequirePermission permission="read:ops">
      <DockerDetailPage />
    </RequirePermission>
  ),
});

const securityRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/security",
  validateSearch: (
    search: Record<string, unknown>,
  ): { days: Days; host?: string; service?: string } => ({
    days: opsDays(search.days),
    host: optionalText(search.host),
    service: optionalText(search.service),
  }),
  component: () => (
    <RequirePermission permission="read:ops">
      <SecurityPage />
    </RequirePermission>
  ),
});

const telemetryListRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/telemetry",
  component: () => (
    <RequirePermission permission="read:telemetry">
      <TelemetryListPage />
    </RequirePermission>
  ),
});

const telemetryDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/telemetry/$app",
  validateSearch: (search: Record<string, unknown>): { days: Days } => ({
    days: telemetryDays(search.days),
  }),
  component: () => (
    <RequirePermission permission="read:telemetry">
      <TelemetryDetailPage />
    </RequirePermission>
  ),
});

export const routeTree = rootRoute.addChildren([
  unlockRoute,
  overviewRoute,
  hostsRoute,
  hostDetailRoute,
  nginxListRoute,
  nginxDetailRoute,
  dockerListRoute,
  dockerDetailRoute,
  securityRoute,
  telemetryListRoute,
  telemetryDetailRoute,
]);

/** Builds a router over the app's routes; tests pass a memory history. */
export function makeRouter(history?: RouterHistory) {
  return createRouter({ routeTree, history });
}

export const router = makeRouter();

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
