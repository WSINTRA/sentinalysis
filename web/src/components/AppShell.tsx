import {
  Button,
  Group,
  AppShell as MantineAppShell,
  NavLink,
  Stack,
  Text,
  Title,
  useComputedColorScheme,
  useMantineColorScheme,
} from "@mantine/core";
import {
  IconActivity,
  IconBug,
  IconContainer,
  IconLayoutDashboard,
  IconLock,
  IconMoon,
  IconServer,
  IconSun,
  IconWorld,
} from "@tabler/icons-react";
import { Link, useRouter, useRouterState } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { clearKey } from "../api/keyStore";
import { usePermissions } from "../hooks/queries";

type NavTarget = "/" | "/hosts" | "/nginx" | "/docker" | "/security" | "/telemetry";

const NAV_ITEMS: { to: NavTarget; label: string; icon: typeof IconServer; ops: boolean }[] = [
  { to: "/", label: "Overview", icon: IconLayoutDashboard, ops: true },
  { to: "/hosts", label: "Hosts", icon: IconServer, ops: true },
  { to: "/nginx", label: "Nginx logs", icon: IconWorld, ops: true },
  { to: "/docker", label: "Docker logs", icon: IconContainer, ops: true },
  { to: "/security", label: "Security", icon: IconBug, ops: true },
  { to: "/telemetry", label: "App telemetry", icon: IconActivity, ops: false },
];

export function AppShell({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const { status, canOps, canTelemetry } = usePermissions();
  const { setColorScheme } = useMantineColorScheme();
  const scheme = useComputedColorScheme("light");

  const lock = () => {
    clearKey();
    if (router.state.location.pathname !== "/unlock") router.history.push("/unlock");
  };

  const items = NAV_ITEMS.filter((item) => (item.ops ? canOps : canTelemetry));

  return (
    <MantineAppShell header={{ height: 56 }} navbar={{ width: 210, breakpoint: "sm" }} padding="md">
      <MantineAppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Group gap="xs">
            <Title order={5}>sentinalysis</Title>
            {status.data && (
              <Text size="xs" c="dimmed">
                read service v{status.data.version}
              </Text>
            )}
          </Group>
          <Group gap="xs">
            <Button
              variant="subtle"
              size="xs"
              onClick={() => setColorScheme(scheme === "dark" ? "light" : "dark")}
              leftSection={scheme === "dark" ? <IconSun size={16} /> : <IconMoon size={16} />}
            >
              {scheme === "dark" ? "Light" : "Dark"}
            </Button>
            <Button variant="default" size="xs" onClick={lock} leftSection={<IconLock size={16} />}>
              Lock
            </Button>
          </Group>
        </Group>
      </MantineAppShell.Header>
      <MantineAppShell.Navbar p="xs">
        <Stack gap={2}>
          {items.map((item) => (
            <NavLink
              key={item.to}
              component={Link}
              to={item.to}
              label={item.label}
              active={
                item.to === "/"
                  ? pathname === "/"
                  : pathname === item.to || pathname.startsWith(`${item.to}/`)
              }
              leftSection={<item.icon size={16} />}
            />
          ))}
        </Stack>
      </MantineAppShell.Navbar>
      <MantineAppShell.Main>{children}</MantineAppShell.Main>
    </MantineAppShell>
  );
}
