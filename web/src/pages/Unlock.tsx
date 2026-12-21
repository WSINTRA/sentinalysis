import {
  Alert,
  Button,
  Checkbox,
  Container,
  Paper,
  PasswordInput,
  Stack,
  Text,
  Title,
} from "@mantine/core";
import { IconShieldLock } from "@tabler/icons-react";
import { useQueryClient } from "@tanstack/react-query";
import { useRouter, useSearch } from "@tanstack/react-router";
import { type FormEvent, useState } from "react";
import { verifyKey } from "../api/client";
import { storeKey } from "../api/keyStore";

type Failure = "invalid" | "no-read" | "rate-limited" | "unreachable";

const FAILURE_TEXT: Record<Failure, { title: string; body: string }> = {
  invalid: {
    title: "Invalid key",
    body: "The read service rejected this key. It was not stored.",
  },
  "no-read": {
    title: "No read permission",
    body: "This key cannot read anything. Create a reader key with `sentinel hub-key create-reader`.",
  },
  "rate-limited": {
    title: "Too many attempts",
    body: "Wait a minute, then try again.",
  },
  unreachable: {
    title: "Cannot reach the read service",
    body: "Check that sentiread is running and reachable.",
  },
};

export function UnlockPage() {
  const router = useRouter();
  const { redirect } = useSearch({ from: "/unlock" });
  const queryClient = useQueryClient();
  const [key, setKey] = useState("");
  const [remember, setRemember] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const candidate = key.trim();
    if (candidate === "") return;
    setBusy(true);
    setFailure(null);
    const outcome = await verifyKey(candidate);
    setBusy(false);
    if (outcome.kind !== "ok") {
      setFailure(outcome.kind);
      return;
    }
    if (outcome.permissions.length === 0) {
      setFailure("no-read");
      return;
    }
    storeKey(candidate, remember);
    queryClient.clear();
    // A key with only app telemetry lands on the telemetry list.
    const fallback = outcome.permissions.includes("read:ops") ? "/" : "/telemetry";
    const target = redirect && !redirect.startsWith("/unlock") ? redirect : fallback;
    router.history.push(target);
  };

  return (
    <Container size={420} my="auto" mih="100vh" style={{ display: "grid", alignItems: "center" }}>
      <Paper withBorder shadow="md" radius="md" p="xl">
        <Stack gap="md">
          <Stack gap={4} align="center">
            <IconShieldLock size={40} />
            <Title order={2} ta="center">
              sentinalysis
            </Title>
            <Text c="dimmed" ta="center" size="sm">
              Enter a reader key to open the dashboard
            </Text>
          </Stack>

          {failure && (
            <Alert
              color={failure === "unreachable" ? "yellow" : "red"}
              title={FAILURE_TEXT[failure].title}
            >
              {FAILURE_TEXT[failure].body}
            </Alert>
          )}

          <form onSubmit={submit}>
            <Stack gap="sm">
              <PasswordInput
                label="API key"
                placeholder="snt_…"
                value={key}
                onChange={(event) => setKey(event.currentTarget.value)}
                autoComplete="off"
                required
                data-1p-ignore
              />
              <Checkbox
                label="Remember on this device"
                description="Keeps the key in this browser after the tab closes"
                checked={remember}
                onChange={(event) => setRemember(event.currentTarget.checked)}
              />
              <Button type="submit" loading={busy} disabled={key.trim().length === 0}>
                Unlock
              </Button>
            </Stack>
          </form>

          <Text size="xs" c="dimmed" ta="center">
            The key is sent as a request header, never in the address bar.
          </Text>
        </Stack>
      </Paper>
    </Container>
  );
}
