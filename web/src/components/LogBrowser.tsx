import { Button, Group, Select, Stack, Switch, Text, TextInput } from "@mantine/core";
import { type FormEvent, useState } from "react";
import type { Days, LogKind, LogsParams, NoiseScope } from "../api/types";
import { useLogs } from "../hooks/queries";
import { LogsTable } from "./LogsTable";
import { PageError, PageLoader } from "./Status";

const LEVELS = ["debug", "info", "warn", "error", "critical", "security"];

const STATUS_CLASSES = [
  { value: "", label: "Any status" },
  { value: "2", label: "2xx" },
  { value: "3", label: "3xx" },
  { value: "4", label: "4xx" },
  { value: "5", label: "5xx" },
];

const NOISE_OPTIONS = [
  { value: "exclude", label: "Hide noise" },
  { value: "include", label: "Include noise" },
  { value: "only", label: "Noise only" },
];

export interface LogBrowserProps {
  kind?: LogKind;
  host?: string;
  service?: string;
  days: Days;
  /** The security view: fixed to the security predicate, search and live only. */
  security?: boolean;
  variant: "request" | "line";
  showOrigin?: boolean;
}

/**
 * A filterable log list: the first page comes from the read service; older
 * pages load by cursor. "Live" polls the newest page every 15 s.
 */
export function LogBrowser({
  kind,
  host,
  service,
  days,
  security = false,
  variant,
  showOrigin = false,
}: LogBrowserProps) {
  const [level, setLevel] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [threatOnly, setThreatOnly] = useState(false);
  const [noise, setNoise] = useState<NoiseScope>("exclude");
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [live, setLive] = useState(false);

  const requestView = variant === "request" && !security;
  const params: LogsParams = {
    kind,
    host,
    service,
    days,
    level: level ?? undefined,
    status: requestView && status !== null && status !== "" ? Number(status) : undefined,
    threat: requestView && threatOnly ? "any" : undefined,
    noise: !security && noise !== "exclude" ? noise : undefined,
    q: query === "" ? undefined : query,
    security: security ? true : undefined,
  };

  const logs = useLogs(params, live);
  const entries = logs.data?.pages.flatMap((page) => page.entries) ?? [];

  const submitSearch = (event: FormEvent) => {
    event.preventDefault();
    setQuery(search.trim());
  };

  return (
    <Stack gap="sm">
      <Group gap="sm" align="flex-end">
        {!security && (
          <Select
            size="xs"
            label="Level"
            value={level}
            onChange={setLevel}
            clearable
            placeholder="Any level"
            data={LEVELS.map((value) => ({ value, label: value }))}
            w={140}
          />
        )}
        {requestView && (
          <Select
            size="xs"
            label="Status"
            value={status ?? ""}
            onChange={(value) => setStatus(value)}
            data={STATUS_CLASSES}
            w={130}
          />
        )}
        {!security && (
          <Select
            size="xs"
            label="Noise"
            value={noise}
            onChange={(value) => setNoise((value as NoiseScope | null) ?? "exclude")}
            data={NOISE_OPTIONS}
            w={150}
          />
        )}
        {requestView && (
          <Switch
            size="xs"
            label="Threats only"
            checked={threatOnly}
            onChange={(event) => setThreatOnly(event.currentTarget.checked)}
            mb={4}
          />
        )}
        <form onSubmit={submitSearch}>
          <TextInput
            size="xs"
            label="Search"
            placeholder="Message, path or raw line"
            value={search}
            onChange={(event) => setSearch(event.currentTarget.value)}
            w={260}
          />
        </form>
        <Button size="xs" variant="light" type="button" onClick={() => setQuery(search.trim())}>
          Search
        </Button>
        <Switch
          size="xs"
          label="Live (15 s)"
          checked={live}
          onChange={(event) => setLive(event.currentTarget.checked)}
          mb={4}
        />
      </Group>

      {logs.isPending ? (
        <PageLoader />
      ) : logs.isError ? (
        <PageError error={logs.error} />
      ) : (
        <>
          <Text size="xs" c="dimmed">
            {entries.length} entries{logs.isPlaceholderData ? " (updating…)" : ""}
          </Text>
          <LogsTable entries={entries} variant={variant} showOrigin={showOrigin} />
          {!live && logs.hasNextPage && (
            <Group>
              <Button
                size="xs"
                variant="default"
                loading={logs.isFetchingNextPage}
                onClick={() => logs.fetchNextPage()}
              >
                Load older
              </Button>
            </Group>
          )}
        </>
      )}
    </Stack>
  );
}
