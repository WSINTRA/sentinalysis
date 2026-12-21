import { Badge, Group, Table, Text, UnstyledButton } from "@mantine/core";
import { IconChevronDown, IconChevronRight } from "@tabler/icons-react";
import { Fragment, useState } from "react";
import type { LogEntryRow } from "../api/types";
import { formatMs, formatTime } from "../util/format";

const LEVEL_COLORS: Record<string, string> = {
  debug: "gray",
  info: "blue",
  warn: "yellow",
  error: "red",
  critical: "red.9",
  security: "violet",
};

const THREAT_COLORS: Record<string, string> = {
  low: "yellow",
  medium: "orange",
  high: "red",
  critical: "grape",
};

function statusColor(code: number): string {
  if (code >= 500) return "red";
  if (code >= 400) return "orange";
  if (code >= 300) return "blue";
  return "green";
}

function ThreatBadge({ entry }: { entry: LogEntryRow }) {
  if (entry.threat_level === "none") return null;
  const categories = entry.threat_categories.join(", ");
  return (
    <Badge
      size="xs"
      color={THREAT_COLORS[entry.threat_level] ?? "gray"}
      title={categories || undefined}
    >
      {entry.threat_level}
      {categories === "" ? "" : ` · ${categories}`}
    </Badge>
  );
}

function NoiseBadge({ entry }: { entry: LogEntryRow }) {
  if (!entry.is_noise) return null;
  return (
    <Badge size="xs" color="gray" variant="light">
      noise{entry.noise_reason ? ` · ${entry.noise_reason}` : ""}
    </Badge>
  );
}

function RawLine({ entry }: { entry: LogEntryRow }) {
  if (entry.raw_line === null) return null;
  return (
    <Text size="xs" ff="monospace" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
      {entry.raw_line}
    </Text>
  );
}

function LogRow({
  entry,
  variant,
  showOrigin,
}: {
  entry: LogEntryRow;
  variant: "request" | "line";
  showOrigin: boolean;
}) {
  const [open, setOpen] = useState(false);
  const expandable =
    entry.raw_line !== null && (variant === "request" || entry.raw_line !== entry.message);
  const columns = (variant === "request" ? 8 : 5) + (showOrigin ? 2 : 0) + 1;

  return (
    <Fragment>
      <Table.Tr>
        <Table.Td style={{ whiteSpace: "nowrap" }}>{formatTime(entry.timestamp)}</Table.Td>
        {showOrigin && (
          <>
            <Table.Td>{entry.host ?? "–"}</Table.Td>
            <Table.Td>{entry.service ?? "–"}</Table.Td>
          </>
        )}
        {variant === "request" ? (
          <>
            <Table.Td style={{ whiteSpace: "nowrap" }}>{entry.client_ip ?? "–"}</Table.Td>
            <Table.Td style={{ wordBreak: "break-all", maxWidth: 380 }}>
              {entry.request_path ?? entry.message}
            </Table.Td>
            <Table.Td>
              {entry.status_code === null ? (
                "–"
              ) : (
                <Badge size="xs" color={statusColor(entry.status_code)}>
                  {entry.status_code}
                </Badge>
              )}
            </Table.Td>
            <Table.Td style={{ whiteSpace: "nowrap" }}>{formatMs(entry.response_time_ms)}</Table.Td>
          </>
        ) : null}
        <Table.Td>
          <Badge size="xs" color={LEVEL_COLORS[entry.level] ?? "gray"} variant="light">
            {entry.level}
          </Badge>
        </Table.Td>
        <Table.Td>
          <Group gap={4}>
            <ThreatBadge entry={entry} />
            <NoiseBadge entry={entry} />
          </Group>
        </Table.Td>
        {variant === "line" && (
          <Table.Td style={{ wordBreak: "break-word", maxWidth: 720 }}>{entry.message}</Table.Td>
        )}
        <Table.Td>
          {expandable && (
            <UnstyledButton
              onClick={() => setOpen((v) => !v)}
              aria-label={open ? "Hide raw line" : "Show raw line"}
            >
              {open ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
            </UnstyledButton>
          )}
        </Table.Td>
      </Table.Tr>
      {open && (
        <Table.Tr>
          <Table.Td colSpan={columns}>
            <RawLine entry={entry} />
          </Table.Td>
        </Table.Tr>
      )}
    </Fragment>
  );
}

/**
 * The log table. `request` renders the nginx columns (client IP, path,
 * status, response time); `line` renders container and system log lines.
 * `showOrigin` adds host and service columns for cross-host views.
 */
export function LogsTable({
  entries,
  variant,
  showOrigin = false,
}: {
  entries: LogEntryRow[];
  variant: "request" | "line";
  showOrigin?: boolean;
}) {
  if (entries.length === 0) {
    return (
      <Text c="dimmed" size="sm" py="sm">
        No entries in this window.
      </Text>
    );
  }
  return (
    <Table.ScrollContainer minWidth={720}>
      <Table highlightOnHover verticalSpacing="xs" fz="sm">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Time (UTC)</Table.Th>
            {showOrigin && (
              <>
                <Table.Th>Host</Table.Th>
                <Table.Th>Service</Table.Th>
              </>
            )}
            {variant === "request" ? (
              <>
                <Table.Th>Client IP</Table.Th>
                <Table.Th>Path</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Time</Table.Th>
              </>
            ) : null}
            <Table.Th>Level</Table.Th>
            <Table.Th>Flags</Table.Th>
            {variant === "line" && <Table.Th>Message</Table.Th>}
            <Table.Th aria-label="Raw line" />
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {entries.map((entry) => (
            <LogRow key={entry.id} entry={entry} variant={variant} showOrigin={showOrigin} />
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  );
}
