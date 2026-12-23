import { Badge, Modal, SimpleGrid, Stack, Table, Text, UnstyledButton } from "@mantine/core";
import { IconChevronRight } from "@tabler/icons-react";
import { useState } from "react";
import type { TelemetryEventRow } from "../api/types";
import { formatTime } from "../util/format";

function Field({ label, value }: { label: string; value: string }) {
  return (
    <SimpleGrid cols={2} spacing={2}>
      <Text size="sm" c="dimmed">
        {label}
      </Text>
      <Text size="sm" style={{ wordBreak: "break-word" }}>
        {value}
      </Text>
    </SimpleGrid>
  );
}

function PayloadList({ title, entries }: { title: string; entries: [string, string | number][] }) {
  if (entries.length === 0) return null;
  return (
    <>
      <Text size="sm" fw={600} mt="sm">
        {title}
      </Text>
      <Table verticalSpacing="xs" fz="sm">
        <Table.Tbody>
          {entries.map(([key, value]) => (
            <Table.Tr key={key}>
              <Table.Td style={{ width: "40%", wordBreak: "break-word" }}>
                <Text size="sm" ff="monospace" c="dimmed">
                  {key}
                </Text>
              </Table.Td>
              <Table.Td style={{ wordBreak: "break-word" }}>
                <Text size="sm" ff="monospace">
                  {String(value)}
                </Text>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </>
  );
}

function EventModal({ event, onClose }: { event: TelemetryEventRow | null; onClose: () => void }) {
  if (event === null) return null;
  const labels = Object.entries(event.labels);
  const measures = Object.entries(event.measures);
  return (
    <Modal opened onClose={onClose} title={`Event: ${event.name}`} size="lg">
      <Stack gap={0}>
        <Field label="Time (UTC)" value={formatTime(event.timestamp)} />
        <Field label="Session" value={event.session} />
        <Field label="Batch / position" value={`${event.seq ?? "–"} / ${event.idx}`} />
        <Field label="App version" value={event.app_version} />
        <Field label="Visitor" value={event.visitor ?? "–"} />
        <Field label="Browser / OS" value={`${event.browser} / ${event.os}`} />
        <Field label="Bot" value={event.bot ? "yes" : "no"} />
        <PayloadList title="Labels" entries={labels} />
        <PayloadList title="Measures" entries={measures} />
      </Stack>
    </Modal>
  );
}

/**
 * The raw event browser: the newest events of one app, newest first.
 * Clicking a row (or its chevron) opens the full stored payload — every
 * label and measure the page sent — in a modal. Bots are shown, flagged.
 */
export function TelemetryEventsTable({ events }: { events: TelemetryEventRow[] }) {
  const [selected, setSelected] = useState<TelemetryEventRow | null>(null);

  if (events.length === 0) {
    return (
      <Text c="dimmed" size="sm">
        No events in this window.
      </Text>
    );
  }
  return (
    <>
      <Table.ScrollContainer minWidth={560}>
        <Table highlightOnHover verticalSpacing="xs" fz="sm">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Time (UTC)</Table.Th>
              <Table.Th>Event</Table.Th>
              <Table.Th>Session</Table.Th>
              <Table.Th>Browser / OS</Table.Th>
              <Table.Th>Flags</Table.Th>
              <Table.Th aria-label="Raw payload" />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {events.map((event) => (
              <Table.Tr
                key={event.id}
                style={{ cursor: "pointer" }}
                onClick={() => setSelected(event)}
              >
                <Table.Td style={{ whiteSpace: "nowrap" }}>{formatTime(event.timestamp)}</Table.Td>
                <Table.Td>{event.name}</Table.Td>
                <Table.Td style={{ maxWidth: 200, wordBreak: "break-all" }}>
                  <Text size="sm" lineClamp={1} title={event.session}>
                    {event.session}
                  </Text>
                </Table.Td>
                <Table.Td>
                  {event.browser} / {event.os}
                </Table.Td>
                <Table.Td>
                  {event.bot && (
                    <Badge size="xs" color="gray" variant="light">
                      bot
                    </Badge>
                  )}
                </Table.Td>
                <Table.Td>
                  <UnstyledButton
                    aria-label={`Show raw payload of ${event.name} at ${formatTime(event.timestamp)}`}
                    onClick={(clickEvent) => {
                      clickEvent.stopPropagation();
                      setSelected(event);
                    }}
                  >
                    <IconChevronRight size={14} />
                  </UnstyledButton>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      <EventModal event={selected} onClose={() => setSelected(null)} />
    </>
  );
}
