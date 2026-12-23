import { MantineProvider } from "@mantine/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { TelemetryEventRow } from "../api/types";
import { TelemetryEventsTable } from "./TelemetryEventsTable";

const event: TelemetryEventRow = {
  id: "6f1c1c8e-0000-4000-8000-000000000001",
  timestamp: "2026-12-21T10:32:00Z",
  name: "read",
  session: "q7Z2mX0bYk4uTn1a",
  seq: 2,
  idx: 0,
  app_version: "beta1",
  visitor: "0123456789abcdef",
  browser: "chrome",
  os: "ios",
  bot: false,
  labels: { page: "blog/how-we-build", via: "twitter" },
  measures: { ms: 4123 },
};

const botEvent: TelemetryEventRow = { ...event, id: "b", name: "start", bot: true, labels: {} };

function renderTable(events: TelemetryEventRow[]) {
  return render(
    <MantineProvider env="test">
      <TelemetryEventsTable events={events} />
    </MantineProvider>,
  );
}

describe("TelemetryEventsTable", () => {
  it("lists events and opens the raw payload on click", () => {
    renderTable([event, botEvent]);
    expect(screen.getByText("read")).toBeInTheDocument();
    expect(screen.getByText("start")).toBeInTheDocument();
    expect(screen.getByText("bot")).toBeInTheDocument();
    expect(screen.queryByText("blog/how-we-build")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Show raw payload of read/ }));
    expect(screen.getByText("blog/how-we-build")).toBeInTheDocument();
    expect(screen.getByText("twitter")).toBeInTheDocument();
    expect(screen.getByText("4123")).toBeInTheDocument();
    expect(screen.getByText("Event: read")).toBeInTheDocument();
  });

  it("shows an empty state", () => {
    renderTable([]);
    expect(screen.getByText("No events in this window.")).toBeInTheDocument();
  });
});
