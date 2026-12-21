import { MantineProvider } from "@mantine/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { LogEntryRow } from "../api/types";
import { LogsTable } from "./LogsTable";

const entry: LogEntryRow = {
  id: "6f1c1c8e-0000-4000-8000-000000000001",
  timestamp: "2026-12-21T10:32:00Z",
  host: "198.51.100.13",
  service: "shop.example.com",
  unit_type: "nginx-vhost",
  level: "security",
  message: "GET /users?id=1 400",
  raw_line: '203.0.113.9 - - [21/Dec/2026:10:32:00 +0000] "GET /users?id=1 HTTP/1.1" 400 0',
  client_ip: "203.0.113.9",
  request_path: "/users?id=1",
  status_code: 400,
  response_time_ms: 12,
  is_noise: false,
  noise_reason: null,
  threat_level: "high",
  threat_categories: ["sql-injection"],
};

function renderTable(entries: LogEntryRow[]) {
  return render(
    <MantineProvider env="test">
      <LogsTable entries={entries} variant="request" showOrigin />
    </MantineProvider>,
  );
}

describe("LogsTable", () => {
  it("shows the request columns, badges and expands the raw line", () => {
    renderTable([entry]);
    expect(screen.getByText("/users?id=1")).toBeInTheDocument();
    expect(screen.getByText("203.0.113.9")).toBeInTheDocument();
    expect(screen.getByText("400")).toBeInTheDocument();
    expect(screen.getByText("high · sql-injection")).toBeInTheDocument();
    expect(screen.queryByText(/HTTP\/1.1/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Show raw line" }));
    expect(screen.getByText(/HTTP\/1.1/)).toBeInTheDocument();
  });

  it("shows an empty state", () => {
    renderTable([]);
    expect(screen.getByText("No entries in this window.")).toBeInTheDocument();
  });
});
