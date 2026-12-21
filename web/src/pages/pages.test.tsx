import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getKey, storeKey } from "../api/keyStore";
import { makeRouter } from "../router";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function renderAt(path: string) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const router = makeRouter(createMemoryHistory({ initialEntries: [path] }));
  return render(
    <MantineProvider env="test">
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </MantineProvider>,
  );
}

const STATUS = { now: "2026-12-21T10:00:00Z", version: "0.2.0", permissions: ["read:ops"] };

const HOSTS = {
  now: "2026-12-21T10:00:00Z",
  hosts: [
    {
      agent_id: "web-01",
      hostname: "198.51.100.13",
      online: true,
      first_seen_at: "2026-12-01T00:00:00Z",
      last_seen_at: "2026-12-21T09:59:30Z",
      telemetry_active: true,
      metrics: {
        timestamp: "2026-12-21T09:59:30Z",
        cpu_usage_percent: 12.5,
        memory_used_bytes: 1024 ** 3,
        memory_total_bytes: 2 * 1024 ** 3,
        disk_used_bytes: 10 * 1024 ** 3,
        disk_total_bytes: 20 * 1024 ** 3,
        load_avg_1m: 0.42,
        load_avg_5m: 0.3,
      },
    },
  ],
};

const NGINX_SERVICES = {
  from: "2026-12-20T10:00:00Z",
  to: "2026-12-21T10:00:00Z",
  services: [
    {
      host: "198.51.100.13",
      service: "shop.example.com",
      requests: 10,
      errors: 1,
      noise: 2,
      unique_client_ips: 4,
      p95_ms: 120,
      threats: 1,
      last_at: "2026-12-21T09:58:00Z",
    },
  ],
};

const SECURITY = {
  from: "2026-12-20T10:00:00Z",
  to: "2026-12-21T10:00:00Z",
  events: 3,
  by_level: [{ level: "high", count: 3 }],
  by_category: [],
  top_sources: [],
  latest: [],
};

function mockApi() {
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/status") return Promise.resolve(jsonResponse(STATUS));
      if (url === "/api/v1/hosts") return Promise.resolve(jsonResponse(HOSTS));
      if (url.startsWith("/api/v1/nginx/services"))
        return Promise.resolve(jsonResponse(NGINX_SERVICES));
      if (url.startsWith("/api/v1/docker/containers"))
        return Promise.resolve(jsonResponse({ from: "", to: "", containers: [] }));
      if (url.startsWith("/api/v1/security/summary"))
        return Promise.resolve(jsonResponse(SECURITY));
      return Promise.resolve(jsonResponse({ error: `unexpected ${url}` }, 404));
    }),
  );
}

describe("dashboard pages", () => {
  beforeEach(() => {
    sessionStorage.clear();
    localStorage.clear();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("sends a keyless visitor to the unlock screen", async () => {
    renderAt("/hosts");
    expect(await screen.findByText(/Enter a reader key/)).toBeInTheDocument();
  });

  it("shows the overview tiles and hosts from the read service", async () => {
    storeKey("snt_aaaaaaaa_secret", false);
    mockApi();
    renderAt("/");
    expect(await screen.findByText("1/1")).toBeInTheDocument();
    expect(screen.getByText("198.51.100.13")).toBeInTheDocument();
    expect(screen.getByText("telemetry")).toBeInTheDocument();
    expect(screen.getByText("12.5%")).toBeInTheDocument();
    expect(screen.getByText("Nginx logs")).toBeInTheDocument();
  });

  it("shows the rate limit message when the budget is spent", async () => {
    storeKey("snt_aaaaaaaa_secret", false);
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url === "/api/v1/status") return Promise.resolve(jsonResponse(STATUS));
        return Promise.resolve(jsonResponse({ error: "too many attempts" }, 429));
      }),
    );
    renderAt("/");
    expect(await screen.findByText(/Too many requests/)).toBeInTheDocument();
  });

  it("unlocks with a valid reader key and stores it", async () => {
    mockApi();
    renderAt("/unlock");
    const input = await screen.findByLabelText(/API key/);
    fireEvent.change(input, { target: { value: "snt_aaaaaaaa_secret" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(getKey()).toBe("snt_aaaaaaaa_secret"));
    expect(await screen.findByText("1/1")).toBeInTheDocument();
  });

  it("refuses a key without read permissions without storing it", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse({ now: "", version: "0.2.0", permissions: [] })),
    );
    renderAt("/unlock");
    const input = await screen.findByLabelText(/API key/);
    fireEvent.change(input, { target: { value: "snt_bbbbbbbb_daemon" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
    expect(await screen.findByText("No read permission")).toBeInTheDocument();
    expect(getKey()).toBeNull();
  });
});
