import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, AuthError, api, RateLimitError, request, verifyKey } from "./client";
import { getKey, storeKey } from "./keyStore";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("api client", () => {
  beforeEach(() => {
    sessionStorage.clear();
    localStorage.clear();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("sends the stored key as X-API-KEY and returns the body", async () => {
    storeKey("snt_aaaaaaaa_secret", false);
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ status: "ok" }));
    vi.stubGlobal("fetch", fetchMock);
    const body = await request<{ status: string }>("/api/v1/health");
    expect(body).toEqual({ status: "ok" });
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/v1/health");
    expect((init.headers as Record<string, string>)["X-API-KEY"]).toBe("snt_aaaaaaaa_secret");
  });

  it("clears the key on 401 and throws AuthError", async () => {
    storeKey("bad", false);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ error: "invalid key" }, 401)));
    await expect(request("/api/v1/hosts")).rejects.toBeInstanceOf(AuthError);
    expect(getKey()).toBeNull();
  });

  it("keeps the key on 403 and surfaces the server message", async () => {
    storeKey("ops-only", false);
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse({ error: "key lacks read:ops" }, 403)),
    );
    const failure = await request("/api/v1/hosts").catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    expect((failure as ApiError).status).toBe(403);
    expect((failure as ApiError).message).toBe("key lacks read:ops");
    expect(getKey()).toBe("ops-only");
  });

  it("maps 429 to RateLimitError", async () => {
    storeKey("key", false);
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse({ error: "too many attempts" }, 429)),
    );
    await expect(request("/api/v1/logs")).rejects.toBeInstanceOf(RateLimitError);
  });

  it("builds endpoint URLs with encoded segments and query parameters", async () => {
    storeKey("key", false);
    const fetchMock = vi.fn((_input: RequestInfo | URL) =>
      Promise.resolve(jsonResponse({ entries: [], next_before: null })),
    );
    vi.stubGlobal("fetch", fetchMock);
    await api.nginxSummary("web 01", "shop.example.com", 7);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      "/api/v1/nginx/web%2001/shop.example.com/summary?days=7",
    );
    await api.logs({
      kind: "nginx",
      host: "web-01",
      service: "shop.example.com",
      days: 1,
      noise: "only",
      limit: 50,
    });
    expect(fetchMock.mock.calls[1]?.[0]).toBe(
      "/api/v1/logs?kind=nginx&host=web-01&service=shop.example.com&noise=only&days=1&limit=50",
    );
  });

  it("verifies keys without storing them", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(jsonResponse({ now: "", version: "0.2.0", permissions: ["read:ops"] })),
    );
    await expect(verifyKey("candidate")).resolves.toEqual({
      kind: "ok",
      permissions: ["read:ops"],
      version: "0.2.0",
    });
    expect(getKey()).toBeNull();

    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ error: "invalid" }, 401)));
    await expect(verifyKey("bad")).resolves.toEqual({ kind: "invalid" });

    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ error: "slow" }, 429)));
    await expect(verifyKey("busy")).resolves.toEqual({ kind: "rate-limited" });

    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("offline")));
    await expect(verifyKey("x")).resolves.toEqual({ kind: "unreachable" });
  });
});
