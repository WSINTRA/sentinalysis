import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearKey, getKey, LOCK_EVENT, storeKey } from "./keyStore";

describe("keyStore", () => {
  beforeEach(() => {
    sessionStorage.clear();
    localStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("keeps the key in sessionStorage by default", () => {
    storeKey("snt_aaaaaaaa_secret", false);
    expect(sessionStorage.getItem("sentinel.key")).toBe("snt_aaaaaaaa_secret");
    expect(localStorage.getItem("sentinel.key.remember")).toBeNull();
    expect(getKey()).toBe("snt_aaaaaaaa_secret");
  });

  it("remembers the key only when asked", () => {
    storeKey("snt_aaaaaaaa_secret", true);
    expect(localStorage.getItem("sentinel.key.remember")).toBe("snt_aaaaaaaa_secret");
    expect(sessionStorage.getItem("sentinel.key")).toBeNull();
    expect(getKey()).toBe("snt_aaaaaaaa_secret");
  });

  it("replaces a previously remembered key when storing a session one", () => {
    storeKey("old", true);
    storeKey("new", false);
    expect(localStorage.getItem("sentinel.key.remember")).toBeNull();
    expect(getKey()).toBe("new");
  });

  it("clears both stores and announces the lock", () => {
    storeKey("key", true);
    storeKey("key", false);
    const listener = vi.fn();
    window.addEventListener(LOCK_EVENT, listener);
    clearKey();
    expect(getKey()).toBeNull();
    expect(listener).toHaveBeenCalledOnce();
    window.removeEventListener(LOCK_EVENT, listener);
  });
});
