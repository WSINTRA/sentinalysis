// The reader key lives in sessionStorage by default (gone when the tab
// closes); "remember on this device" opts into localStorage. It is never
// put in a URL.

const SESSION_KEY = "sentinel.key";
const REMEMBER_KEY = "sentinel.key.remember";

/** Dispatched when the key is cleared, so the app returns to the gate. */
export const LOCK_EVENT = "sentinel:lock";

export function getKey(): string | null {
  return sessionStorage.getItem(SESSION_KEY) ?? localStorage.getItem(REMEMBER_KEY);
}

export function storeKey(key: string, remember: boolean): void {
  sessionStorage.removeItem(SESSION_KEY);
  localStorage.removeItem(REMEMBER_KEY);
  if (remember) localStorage.setItem(REMEMBER_KEY, key);
  else sessionStorage.setItem(SESSION_KEY, key);
}

export function clearKey(): void {
  sessionStorage.removeItem(SESSION_KEY);
  localStorage.removeItem(REMEMBER_KEY);
  window.dispatchEvent(new Event(LOCK_EVENT));
}
