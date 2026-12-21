# App telemetry: the client side

How a web page sends anonymous telemetry to Sentinel. The first client is a
browser game (its plan is `docs/TELEMETRY_PLAN.md` in the game's
repository). The server side is in [`DEPLOY.md`](../DEPLOY.md) section 7.

The page posts to **its own site** (`/api/beacon`). nginx on that server
proxies the request to the local Sentinel daemon. The daemon checks it,
derives a same-day visitor hash, drops the visitor's address and user agent,
and forwards the events to the hub. The page never talks to the hub, so
there is no CORS, no third-party request, and no cookie.

## The envelope (schema v1)

One JSON body per request, any content type (`sendBeacon` may send
`text/plain`):

```json
{
  "v": 1,
  "sid": "q7Z2mX0bYk4uTn1a",
  "seq": 3,
  "ver": "beta1+a1b2c3d",
  "t": 80510,
  "evs": [
    { "k": "tick", "t": 80500, "act": 58, "q": "high", "fps": { "p50": 59, "p10": 48 } }
  ]
}
```

| Field | Rule |
|---|---|
| `v` | `1`. Any other version refuses the batch (`400 unsupported_version`). |
| `sid` | Random per page load, 8 to 64 of `[A-Za-z0-9_-]` (the first client sends 16 base62). Keep it in memory only. |
| `seq` | The session's batch number, from 0. With an event's position in `evs` it makes a retried batch a duplicate, stored once. Optional, but then there is no dedupe. |
| `ver` | The build, up to 40 characters. Empty becomes `unknown`. |
| `t` | `performance.now()` when the batch is sent, in whole ms. |
| `evs` | Up to 30 events. Extra events are dropped and counted. |

Each event has `k` (its name, `[a-z][a-z0-9_.:-]`, up to 32 characters) and
`t` (`performance.now()` when it happened). **The page's clock is never
trusted**: the stored time is the daemon's receive time minus (batch `t` −
event `t`), clamped to 0 to 6 hours.

Every other field of an event is kept, flattened:

| In the event | Stored as |
|---|---|
| a number: `"act": 58` | measure `act` = 58 |
| a string or bool: `"q": "high"`, `"ok": true` | label `q` = `high`, label `ok` = `true` |
| one level of object: `"ms": { "wasm": 4020 }`, `"src": { "s": "instagram" }` | measure `ms.wasm`, label `src.s` |
| an array of scalars: `"eggs": ["clocks", "derby"]` | label `eggs` = `clocks,derby` |
| `null` | nothing |

Field names are `[a-z][a-z0-9_]*`. A child name may also start with a digit
(`errs.9f3c21aa`). Keys are at most 48 bytes, an event has at most 24 labels
and 24 measures, and label values are cut to 200 characters. A deeper object,
a bad name or a non-finite number drops that one event (`bad_field`), not the
batch.

## Limits and answers

| Answer | When |
|---|---|
| `204` | Accepted. Some events may still have been dropped; the daemon counts them in its journal. |
| `400` | Not JSON, wrong `v`, bad `sid` or `ver`. Do not retry. |
| `403` | `Origin` is not one of the app's configured origins. |
| `404` | Unknown app. |
| `413` | Body over 8 KB (keep batches near 4 KB). |
| `429` | Over the per-visitor rate (default 30 beacons a minute). Back off. |
| `5xx`, network error | Retry later or drop. Count failures and stop after a few (a circuit breaker). |

Bots are **flagged, not refused**: the daemon marks a batch as bot traffic
from the user agent, or when any event carries `"wd": true` (send
`navigator.webdriver`). The dashboard leaves bot traffic out of the counts.

## What the page must not send

- No identifiers that outlive the page load: no stored ids, no cookies, no
  fingerprint.
- Not the user-agent string (the daemon reads the header itself, once, for
  the browser family and the bot flag). A parse of your own, like
  `dev.br: "Safari"`, is fine.
- No precise device strings (GPU description, exact screen pixels), no URL
  paths or query strings from the referrer (send its host only), and no text
  the player typed.
- Error messages are stored as sent (`err.msg`), so scrub paths and anything
  personal first. The dashboard shows them as plain text, never as HTML.

## Opting out

The page decides, and sends nothing when the player opts out. The first
client's plan turns telemetry off for any of these: the config setting is empty,
`?stats=0`, its "Share anonymous stats" switch is off, `navigator.globalPrivacyControl`
or `navigator.doNotTrack === '1'`, and harness runs. Dropping the queue at the
moment of opting out is enough: the server keeps nothing about a session but
its events.

## A minimal sender

About 40 lines, no dependencies, and it never throws or logs (a game harness
that fails on `console.error` stays green with the endpoint down):

```js
// telemetry.js: anonymous stats to the same site's /api/beacon.
const URL = '/api/beacon'
const off = (() => {
  try {
    return new URLSearchParams(location.search).get('stats') === '0'
      || localStorage.getItem('demo-game-stats') === 'off'
      || navigator.globalPrivacyControl === true || navigator.doNotTrack === '1'
  } catch { return true }
})()
const sid = Array.from(crypto.getRandomValues(new Uint8Array(16)),
  b => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'[b % 62]).join('')
let queue = [], seq = 0, failures = 0
export const ver = 'beta1+a1b2c3d'   // the build

export function send(k, fields = {}, now = false) {
  if (off || failures >= 3) return
  queue.push({ k, t: Math.round(performance.now()), ...fields })
  if (now || queue.length >= 30) flush()
}

function body() {
  const evs = queue.splice(0, 30)
  return evs.length && JSON.stringify({ v: 1, sid, seq: seq++, ver, t: Math.round(performance.now()), evs })
}

export function flush(leaving = false) {
  try {
    const b = body()
    if (!b) return
    if (leaving && navigator.sendBeacon) { navigator.sendBeacon(URL, b); return }
    fetch(URL, { method: 'POST', body: b, keepalive: true, credentials: 'omit',
      headers: { 'content-type': 'text/plain' } })
      .then(r => { failures = r.ok || r.status < 429 ? 0 : failures + 1 }, () => { failures++ })
  } catch { failures++ }
}

setInterval(() => queue.length && flush(), 30000)
addEventListener('visibilitychange', () => document.hidden && flush(true))
addEventListener('pagehide', () => flush(true))
```

Use it like the plan's events:

```js
import * as stats from './telemetry.js'
stats.send('start', { src: { s: 'instagram', c: 'launch' }, dev: { scr: 'm', dpr: 2 },
  wd: navigator.webdriver === true })
stats.send('gpu', { ok: 'ok', vendor: 'apple' }, true)
stats.send('load', { ok: true, ms: { pre: 1830, wasm: 4020, assets: 14100 } }, true)
stats.send('play', { how: 'continue', input: 'mouse' }, true)
stats.send('err', { kind: 'panic', fp: '9f3c21aa', msg: 'index out of bounds' })
stats.send('ms', { m: 'egg', id: 'derby' })
stats.send('end', { why: 'pagehide', play_s: 1650, eggs: ['clocks', 'derby'] })
```

A `400`, `403` or `413` is the page's own bug and is not retried. The sender
above stops after three failures in a row of `429`, `5xx` or network errors.

## What the dashboard reads

The insights use these names, so keep them if you want the panels filled:

| Panel | Reads |
|---|---|
| Visits, visitors per day | every event's session and visitor hash |
| Played | sessions with a `play` event |
| Where visits come from | `start` labels `src.s` (else `src.ref`, else `direct`) and `src.c` |
| WebGPU and loading | `gpu` and `load` labels `ok` and `why` |
| Timings and frame rate | percentiles of every measure, per event (`load` `ms.*`, `tick` `fps.p50`, `end` `play_s`) |
| Top errors | `err` labels `fp` (else the start of `msg`), `kind`, `msg` |
| Milestones | `ms` labels `m` and `id` |
| Versions | `ver` |
| Browsers and systems | the daemon's coarse families from the user agent |

## Differences from the game's TELEMETRY_PLAN

- **Where it runs.** The plan's "agent" is the Sentinel v2 daemon, and the
  plan's REST ingest is a gRPC `SendTelemetry` from the daemon to the hub.
  The page side is unchanged: same-origin `/api/beacon`, nginx sets
  `X-Real-IP`.
- **`ver`** is a batch field here; the plan puts the build in `start`'s
  `build` block (which is also kept, as labels `build.*`). Send both, or put
  `ver` in the envelope only.
- **Storage is generic.** Events go into one `telemetry_events` table with
  label and measure maps rather than the plan's dedicated session columns.
  The plan's hourly rollups are not built; queries run on the raw events.
- **Bots are flagged, not dropped**, and left out of the counts.
- **No `{"perf":0}` kill switch** in the reply yet: the route answers `204`
  with no body.
- **`build.dirty`** is kept as a label, but the dashboard does not filter it
  out yet.
- **Rate limiting** is keyed by the address in the daemon's memory (a
  governor key), not by an HMAC of it. Neither is stored or sent.
