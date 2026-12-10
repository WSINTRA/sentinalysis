// sentinalysis telemetry dashboard. Vanilla JS, no dependencies.
// Every value from the API is shown with textContent: error messages and
// labels come from players' browsers and are never trusted as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const fmt = new Intl.NumberFormat();
const num = (x, digits = 0) =>
  x === null || x === undefined ? "–" : Number(x).toLocaleString(undefined, { maximumFractionDigits: digits });
const when = (t) => (t ? new Date(t).toISOString().replace("T", " ").slice(0, 16) + "Z" : "–");

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

// columns: [heading, row => value, "n" for numeric | "msg"]
function table(target, rows, columns) {
  const box = $(target);
  box.replaceChildren();
  if (!rows || rows.length === 0) {
    box.append(el("p", "No data in this window.", "empty"));
    return;
  }
  const t = el("table");
  const head = el("tr");
  for (const [h, , cls] of columns) head.append(el("th", h, cls === "n" ? "n" : undefined));
  t.append(head);
  for (const r of rows) {
    const tr = el("tr");
    for (const [, get, cls] of columns) tr.append(el("td", get(r), cls));
    t.append(tr);
  }
  box.append(t);
}

function tiles(target, items) {
  const box = $(target);
  box.replaceChildren();
  for (const [label, value] of items) {
    const d = el("div", undefined, "tile");
    d.append(el("b", value), el("span", label));
    box.append(d);
  }
}

function bars(target, rows, get) {
  const box = $(target);
  box.replaceChildren();
  if (rows.length === 0) return;
  const max = Math.max(1, ...rows.map(get));
  const chart = el("div", undefined, "chart");
  for (const r of rows) {
    const b = el("div");
    b.style.height = `${(100 * get(r)) / max}%`;
    b.title = `${r.day}: ${fmt.format(get(r))}`;
    chart.append(b);
  }
  const axis = el("div", undefined, "axis");
  axis.append(el("span", rows[0].day), el("span", `max ${fmt.format(max)}`), el("span", rows[rows.length - 1].day));
  box.append(chart, axis);
}

async function getJson(path) {
  const r = await fetch(path, { credentials: "same-origin", cache: "no-store" });
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.json();
}

function render(d) {
  const t = d.totals;
  tiles("totals", [
    ["sessions (page loads)", fmt.format(t.sessions)],
    ["visitor-days", fmt.format(t.visitor_days)],
    ["sessions that pressed play", fmt.format(t.played_sessions)],
    ["events", fmt.format(t.events)],
    ["bot sessions (excluded)", fmt.format(t.bot_sessions)],
  ]);
  bars("daily-chart", d.daily, (r) => r.visitors);
  table("daily", [...d.daily].reverse(), [
    ["day (UTC)", (r) => r.day],
    ["visitors", (r) => fmt.format(r.visitors), "n"],
    ["sessions", (r) => fmt.format(r.sessions), "n"],
    ["played", (r) => fmt.format(r.played), "n"],
    ["events", (r) => fmt.format(r.events), "n"],
  ]);
  table("sources", d.sources, [
    ["source", (r) => r.source],
    ["campaign", (r) => r.campaign || "–"],
    ["sessions", (r) => fmt.format(r.sessions), "n"],
    ["visitors", (r) => fmt.format(r.visitors), "n"],
  ]);
  table("outcomes", d.outcomes, [
    ["event", (r) => r.name],
    ["ok", (r) => r.outcome],
    ["why", (r) => r.why || "–"],
    ["sessions", (r) => fmt.format(r.sessions), "n"],
  ]);
  table("measures", d.measures, [
    ["event", (r) => r.name],
    ["measure", (r) => r.measure],
    ["n", (r) => fmt.format(r.n), "n"],
    ["p50", (r) => num(r.p50, 1), "n"],
    ["p75", (r) => num(r.p75, 1), "n"],
    ["p90", (r) => num(r.p90, 1), "n"],
    ["p95", (r) => num(r.p95, 1), "n"],
  ]);
  table("errors", d.errors, [
    ["fingerprint", (r) => r.fingerprint],
    ["kind", (r) => r.kind || "–"],
    ["message", (r) => r.message, "msg"],
    ["sessions", (r) => fmt.format(r.sessions), "n"],
    ["events", (r) => fmt.format(r.events), "n"],
    ["last version", (r) => r.last_version || "–"],
    ["last seen", (r) => when(r.last_seen)],
  ]);
  table("versions", d.versions, [
    ["version", (r) => r.version],
    ["sessions", (r) => fmt.format(r.sessions), "n"],
    ["first seen", (r) => when(r.first_seen)],
    ["last seen", (r) => when(r.last_seen)],
  ]);
  table("platforms", d.platforms, [
    ["browser", (r) => r.browser],
    ["os", (r) => r.os],
    ["sessions", (r) => fmt.format(r.sessions), "n"],
  ]);
  table("milestones", d.milestones, [
    ["kind", (r) => r.kind],
    ["id", (r) => r.id],
    ["sessions", (r) => fmt.format(r.sessions), "n"],
  ]);
  table("events", d.events, [
    ["event", (r) => r.name],
    ["events", (r) => fmt.format(r.events), "n"],
    ["sessions", (r) => fmt.format(r.sessions), "n"],
  ]);
}

function renderHub(s) {
  const t = s.telemetry;
  const rejected = Object.entries(t.rejected).map(([k, v]) => `${k} ${v}`).join(", ") || "none";
  const rows = Object.entries(t.agents).map(([agent, a]) => ({ agent, ...a }));
  const box = $("hub");
  box.replaceChildren(
    el("p", `Hub ${s.version}, up since ${when(t.started_at)}. Stored ${fmt.format(t.stored)} events, ` +
      `${fmt.format(t.duplicates)} duplicates skipped. Rejected at the hub: ${rejected}.`),
  );
  const holder = el("div");
  holder.id = "hub-agents";
  box.append(holder);
  const list = (m) => Object.entries(m).map(([k, v]) => `${k} ${v}`).join(", ") || "–";
  table("hub-agents", rows, [
    ["daemon", (r) => r.agent],
    ["last forward", (r) => when(r.last_forward)],
    ["batches", (r) => fmt.format(r.batches), "n"],
    ["stored", (r) => fmt.format(r.stored), "n"],
    ["beacons ok", (r) => fmt.format(r.edge_beacons_accepted), "n"],
    ["refused at edge", (r) => list(r.edge_refused)],
    ["events dropped", (r) => list(r.edge_dropped)],
    ["buffer dropped", (r) => fmt.format(r.edge_buffer_dropped), "n"],
  ]);
}

async function load() {
  const note = $("note");
  note.className = "";
  note.textContent = "Loading…";
  try {
    const app = $("app").value;
    const [hub, data] = await Promise.all([
      getJson("/api/v1/hub/status"),
      app ? getJson(`/api/v1/telemetry/insights?app=${encodeURIComponent(app)}&days=${$("days").value}`) : null,
    ]);
    renderHub(hub);
    if (data) render(data);
    note.textContent = `Updated ${when(new Date().toISOString())} · counters since hub start`;
  } catch (e) {
    note.className = "err";
    note.textContent = String(e.message || e);
  }
}

async function init() {
  const params = new URLSearchParams(location.search);
  const apps = await getJson("/api/v1/telemetry/apps").catch(() => []);
  const select = $("app");
  for (const a of apps) select.append(el("option", a));
  if (params.get("app") && apps.includes(params.get("app"))) select.value = params.get("app");
  if (params.get("days")) $("days").value = params.get("days");
  select.addEventListener("change", load);
  $("days").addEventListener("change", load);
  $("reload").addEventListener("click", load);
  await load();
  setInterval(load, 120000);
}

init();
