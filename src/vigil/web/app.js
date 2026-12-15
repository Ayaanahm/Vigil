"use strict";
// Vigil dashboard. Loads /api/state (or ?data=file.json), draws it, and can replay the log in time order.

const $ = (id) => document.getElementById(id);
const SEV = ["critical", "high", "medium", "low"];
const COLORS = { ok: "#34d399", fail: "#f87171", inv: "#64748b", critical: "#ff4d5e", high: "#ff8a3d", medium: "#f5c542", low: "#7c8ba1" };
const params = new URLSearchParams(location.search);

let S = null;          // the state from the server
let cursor = Infinity; // replay position (ms since epoch); Infinity = show everything
let selected = null;   // selected incident id
let playing = false;

const fmt = (n) => n.toLocaleString("en-US");
const t = (iso) => new Date(iso).getTime();
const clock = (ms) => new Date(ms).toISOString().replace("T", " ").slice(5, 16);

function visibleIncidents() {
  return S.incidents.filter((i) => t(i.detected_at) <= cursor);
}

function bucketTotals() {
  const tl = S.timeline, step = tl.minutes * 60000, start = t(tl.start);
  const out = { s: 0, f: 0, i: 0 };
  tl.buckets.forEach((b, k) => {
    const b0 = start + k * step;
    if (b0 > cursor) return;
    const frac = Math.min(1, (cursor - b0) / step);
    out.s += b.s * frac; out.f += b.f * frac; out.i += b.i * frac;
  });
  return out;
}

function renderStats() {
  const sm = S.summary, all = cursor === Infinity;
  const tot = all ? { s: sm.successes, f: sm.failures, i: sm.invalid_user } : bucketTotals();
  $("sEvents").textContent = fmt(Math.round(tot.s + tot.f + tot.i));
  $("sFail").textContent = fmt(Math.round(tot.f));
  $("sOk").textContent = fmt(Math.round(tot.s));
  $("sInvalid").textContent = `+ ${fmt(Math.round(tot.i))} for names that don't exist`;
  $("sUsers").textContent = `${fmt(sm.users)} account names seen`;
  if (sm.first) $("sRange").textContent = `${clock(t(sm.first))} → ${clock(t(sm.last))} UTC`;
  const inc = visibleIncidents();
  $("sInc").textContent = inc.length;
  $("sSev").innerHTML = SEV.map((s) => {
    const n = inc.filter((i) => i.severity === s).length;
    return n ? `<span class="pill n ${s}">${n} ${s}</span>` : "";
  }).join("");
  const ips = new Set();
  inc.forEach((i) => { if (i.rule !== "risky_login" && i.rule !== "impossible_travel") i.ips.forEach((x) => ips.add(x)); });
  $("sIps").textContent = ips.size;
  $("sIpsSub").textContent = `out of ${fmt(sm.ips)} IPs in the log`;
  $("clock").textContent = all ? `${S.incidents.length} incidents` : `${clock(cursor)} UTC`;
}

function renderTimeline() {
  const cv = $("tl"), dpr = window.devicePixelRatio || 1;
  const w = cv.clientWidth, h = cv.clientHeight;
  cv.width = w * dpr; cv.height = h * dpr;
  const g = cv.getContext("2d");
  g.scale(dpr, dpr);
  const tl = S.timeline, n = tl.buckets.length;
  if (!n) return;
  const padL = 40, padB = 22, padT = 18, W = w - padL - 8, H = h - padB - padT;
  const max = Math.max(1, ...tl.buckets.map((b) => b.s + b.f + b.i));
  const step = tl.minutes * 60000, start = t(tl.start), end = start + n * step;
  const x = (ms) => padL + ((ms - start) / (end - start)) * W;
  g.font = "11px Inter, sans-serif"; g.fillStyle = "#5d6b7d"; g.strokeStyle = "#1d2734"; g.lineWidth = 1;
  for (let k = 0; k <= 3; k++) {
    const y = padT + H - (H * k) / 3;
    g.beginPath(); g.moveTo(padL, y + .5); g.lineTo(padL + W, y + .5); g.stroke();
    g.fillText(fmt(Math.round((max * k) / 3)), 4, y + 4);
  }
  const bw = Math.max(1, W / n - (n > 120 ? 0.5 : 1.5));
  tl.buckets.forEach((b, k) => {
    const b0 = start + k * step;
    const shown = b0 <= cursor;
    let y = padT + H;
    for (const [key, col] of [["s", COLORS.ok], ["f", COLORS.fail], ["i", COLORS.inv]]) {
      const bh = (b[key] / max) * H;
      g.fillStyle = col; g.globalAlpha = shown ? (key === "f" ? 0.85 : 0.9) : 0.12;
      g.fillRect(x(b0), y - bh, bw, bh); y -= bh;
    }
  });
  g.globalAlpha = 1;
  // ticks
  const ticks = 6;
  g.fillStyle = "#5d6b7d";
  for (let k = 0; k <= ticks; k++) {
    const ms = start + ((end - start) * k) / ticks;
    const label = (end - start) > 3 * 86400000 ? new Date(ms).toISOString().slice(5, 10) : new Date(ms).toISOString().slice(11, 16);
    g.fillText(label, Math.min(x(ms) - 12, padL + W - 34), h - 6);
  }
  // incident markers
  visibleIncidents().forEach((i) => {
    const xx = x(t(i.detected_at));
    g.fillStyle = COLORS[i.severity];
    g.beginPath(); g.arc(xx, padT - 7, i.id === selected ? 5.5 : 4, 0, 7); g.fill();
    if (i.id === selected) { g.strokeStyle = COLORS[i.severity]; g.globalAlpha = .5; g.beginPath(); g.moveTo(xx, padT - 2); g.lineTo(xx, padT + H); g.stroke(); g.globalAlpha = 1; }
  });
  if (cursor !== Infinity) {
    const xx = Math.min(x(cursor), padL + W);
    g.strokeStyle = "#f5a524"; g.lineWidth = 2;
    g.beginPath(); g.moveTo(xx, padT - 12); g.lineTo(xx, padT + H); g.stroke();
  }
}

const shownIds = new Set();
function incidentCard(i) {
  const fresh = !shownIds.has(i.id); shownIds.add(i.id);
  const when = new Date(i.detected_at).toISOString().slice(5, 16).replace("T", " ");
  return `<div class="inc ${i.id === selected ? "sel" : ""} ${fresh && playing ? "new" : ""}" data-id="${i.id}">
    <span class="pill ${i.severity}">${i.severity}</span><span class="t">${esc(i.title)}</span><span class="when">${when}</span>
    <span class="k">${esc(i.key)} · ${fmt(i.events)} ${i.events === 1 ? "event" : "events"}</span></div>`;
}

function renderIncidents() {
  const inc = visibleIncidents().slice().sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || b.score - a.score || t(a.detected_at) - t(b.detected_at));
  $("incCount").textContent = `${inc.length} open`;
  $("incidents").innerHTML = inc.map(incidentCard).join("") || `<div class="muted">Nothing suspicious yet.</div>`;
  document.querySelectorAll(".inc").forEach((el) => el.addEventListener("click", () => { selected = +el.dataset.id; render(); }));
}

function renderDetail() {
  const i = S.incidents.find((x) => x.id === selected && t(x.detected_at) <= cursor);
  const d = $("detail");
  if (!i) { d.innerHTML = `<div class="empty">Pick an incident to see why it was raised.</div>`; return; }
  const mins = Math.max(0, (t(i.last) - t(i.first)) / 60000);
  const dur = mins < 1 ? "<1 min" : mins < 120 ? `${Math.round(mins)} min` : `${(mins / 60).toFixed(1)} h`;
  d.innerHTML = `
    <div class="d-head"><span class="pill ${i.severity}">${i.severity}</span><h3 class="d-title">${esc(i.title)}</h3><span class="mitre">MITRE ATT&amp;CK ${i.mitre}</span></div>
    <div class="d-key">${esc(i.key)} · detected ${clock(t(i.detected_at))} UTC</div>
    <div class="facts">
      <div class="fact"><b>${fmt(i.events)}</b><span>${i.events === 1 ? "event" : "events"}</span></div>
      <div class="fact"><b>${i.users.length}</b><span>${i.users.length === 1 ? "account" : "accounts"}</span></div>
      <div class="fact"><b>${i.ips.length}</b><span>${i.ips.length === 1 ? "IP address" : "IP addresses"}</span></div>
      <div class="fact"><b>${dur}</b><span>duration</span></div>
    </div>
    ${i.score ? `<div class="d-sec">Risk ${i.score}/100</div><div class="meter"><i style="width:${i.score}%"></i></div>` : ""}
    <div class="d-sec">Why it was raised</div>
    <ul class="reasons">${i.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
    <div class="d-sec">Evidence from the log</div>
    <div class="evidence">${i.evidence.map((e) => `<span class="ln">${e.line}</span>${evidenceLine(e.text)}`).join("\n")}</div>`;
}

// JSON log lines are long; show the fields that matter in a fixed order.
function evidenceLine(text) {
  if (!text.startsWith("{")) return esc(text);
  try {
    const o = JSON.parse(text);
    const ts = String(o.ts || o.timestamp || "").replace("T", " ").slice(0, 19);
    const out = String(o.outcome || o.result || "");
    return `${esc(ts)}  <span class="o-${esc(out)}">${esc(out.padEnd(12))}</span> ${esc(String(o.user).padEnd(16))} from ${esc(o.ip)}${o.device ? `  <span style="color:#5d6b7d">${esc(o.device)}</span>` : ""}`;
  } catch { return esc(text); }
}

function renderRisky() {
  const rows = S.risky_logins.filter((r) => t(r.ts) <= cursor).slice(0, 12);
  $("risky").innerHTML = rows.map((r) => {
    const col = r.score >= 80 ? COLORS.critical : r.score >= 60 ? COLORS.high : r.score >= 30 ? COLORS.medium : COLORS.low;
    return `<tr><td><span class="score">${r.score}<span class="bar"><i style="width:${r.score}%;background:${col}"></i></span></span></td>
      <td class="mono">${clock(t(r.ts))}</td><td>${esc(r.user)}</td><td class="mono">${esc(r.ip)}<br>${esc(r.city)}, ${esc(r.country)}</td>
      <td class="why">${esc(r.reasons.join("; ") || "nothing unusual")}${r.learning ? " (still learning this user)" : ""}</td></tr>`;
  }).join("") || `<tr><td colspan="5" class="muted">No successful logins yet.</td></tr>`;
}

function render() {
  renderStats(); renderTimeline(); renderIncidents(); renderDetail(); renderRisky();
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// Replay: walk the cursor from the first to the last event in about `seconds`.
function replay(seconds = 24) {
  if (!S.summary.first) return;
  const a = t(S.timeline.start), b = t(S.summary.last) + 60000;
  playing = true; $("play").textContent = "■ Stop"; $("play").classList.add("on");
  selected = null;
  const t0 = performance.now();
  const tick = (now) => {
    if (!playing) return;
    const f = Math.min(1, (now - t0) / (seconds * 1000));
    cursor = a + (b - a) * f;
    const latest = visibleIncidents().sort((x, y) => SEV.indexOf(x.severity) - SEV.indexOf(y.severity) || t(y.detected_at) - t(x.detected_at))[0];
    if (latest) selected = latest.id;
    render();
    if (f < 1) requestAnimationFrame(tick); else stop();
  };
  requestAnimationFrame(tick);
}
function stop() { playing = false; cursor = Infinity; $("play").textContent = "▶ Replay"; $("play").classList.remove("on"); render(); }
window.vigil = { replay, stop, setCursor: (iso) => { cursor = iso ? t(iso) : Infinity; render(); }, select: (id) => { selected = id; render(); } };

async function load() {
  const url = params.get("data") || "/api/state";
  const res = await fetch(url, { cache: "no-store" });
  S = await res.json();
  $("source").textContent = S.source;
  $("liveDot").classList.toggle("live", !!S.live);
  if (selected === null && S.incidents.length) {
    selected = S.incidents.slice().sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || b.score - a.score)[0].id;
  }
  if (!playing) render();
}

$("play").addEventListener("click", () => (playing ? stop() : replay(+(params.get("seconds") || 24))));
window.addEventListener("resize", () => S && render());
load().then(() => {
  if (params.get("replay")) replay(+(params.get("seconds") || 24));
  if (S.live) setInterval(() => { if (!playing) load(); }, 2000);
});
