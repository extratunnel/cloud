// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Small helpers shared by every page: DOM building (text only, no innerHTML from data), API calls, toasts, modals.

export function h(tag, attrs, ...kids) {
  const [name, ...classes] = tag.split(".");
  const el = name === "svg" || SVG_TAGS.has(name) ? document.createElementNS("http://www.w3.org/2000/svg", name) : document.createElement(name || "div");
  if (classes.length) el.setAttribute("class", classes.join(" "));
  if (attrs && (typeof attrs !== "object" || attrs instanceof Node || Array.isArray(attrs))) { kids.unshift(attrs); attrs = null; }
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "class") el.setAttribute("class", (el.getAttribute("class") ? el.getAttribute("class") + " " : "") + v);
    else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
    else if (k === "value" && "value" in el) el.value = v;
    else if (k === "checked" || k === "disabled" || k === "selected") el[k] = !!v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  append(el, kids);
  return el;
}
const SVG_TAGS = new Set(["path", "rect", "circle", "line", "polyline", "g", "text", "title"]);

function append(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.appendChild(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}

export function clear(el, ...kids) { el.replaceChildren(); append(el, kids); return el; }

// --------------------------------------------------------------- icons (stroke paths, 24px grid)
const ICONS = {
  power: "M12 3v9M17.7 6.3a8 8 0 11-11.4 0",
  overview: "M4 13h6V4H4zM14 20h6v-9h-6zM14 4h6v4h-6zM4 20h6v-3H4z",
  playground: "M5 4l14 8-14 8z",
  gateway: "M4 12h16M14 6l6 6-6 6M4 6v12",
  vault: "M4 6a2 2 0 012-2h12a2 2 0 012 2v12a2 2 0 01-2 2H6a2 2 0 01-2-2zM12 9v6M9 12h6",
  files: "M14 3H6a2 2 0 00-2 2v14a2 2 0 002 2h12a2 2 0 002-2V9zM14 3v6h6",
  policy: "M12 3l8 3v6c0 4.5-3.4 8.4-8 9-4.6-.6-8-4.5-8-9V6z",
  compliance: "M9 12l2 2 4-4M7 3h10a2 2 0 012 2v14a2 2 0 01-2 2H7a2 2 0 01-2-2V5a2 2 0 012-2z",
  audit: "M4 6h16M4 12h16M4 18h10",
  devices: "M4 5h16v10H4zM2 19h20M9 15v4M15 15v4",
  keys: "M15 7a4 4 0 11-3.9 4.9L4 19v-3h3v-3h3l1.1-1.1A4 4 0 0115 7z",
  team: "M16 19v-1a4 4 0 00-4-4H6a4 4 0 00-4 4v1M9 10a3 3 0 100-6 3 3 0 000 6zM22 19v-1a4 4 0 00-3-3.9M16 4.1a3 3 0 010 5.8",
  usage: "M4 20V10M10 20V4M16 20v-7M22 20H2",
  settings: "M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z",
  sun: "M12 17a5 5 0 100-10 5 5 0 000 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
  moon: "M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z",
  docs: "M4 19.5A2.5 2.5 0 016.5 17H20V3H6.5A2.5 2.5 0 004 5.5zM20 17v4H6.5",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  down: "M6 9l6 6 6-6",
  check: "M5 12l5 5L20 7",
};
export function icon(name) {
  return h("svg.ico", { viewBox: "0 0 24 24", "aria-hidden": "true" }, h("path", { d: ICONS[name] || "" }));
}

// --------------------------------------------------------------- API
export class ApiError extends Error {
  constructor(status, code, message, body) { super(message); this.status = status; this.code = code; this.body = body; }
}

export const state = { me: null, demo: false };

export async function api(method, path, body, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (method !== "GET") headers["x-et-csrf"] = "1";
  let payload;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) { payload = JSON.stringify(body); headers["content-type"] = "application/json"; }
  const res = await fetch(path, { method, headers, body: payload, credentials: "same-origin" });
  if (opts.raw) return res;
  const type = res.headers.get("content-type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    const e = (data && data.error) || {};
    throw new ApiError(res.status, e.code || e.type || "error", e.message || (typeof data === "string" ? data : "Request failed."), data);
  }
  return data;
}

export const can = (perm) => !!state.me && state.me.permissions.includes(perm);

// --------------------------------------------------------------- feedback
let toastTimer;
export function toast(msg, kind) {
  document.querySelector(".toast")?.remove();
  const t = h("div.toast" + (kind === "err" ? ".err" : ""), { role: "status" }, msg);
  document.body.append(t);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), kind === "err" ? 6000 : 3000);
}
export const fail = (e) => toast(e instanceof ApiError ? e.message : "Something went wrong. Please retry.", "err");

export function modal(title, body, actions = []) {
  const back = h("div.modal-back");
  const close = () => back.remove();
  const box = h("div.modal", { role: "dialog", "aria-modal": "true", "aria-label": title },
    h("h2", title), h("div.stack.mt", body),
    actions.length ? h("div.row.end.mt2", actions.map((a) => h("button.btn" + (a.kind ? "." + a.kind : ""), { onclick: async () => { if ((await a.run?.()) !== false) close(); } }, a.label))) : null);
  back.append(box);
  back.addEventListener("click", (e) => { if (e.target === back) close(); });
  document.addEventListener("keydown", function esc(e) { if (e.key === "Escape") { close(); document.removeEventListener("keydown", esc); } });
  document.body.append(back);
  box.querySelector("input,select,textarea")?.focus();
  return close;
}

export function confirmBox(title, text, label = "Confirm", kind = "danger") {
  return new Promise((resolve) => {
    modal(title, [h("p.muted", text)], [{ label: "Cancel", run: () => resolve(false) }, { label, kind, run: () => resolve(true) }]);
  });
}

export function copy(text) {
  navigator.clipboard?.writeText(text).then(() => toast("Copied"), () => toast("Copy failed", "err"));
}

export function secretBox(value) {
  return h("div.secret", h("code", value), h("button.btn.sm", { onclick: () => copy(value) }, icon("copy"), "Copy"));
}

// --------------------------------------------------------------- formatting
export const fmtN = (n) => Number(n || 0).toLocaleString("en-US");
export function fmtLimit(n) { return n >= 1e9 ? "Unlimited" : fmtN(n); }
export function fmtTime(ts) {
  if (!ts) return "never";
  const d = new Date(ts * 1000);
  return d.toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
export function ago(ts) {
  if (!ts) return "never";
  const s = Math.floor(Date.now() / 1000) - ts;
  if (s < 60) return "just now";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago";
  return Math.floor(s / 86400) + " d ago";
}
export const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);
export const roleName = { owner: "Owner", admin: "Admin", developer: "Developer", auditor: "Auditor" };

// --------------------------------------------------------------- small components
export function pageHead(title, sub, ...actions) {
  return h("div.page-head", h("div", h("h1", title), sub ? h("p", sub) : null), actions.length ? h("div.row", actions) : null);
}
export function empty(title, text, action) {
  return h("div.empty", h("h3", title), h("p", text), action || null);
}
export function field(label, input, hint) {
  return h("label.f", label, input, hint ? h("span.hint", hint) : null);
}
export function select(options, value, attrs = {}) {
  return h("select.input", attrs, options.map((o) => {
    const [v, l] = Array.isArray(o) ? o : [o, o];
    return h("option", { value: v, selected: v === value }, l);
  }));
}
export function usageBar(used, limit) {
  const pct = limit >= 1e9 ? 0 : Math.min(100, (used / Math.max(1, limit)) * 100);
  return h("div.bar" + (pct >= 100 ? ".full" : pct >= 80 ? ".warn" : ""), h("i", { style: { width: pct + "%" } }));
}
export function loading() { return h("div.empty", h("p", "Loading…")); }

export function download(name, content, type = "text/plain") {
  const url = URL.createObjectURL(content instanceof Blob ? content : new Blob([content], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// Code block with light syntax colouring for comments and strings (built from text nodes only).
export function codeBlock(text) {
  const pre = h("pre");
  const rx = /((?:^|(?<=\s))#[^\n]*|(?<![:\w])\/\/[^\n]*)|("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')/gm;
  let last = 0;
  for (let m; (m = rx.exec(text)); ) {
    if (m.index > last) pre.append(text.slice(last, m.index));
    pre.append(h("span." + (m[1] ? "c" : "s"), m[0]));
    last = m.index + m[0].length;
  }
  pre.append(text.slice(last));
  return h("div.stack", pre, h("div.row.end", h("button.btn.sm.ghost", { onclick: () => copy(text) }, icon("copy"), "Copy")));
}

export const API_BASE = location.hostname.startsWith("console.") ? "https://api.extratunnel.ai" : location.origin;

// Entity type catalogue (labels, categories), fetched once.
let typesP;
export function entityTypes() {
  typesP ||= api("GET", "/v1/entity-types").then((r) => Object.fromEntries(r.data.map((t) => [t.id, t])));
  return typesP;
}
export const typeLabel = (types, id) => types[id]?.label || id;
