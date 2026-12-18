// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Console shell: sign-in, sidebar, top bar (workspace switcher, theme), and a tiny path router.
import { h, clear, icon, api, state, toast, fail, modal, field, ApiError } from "./lib.js";

const PAGES = [
  ["protect", "Protection", "power"],
  ["overview", "Overview", "overview"],
  ["playground", "Playground", "playground"],
  ["gateway", "Gateway", "gateway"],
  ["vaults", "Vaults", "vault"],
  ["files", "Files", "files"],
  ["policies", "Policies", "policy"],
  ["compliance", "Law readiness", "compliance"],
  ["audit", "Audit log", "audit"],
  ["devices", "Devices", "devices"],
  "-",
  ["keys", "API keys", "keys"],
  ["team", "Team", "team"],
  ["usage", "Usage & plan", "usage"],
  ["settings", "Settings", "settings"],
];
const loaders = {};
const load = (name) => (loaders[name] ||= import(`./pages/${name}.js`));

const root = document.getElementById("root");

export function go(path, replace = false) {
  if (location.pathname + location.search !== path) history[replace ? "replaceState" : "pushState"]({}, "", path);
  render();
}
window.addEventListener("popstate", render);
document.addEventListener("click", (e) => {
  const a = e.target.closest?.("a[data-link]");
  if (!a || e.metaKey || e.ctrlKey || e.shiftKey) return;
  e.preventDefault();
  go(a.getAttribute("href"));
});

export function setTheme(t) {
  if (t === "dark") document.documentElement.setAttribute("data-theme", "dark");
  else document.documentElement.removeAttribute("data-theme");
  try { localStorage.setItem("et-theme", t); } catch {}
}
const theme = () => (document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light");

async function loadMe() {
  try { state.me = await api("GET", "/v1/me"); }
  catch (e) { if (e instanceof ApiError && e.status === 401) state.me = null; else throw e; }
  return state.me;
}

// --------------------------------------------------------------- sign-in
function signInPage(message) {
  const email = h("input.input", { type: "email", placeholder: "you@example.com", autocomplete: "email", required: true, "aria-label": "Work email" });
  const out = h("div.stack");
  const btn = h("button.btn.primary", { type: "submit" }, "Email me a sign-in link");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault();
    btn.disabled = true;
    try {
      const r = await api("POST", "/auth/start", { email: email.value });
      clear(out, r.sent
        ? h("div.banner.blue", h("div", h("strong", "Check your inbox. "), `We sent a link to ${r.email}. It works once and expires in 15 minutes.`))
        : h("div.banner.orange", h("div", h("strong", "Local development: "), "email is not set up, so here is your link. ", h("a", { href: r.dev_link, id: "dev-link" }, "Open sign-in link"))));
    } catch (err) {
      clear(out, h("div.banner.red", err.message));
    } finally { btn.disabled = false; }
  } }, field("Work email", email, "Use your company address. Personal inboxes like Gmail are not accepted."), btn, out);
  const demo = h("div.demo-line",
    "Discharge note for ", h("span.real", "Maria Gonzalez"), ", MRN ", h("span.real", "00482211"), ", card ", h("span.real", "4111 1111 1111 1111"), "\n",
    "Discharge note for ", h("span.standin", "Elena Brooks"), ", MRN ", h("span.standin", "00731906"), ", card ", h("span.standin", "4929 5130 6248 0413"));
  clear(root, h("div.auth",
    h("div.l",
      h("div.brand", h("img", { src: "/mark.svg", alt: "" }), h("div", "ExtraTunnel Cloud", h("small", "Private data stays yours"))),
      h("h1", "Sign in"),
      h("p.muted", "We email you a link. No password to remember. New here? The same link creates your free sandbox workspace."),
      message ? h("div.banner.red", message) : null,
      form,
      h("p.small.muted", "Just looking? ", h("a", { href: "/playground", "data-link": "" }, "Try the playground without an account"), ".")),
    h("div.r",
      h("h2", "Real values stay with you. Same-shape stand-ins go to the model."),
      h("p", "Orange is the real value. Blue is the stand-in that leaves. Answers come back with your real values put back in."),
      demo,
      h("p.small", "Detection, vaults, an AI gateway for OpenAI and Anthropic, signed receipts and compliance evidence, in one workspace."))));
  email.focus();
}

async function verifyFromHash() {
  const m = /token=([A-Za-z0-9]+)/.exec(location.hash);
  if (!m) return false;
  history.replaceState({}, "", "/signin");
  clear(root, h("div.empty", h("p", "Signing you in…")));
  try {
    await api("POST", "/auth/verify", { token: m[1] });
    await loadMe();
    go("/protect", true);
  } catch (e) {
    signInPage(e.message);
  }
  return true;
}

// --------------------------------------------------------------- shell
function initials(name) { return (name || "?").split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase(); }

function workspaceMenu(anchor) {
  document.querySelector(".menu")?.remove();
  const me = state.me;
  const menu = h("div.menu", { role: "menu" },
    me.workspaces.map((w) => h("button", { role: "menuitem", onclick: async () => {
      menu.remove();
      if (w.id === me.workspace.id) return;
      try { await api("POST", "/v1/workspaces/switch", { workspace_id: w.id }); await loadMe(); toast(`Switched to ${w.name}`); render(); } catch (e) { fail(e); }
    } }, h("span", w.name, h("span.dim.small", "  " + w.role)), w.id === me.workspace.id ? icon("check") : null)),
    me.kind === "user" ? h("button", { onclick: () => { menu.remove(); newWorkspace(); } }, h("span.muted", "New workspace…")) : null);
  anchor.after(menu);
  setTimeout(() => document.addEventListener("click", function off(e) { if (!menu.contains(e.target)) { menu.remove(); document.removeEventListener("click", off); } }), 0);
}

function newWorkspace() {
  const name = h("input.input", { placeholder: "Acme Health" });
  modal("New workspace", [h("p.muted", "Workspaces keep keys, vaults, policies and receipts apart. You are the owner of the new one."), field("Name", name)],
    [{ label: "Cancel" }, { label: "Create", kind: "primary", run: async () => {
      try { const w = await api("POST", "/v1/workspaces", { name: name.value || "New workspace" }); await api("POST", "/v1/workspaces/switch", { workspace_id: w.id }); await loadMe(); go("/overview"); }
      catch (e) { fail(e); return false; }
    } }]);
}

function shell(active) {
  const me = state.me;
  const nav = h("nav.nav", PAGES.map((p) => p === "-" ? h("div.sep") :
    h("a" + (p[0] === active ? ".on" : ""), { href: "/" + p[0], "data-link": "" }, icon(p[2]), p[1])));
  const wsBtn = h("button.wsbtn", { "aria-haspopup": "menu", onclick: (e) => { e.stopPropagation(); workspaceMenu(wsBtn); } },
    h("span.dot", initials(me.workspace.name)), me.workspace.name, h("span.chip", planLabel(me.workspace.plan)), icon("down"));
  const themeBtn = h("button.iconbtn", { title: "Switch theme", "aria-label": "Switch theme", onclick: () => { setTheme(theme() === "dark" ? "light" : "dark"); clear(themeBtn, icon(theme() === "dark" ? "sun" : "moon")); } },
    icon(theme() === "dark" ? "sun" : "moon"));
  const signOut = h("button.btn.sm.ghost", { onclick: async () => { try { await api("POST", "/auth/signout"); } catch {} state.me = null; go("/signin"); } }, "Sign out");
  const page = h("main.page", { id: "page" });
  clear(root, h("div.app",
    h("aside.side",
      h("a.brand", { href: "/protect", "data-link": "" }, h("img", { src: "/mark.svg", alt: "" }), h("div", "ExtraTunnel", h("small", "Cloud console"))),
      nav,
      h("div.foot", h("a", { href: "https://extratunnel.ai/docs", target: "_blank", rel: "noopener" }, "Docs"), " · ", h("a", { href: "mailto:someet@extratunnel.ai" }, "Help"))),
    h("div.main",
      h("header.top", h("div", { style: { position: "relative" } }, wsBtn), h("div.grow"),
        h("span.small.muted", me.label, " · ", cap(me.role)), themeBtn, me.kind === "user" ? signOut : null),
      page)));
  return page;
}
const cap = (s) => s[0].toUpperCase() + s.slice(1);
const planLabel = (p) => ({ free: "Free sandbox", team: "Team", business: "Business", enterprise: "Enterprise" }[p] || p);

function demoShell() {
  const page = h("main.page", { id: "page" });
  clear(root, h("div",
    h("div.demo-top", h("a.brand", { href: "/signin", "data-link": "", style: { padding: 0 } }, h("img", { src: "/mark.svg", alt: "" }), "ExtraTunnel Cloud"),
      h("span.chip.blue", "Demo mode"), h("span.small.muted", "Nothing is stored and no model is called."), h("div", { style: { flex: 1 } }),
      h("a.btn.primary", { href: "/signin", "data-link": "" }, "Sign in")),
    page));
  return page;
}

// --------------------------------------------------------------- router
let renderSeq = 0;
async function render() {
  const seq = ++renderSeq;
  const path = location.pathname.replace(/\/+$/, "") || "/";
  if (path === "/signin") {
    if (await verifyFromHash()) return;
    if (state.me === null) await loadMe().catch(() => null);
    if (state.me) return go("/protect", true);
    return signInPage();
  }
  if (state.me === null) {
    try { await loadMe(); } catch { return signInPage("The console could not reach the server. Please retry."); }
  }
  let name = path.slice(1).split("/")[0] || "protect";
  if (!PAGES.some((p) => p !== "-" && p[0] === name)) name = "protect";
  if (!state.me) {
    if (name !== "playground") return go("/signin", true);
    state.demo = true;
    const page = demoShell();
    const mod = await load("playground");
    return mod.default(page, { demo: true });
  }
  state.demo = false;
  if (path === "/") history.replaceState({}, "", "/protect");
  const page = shell(name);
  document.title = (PAGES.find((p) => p[0] === name)?.[1] || "Console") + " · ExtraTunnel Cloud";
  try {
    const mod = await load(name);
    if (seq !== renderSeq) return;
    await mod.default(page, { path, query: new URLSearchParams(location.search) });
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) { state.me = null; return go("/signin", true); }
    console.error(e);
    clear(page, h("div.empty", h("h3", "This page could not load"), h("p", e.message || "Please retry.")));
  }
}

render();
