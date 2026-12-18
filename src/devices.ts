// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Devices that run the ExtraTunnel security apps, and their security posture.
// Stored: platform, model, OS, app version, the result of each known check (pass / fail / unknown / n_a), a score
// and counts. Never stored: message contents, contacts, call logs or app lists.
import type { Ctx } from "./env.ts";
import { HttpError, newId, now, str } from "./util.ts";
import { sha256hex } from "./crypto.ts";
import { all, one, run, rateLimit } from "./db.ts";
import { requireUser } from "./appauth.ts";

export const PLATFORMS = ["android", "ios", "windows", "macos", "linux"] as const;

/** Check ids the apps may report. Anything else is ignored (and listed back as `ignored`). */
export const CHECKS = [
  "screen_lock", "encryption", "patch_recent", "no_root", "bootloader_locked", "play_protect", "usb_debug_off", "dev_options_off",
  "unknown_sources_off", "wifi_secure", "private_dns", "dns_shield_on", "firewall_on", "call_screening_on", "notif_guard_on",
  "no_risky_apps", "no_screen_share_running", "breach_clear", "password_safe", "ai_shield_on", "lan_no_unknown", "no_open_ports",
  "tls_not_intercepted",
  // desktop
  "filevault", "bitlocker", "firewall_os", "gatekeeper", "sip", "os_updates", "defender",
] as const;
const CHECK_SET = new Set<string>(CHECKS);
type Result = "pass" | "fail" | "unknown" | "n_a";

function result(v: unknown): Result | null {
  if (v === true || v === "pass") return "pass";
  if (v === false || v === "fail") return "fail";
  if (v === null || v === "unknown") return "unknown";
  if (v === "n_a" || v === "n/a" || v === "na") return "n_a";
  if (v && typeof v === "object" && "status" in (v as any)) return result((v as any).status);
  return null;
}

const MAX_DEVICES = 20;

function shape(d: any) {
  return {
    id: d.id, platform: d.platform, model: d.model, os: d.os, app_version: d.app_version, name: d.name,
    created_at: d.created_at, last_seen_at: d.last_seen_at,
    posture: d.posture_at ? { score: d.score, passed: d.passed, failed: d.failed, unknown: d.unknown, checks: JSON.parse(d.checks || "{}"), at: d.posture_at } : null,
  };
}

export async function registerDevice(ctx: Ctx, body: any) {
  const p = requireUser(ctx);
  const platform = String(body.platform || "").toLowerCase();
  if (!(PLATFORMS as readonly string[]).includes(platform)) throw new HttpError(400, "bad_platform", `\`platform\` must be one of ${PLATFORMS.join(", ")}.`);
  const model = str(body.model, "model", { max: 80, optional: true }) || null;
  const os = str(body.os, "os", { max: 80, optional: true }) || null;
  const appVersion = str(body.app_version, "app_version", { max: 40, optional: true }) || null;
  const name = str(body.name, "name", { max: 80, optional: true }) || null;
  const install = str(body.install_id, "install_id", { max: 128, optional: true });
  const installHash = install ? (await sha256hex("install|" + p.userId + "|" + install)).slice(0, 40) : null;
  await rateLimit(ctx.env, "device-reg:" + p.userId, 30, 3600);

  if (installHash) {
    const existing = await one<any>(ctx.env, "SELECT * FROM devices WHERE user_id = ? AND install_hash = ?", p.userId, installHash);
    if (existing) {
      await run(ctx.env, "UPDATE devices SET platform = ?, model = ?, os = ?, app_version = ?, name = COALESCE(?, name), last_seen_at = ? WHERE id = ?",
        platform, model, os, appVersion, name, now(), existing.id);
      if (ctx.principal?.appSessionHash) await run(ctx.env, "UPDATE app_sessions SET device_id = ? WHERE id_hash = ?", existing.id, ctx.principal.appSessionHash);
      return { ...shape(await one(ctx.env, "SELECT * FROM devices WHERE id = ?", existing.id)), existing: true };
    }
  }
  const count = (await one<{ n: number }>(ctx.env, "SELECT COUNT(*) AS n FROM devices WHERE user_id = ?", p.userId))!.n;
  if (count >= MAX_DEVICES) throw new HttpError(409, "too_many_devices", `An account can have up to ${MAX_DEVICES} devices. Remove one first.`);
  const id = newId("dev", 16);
  await run(ctx.env, "INSERT INTO devices(id, user_id, workspace_id, install_hash, platform, model, os, app_version, name, created_at, last_seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
    id, p.userId, p.ws.id, installHash, platform, model, os, appVersion, name, now(), now());
  if (ctx.principal?.appSessionHash) await run(ctx.env, "UPDATE app_sessions SET device_id = ? WHERE id_hash = ?", id, ctx.principal.appSessionHash);
  ctx.auditTarget = id;
  return shape(await one(ctx.env, "SELECT * FROM devices WHERE id = ?", id));
}

export async function reportPosture(ctx: Ctx, deviceId: string, body: any) {
  const p = requireUser(ctx);
  const dev = await one<any>(ctx.env, "SELECT * FROM devices WHERE id = ? AND user_id = ?", deviceId, p.userId);
  if (!dev) throw new HttpError(404, "not_found", "No device with that id on your account.");
  await rateLimit(ctx.env, "posture:" + deviceId, 60, 3600);
  const raw = body.checks;
  if (!raw || typeof raw !== "object") throw new HttpError(400, "bad_checks", "Send `checks`: an object like { \"screen_lock\": true, \"no_root\": false }.");
  const entries: [string, unknown][] = Array.isArray(raw) ? raw.map((c: any) => [String(c?.id), c?.status ?? c?.ok ?? c?.result]) : Object.entries(raw);
  const checks: Record<string, Result> = {};
  const ignored: string[] = [];
  for (const [k, v] of entries.slice(0, 100)) {
    const r = result(v);
    if (!CHECK_SET.has(k) || !r) { ignored.push(String(k).slice(0, 40)); continue; }
    checks[k] = r;
  }
  if (!Object.keys(checks).length) throw new HttpError(400, "bad_checks", "None of the checks were recognised. See AUTH.md for the check ids.");
  const vals = Object.values(checks);
  const passed = vals.filter((v) => v === "pass").length, failed = vals.filter((v) => v === "fail").length, unknown = vals.filter((v) => v === "unknown").length;
  const computed = passed + failed ? Math.round((100 * passed) / (passed + failed)) : 0;
  const s = Number(body.score);
  const score = Number.isFinite(s) && s >= 0 && s <= 100 ? Math.round(s) : computed;
  const json = JSON.stringify(checks);
  const t = now();
  const db = ctx.env.DB;
  await db.batch([
    db.prepare("UPDATE devices SET score = ?, passed = ?, failed = ?, unknown = ?, checks = ?, posture_at = ?, last_seen_at = ?, app_version = COALESCE(?, app_version), os = COALESCE(?, os) WHERE id = ?")
      .bind(score, passed, failed, unknown, json, t, t, typeof body.app_version === "string" ? body.app_version.slice(0, 40) : null, typeof body.os === "string" ? body.os.slice(0, 80) : null, deviceId),
    db.prepare("INSERT INTO device_posture(id, device_id, ts, score, passed, failed, unknown, checks) VALUES(?,?,?,?,?,?,?,?)").bind(newId("pst", 16), deviceId, t, score, passed, failed, unknown, json),
    // keep the last 30 reports per device
    db.prepare("DELETE FROM device_posture WHERE device_id = ? AND id NOT IN (SELECT id FROM device_posture WHERE device_id = ? ORDER BY ts DESC, id DESC LIMIT 30)").bind(deviceId, deviceId),
  ]);
  ctx.auditTarget = deviceId;
  return { device_id: deviceId, score, computed_score: computed, passed, failed, unknown, ignored, at: t };
}

export async function listMyDevices(ctx: Ctx) {
  const p = requireUser(ctx);
  const rows = await all(ctx.env, "SELECT * FROM devices WHERE user_id = ? ORDER BY last_seen_at DESC", p.userId);
  return rows.map(shape);
}

export async function deleteDevice(ctx: Ctx, deviceId: string) {
  const p = requireUser(ctx);
  const n = await run(ctx.env, "DELETE FROM devices WHERE id = ? AND user_id = ?", deviceId, p.userId);
  if (!n) throw new HttpError(404, "not_found", "No device with that id on your account.");
  await run(ctx.env, "DELETE FROM device_posture WHERE device_id = ?", deviceId);
  return { id: deviceId, deleted: true };
}

/** Devices in a workspace, for the console (future family / company view). */
export async function workspaceDevices(ctx: Ctx, wsId: string) {
  const rows = await all(ctx.env, "SELECT * FROM devices WHERE workspace_id = ? ORDER BY last_seen_at DESC LIMIT 500", wsId);
  return rows.map(shape);
}
