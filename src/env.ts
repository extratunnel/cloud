// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Bindings and shared request context.

export interface D1Result<T = any> { results: T[]; meta?: { changes?: number } }
export interface D1Stmt {
  bind(...args: unknown[]): D1Stmt;
  first<T = any>(): Promise<T | null>;
  all<T = any>(): Promise<D1Result<T>>;
  run(): Promise<D1Result>;
}
export interface D1 { prepare(sql: string): D1Stmt; batch(stmts: D1Stmt[]): Promise<D1Result[]> }

export interface DOStub { fetch(req: Request | string, init?: RequestInit): Promise<Response> }
export interface DONamespace {
  idFromName(name: string): unknown;
  get(id: unknown, opts?: { locationHint?: string }): DOStub;
  jurisdiction?(j: string): DONamespace;
}

export interface KV {
  get(key: string, opts?: any): Promise<any>;
  put(key: string, value: string | ArrayBuffer | Uint8Array, opts?: { expirationTtl?: number; metadata?: unknown }): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface Env {
  DB: D1;
  INTEL?: KV;                // threat-intel blocklist (KV namespace extratunnel-intel)
  VAULT_STORE: DONamespace;
  ASSETS?: { fetch(req: Request): Promise<Response> };
  MASTER_KEY?: string;
  RECEIPT_SIGNING_KEY?: string;
  SMTP_PASS?: string;
  SMTP_HOST?: string;
  SMTP_USER?: string;
  CONSOLE_ORIGIN?: string;
  API_ORIGIN?: string;
  DEV?: string;              // "1" in local development: sign-in links are returned in the response
  DEV_ORIGIN?: string;       // local development: the origin the browser uses (wrangler dev rewrites the URL to the route host)
  // phone sign-in (AUTH.md)
  SMS_PROVIDER?: string;     // twilio | msg91 | vonage; unset = no SMS (test numbers only)
  TEST_NUMBERS?: string;     // comma-separated E.164 numbers that never get an SMS and use TEST_CODE
  TEST_CODE?: string;        // secret: the fixed 6-digit code for TEST_NUMBERS
  TWILIO_ACCOUNT_SID?: string; TWILIO_AUTH_TOKEN?: string; TWILIO_VERIFY_SID?: string;
  MSG91_AUTH_KEY?: string; MSG91_TEMPLATE_ID?: string;
  VONAGE_API_KEY?: string; VONAGE_API_SECRET?: string; VONAGE_FROM?: string;
  // breach checks
  HIBP_API_KEY?: string;
  XON_API_KEY?: string;
  INTEL_FULL_PHISHING?: string; // "1": add the full Phishing.Database ACTIVE list (~400k domains; needs Workers Paid CPU)
  OPENAI_BASE?: string;      // upstream overrides (tests)
  ANTHROPIC_BASE?: string;
}

export interface Exec { waitUntil(p: Promise<unknown>): void }

export type Role = "owner" | "admin" | "developer" | "auditor";
export const ROLES: Role[] = ["owner", "admin", "developer", "auditor"];

export type Permission =
  | "detect" | "redact" | "reidentify" | "gateway" | "files" | "vault.read" | "vault.write" | "vault.admin"
  | "policy.read" | "policy.write" | "audit.read" | "keys.manage" | "team.manage" | "settings.write"
  | "usage.read" | "compliance.read" | "devices.manage" | "workspace.delete";

const ALL: Permission[] = ["detect", "redact", "reidentify", "gateway", "files", "vault.read", "vault.write", "vault.admin",
  "policy.read", "policy.write", "audit.read", "keys.manage", "team.manage", "settings.write", "usage.read", "compliance.read",
  "devices.manage", "workspace.delete"];

export const ROLE_PERMS: Record<Role, Set<Permission>> = {
  owner: new Set(ALL),
  admin: new Set(ALL.filter((p) => p !== "workspace.delete")),
  developer: new Set<Permission>(["detect", "redact", "reidentify", "gateway", "files", "vault.read", "vault.write", "policy.read", "usage.read", "compliance.read"]),
  auditor: new Set<Permission>(["detect", "vault.read", "policy.read", "audit.read", "usage.read", "compliance.read"]),
};

export interface Workspace {
  id: string; name: string; plan: string; region: string; settings: Record<string, any>; created_at: number;
}

export interface Principal {
  kind: "user" | "key" | "demo";
  id: string;              // user id or key id
  label: string;           // email or key name
  role: Role;
  ws: Workspace;
  userId?: string;
  sessionHash?: string;
  appSessionHash?: string;   // set when the caller used an app token (ets_…)
}

export interface Ctx {
  env: Env;
  req: Request;
  url: URL;
  ip: string;
  exec: Exec;
  host: "api" | "console";
  principal?: Principal;
  params: Record<string, string>;
  started: number;
  auditAction?: string;    // set by handlers to name the event in the audit log
  auditTarget?: string;
  auditMeta?: Record<string, unknown>;
}
