// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Cryptography on WebCrypto only (works the same in Workers and Node 22).
//  - MASTER_KEY (secret, 32 random bytes, base64) wraps per-vault data keys and derives per-workspace keys.
//  - Field values are sealed with AES-256-GCM; the record and field name are bound as associated data.
//  - RECEIPT_SIGNING_KEY (secret, Ed25519 PKCS#8, base64) signs receipts; the public key is published.
import { b64, unb64, utf8, fromUtf8, hex, HttpError } from "./util.ts";

const subtle = crypto.subtle;

function masterBytes(masterB64: string | undefined): Uint8Array {
  if (!masterB64) throw new HttpError(503, "not_configured", "MASTER_KEY is not set on this deployment.");
  const raw = unb64(masterB64);
  if (raw.length < 32) throw new HttpError(503, "not_configured", "MASTER_KEY must be at least 32 bytes.");
  return raw.slice(0, 32);
}

const cache = new Map<string, Promise<CryptoKey>>();

async function hkdfKey(masterB64: string | undefined, info: string, usage: "aes" | "hmac"): Promise<CryptoKey> {
  const k = usage + "|" + info + "|" + (masterB64 || "").slice(0, 12);
  let p = cache.get(k);
  if (!p) {
    p = (async () => {
      const base = await subtle.importKey("raw", masterBytes(masterB64), "HKDF", false, ["deriveKey"]);
      const params = { name: "HKDF", hash: "SHA-256", salt: utf8("extratunnel-cloud/v1"), info: utf8(info) };
      return usage === "aes"
        ? subtle.deriveKey(params, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"])
        : subtle.deriveKey(params, base, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]);
    })();
    if (cache.size > 500) cache.clear();
    cache.set(k, p);
  }
  return p;
}

/** Per-workspace HMAC key, derived (never stored). Used for deterministic stand-ins and tokens. */
export const workspaceHmacKey = (master: string | undefined, wsId: string) => hkdfKey(master, "ws-hmac:" + wsId, "hmac");
/** Key that seals small workspace secrets (provider keys, session values). */
export const workspaceAesKey = (master: string | undefined, wsId: string) => hkdfKey(master, "ws-aes:" + wsId, "aes");
const wrapKey = (master: string | undefined) => hkdfKey(master, "wrap", "aes");
/** Pepper for one-time codes (SMS and email): codes are stored as HMAC(pepper, salt|challenge|code). */
export const otpKey = (master: string | undefined) => hkdfKey(master, "otp", "hmac");

export async function hmac(key: CryptoKey, msg: string): Promise<Uint8Array> {
  return new Uint8Array(await subtle.sign("HMAC", key, utf8(msg)));
}

export async function sha256hex(s: string | Uint8Array): Promise<string> {
  return hex(await subtle.digest("SHA-256", typeof s === "string" ? utf8(s) : s));
}

export async function aesSeal(key: CryptoKey, plain: string, aad: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(aad) }, key, utf8(plain));
  return "v1." + b64(iv) + "." + b64(ct);
}

export async function aesOpen(key: CryptoKey, sealed: string, aad: string): Promise<string> {
  const [v, iv, ct] = sealed.split(".");
  if (v !== "v1" || !iv || !ct) throw new HttpError(500, "bad_ciphertext", "Stored value has an unknown format.");
  try {
    return fromUtf8(await subtle.decrypt({ name: "AES-GCM", iv: unb64(iv), additionalData: utf8(aad) }, key, unb64(ct)));
  } catch {
    throw new HttpError(500, "decrypt_failed", "Stored value could not be decrypted (wrong key or tampered).");
  }
}

/** A fresh 256-bit data key for a vault, returned wrapped under the master key. */
export async function newWrappedDataKey(master: string | undefined, vaultId: string): Promise<string> {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  return aesSeal(await wrapKey(master), b64(raw), "dek:" + vaultId);
}

export async function unwrapDataKey(master: string | undefined, vaultId: string, wrapped: string): Promise<CryptoKey> {
  const k = "dek|" + vaultId + "|" + wrapped.slice(-16);
  let p = cache.get(k);
  if (!p) {
    p = (async () => {
      const raw = unb64(await aesOpen(await wrapKey(master), wrapped, "dek:" + vaultId));
      return subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    })();
    cache.set(k, p);
  }
  return p;
}

// ----------------------------------------------------------------------------- Ed25519 receipts
let signing: Promise<{ priv: CryptoKey; pub: CryptoKey; pubB64: string; keyId: string }> | null = null;
let signingFor = "";

export async function receiptKeys(pkcs8B64: string | undefined) {
  if (!pkcs8B64) throw new HttpError(503, "not_configured", "RECEIPT_SIGNING_KEY is not set on this deployment.");
  if (!signing || signingFor !== pkcs8B64) {
    signingFor = pkcs8B64;
    signing = (async () => {
      const priv = await subtle.importKey("pkcs8", unb64(pkcs8B64), { name: "Ed25519" }, true, ["sign"]);
      const jwk = (await subtle.exportKey("jwk", priv)) as JsonWebKey;
      const pubRaw = unb64(jwk.x!.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (jwk.x!.length % 4)) % 4));
      const pub = await subtle.importKey("raw", pubRaw, { name: "Ed25519" }, true, ["verify"]);
      const pubB64 = b64(pubRaw);
      return { priv, pub, pubB64, keyId: "rk_" + (await sha256hex(pubRaw)).slice(0, 16) };
    })();
  }
  return signing;
}

export async function signHex(pkcs8B64: string | undefined, digestHex: string): Promise<string> {
  const { priv } = await receiptKeys(pkcs8B64);
  return b64(await subtle.sign({ name: "Ed25519" }, priv, utf8(digestHex)));
}

export async function verifyHex(pubB64: string, digestHex: string, sigB64: string): Promise<boolean> {
  try {
    const pub = await subtle.importKey("raw", unb64(pubB64), { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, pub, unb64(sigB64), utf8(digestHex));
  } catch {
    return false;
  }
}

/** For tests and first deploy: a new Ed25519 private key as base64 PKCS#8. */
export async function generateSigningKey(): Promise<string> {
  const kp = (await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  return b64(await subtle.exportKey("pkcs8", kp.privateKey));
}

/** Canonical JSON: sorted keys, no spaces. Receipts are hashed in this form. */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  const o = v as Record<string, unknown>;
  return "{" + Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canonical(o[k])).join(",") + "}";
}
