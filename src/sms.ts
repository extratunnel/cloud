// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// SMS delivery for phone sign-in. One small interface, three providers, chosen by env SMS_PROVIDER.
// No provider is switched on by default: which one (and its cost) is the founder's decision. See AUTH.md.
//
//   twilio  Twilio Verify. Twilio makes, sends and checks the code ("managed"); we still count tries and lock out.
//           Secrets: TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_VERIFY_SID.
//   msg91   MSG91 OTP API with our own code. India needs a DLT-registered template.
//           Secrets: MSG91_AUTH_KEY, MSG91_TEMPLATE_ID.
//   vonage  Vonage SMS API with our own code. Secrets: VONAGE_API_KEY, VONAGE_API_SECRET; var VONAGE_FROM.
import type { Env } from "./env.ts";

export interface SmsProvider {
  id: "twilio" | "msg91" | "vonage";
  /** true when the provider generates and checks the code itself (we never see it). */
  managed: boolean;
  /** Send `code` (ignored when managed) to `phone` (E.164). Throws on failure. */
  send(phone: string, code: string): Promise<void>;
  /** Only for managed providers: does `code` match what was sent to `phone`? */
  check?(phone: string, code: string): Promise<boolean>;
}

const MESSAGE = (code: string) => `${code} is your ExtraTunnel code. It expires in 5 minutes. Never share it with anyone.`;

async function ok(res: Response, who: string): Promise<any> {
  const text = await res.text();
  if (!res.ok) throw new Error(`${who} answered ${res.status}`);
  try { return JSON.parse(text); } catch { return {}; }
}

export function twilioVerify(env: Env): SmsProvider | null {
  const sid = env.TWILIO_ACCOUNT_SID, token = env.TWILIO_AUTH_TOKEN, service = env.TWILIO_VERIFY_SID;
  if (!sid || !token || !service) return null;
  const auth = "Basic " + btoa(sid + ":" + token);
  const base = `https://verify.twilio.com/v2/Services/${encodeURIComponent(service)}`;
  const post = (path: string, form: Record<string, string>) => fetch(base + path, {
    method: "POST", headers: { authorization: auth, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(form).toString(),
  });
  return {
    id: "twilio", managed: true,
    async send(phone) { await ok(await post("/Verifications", { To: phone, Channel: "sms" }), "Twilio"); },
    async check(phone, code) {
      const res = await post("/VerificationCheck", { To: phone, Code: code });
      if (res.status === 404) return false; // expired or already approved on Twilio's side
      const j = await ok(res, "Twilio");
      return j.status === "approved";
    },
  };
}

export function msg91(env: Env): SmsProvider | null {
  const key = env.MSG91_AUTH_KEY, template = env.MSG91_TEMPLATE_ID;
  if (!key || !template) return null;
  return {
    id: "msg91", managed: false,
    async send(phone, code) {
      const url = new URL("https://control.msg91.com/api/v5/otp");
      url.searchParams.set("template_id", template);
      url.searchParams.set("mobile", phone.slice(1)); // MSG91 wants the number with country code and no +
      url.searchParams.set("otp", code);
      url.searchParams.set("otp_expiry", "5");
      const j = await ok(await fetch(url, { method: "POST", headers: { authkey: key, "content-type": "application/json" }, body: "{}" }), "MSG91");
      if (j.type && j.type !== "success") throw new Error("MSG91 did not accept the message");
    },
  };
}

export function vonage(env: Env): SmsProvider | null {
  const key = env.VONAGE_API_KEY, secret = env.VONAGE_API_SECRET;
  if (!key || !secret) return null;
  return {
    id: "vonage", managed: false,
    async send(phone, code) {
      const j = await ok(await fetch("https://rest.nexmo.com/sms/json", {
        method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ api_key: key, api_secret: secret, from: env.VONAGE_FROM || "ExtraTunnel", to: phone.slice(1), text: MESSAGE(code) }).toString(),
      }), "Vonage");
      const status = j.messages?.[0]?.status;
      if (status !== "0") throw new Error("Vonage did not accept the message");
    },
  };
}

/** The configured provider, or null when SMS is not switched on (then only TEST_NUMBERS can sign in). */
export function smsProvider(env: Env): SmsProvider | null {
  switch ((env.SMS_PROVIDER || "").toLowerCase()) {
    case "twilio": return twilioVerify(env);
    case "msg91": return msg91(env);
    case "vonage": return vonage(env);
    default: return null;
  }
}

export function testNumbers(env: Env): Set<string> {
  return new Set((env.TEST_NUMBERS || "").split(",").map((s) => s.trim()).filter((s) => /^\+[1-9]\d{6,14}$/.test(s)));
}
