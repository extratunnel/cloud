// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Email over SMTP with implicit TLS (port 465), the same approach as the website Worker.
// Needs the secret SMTP_PASS; without it, sign-in links are only shown in local development.
import type { Env } from "./env.ts";
import { escapeHtml } from "./util.ts";

export const mailConfigured = (env: Env) => !!env.SMTP_PASS;

export async function sendMail(env: Env, to: string, subject: string, text: string, html: string, fromName = "ExtraTunnel Cloud"): Promise<void> {
  const { connect } = await import("cloudflare:sockets" as string);
  const from = env.SMTP_USER || "someet@extratunnel.ai", host = env.SMTP_HOST || "mail.spacemail.com";
  const socket = connect({ hostname: host, port: 465 }, { secureTransport: "on", allowHalfOpen: false });
  const writer = socket.writable.getWriter(), reader = socket.readable.getReader();
  const enc = new TextEncoder(), dec = new TextDecoder();
  let buf = "";
  async function reply(want: number) {
    for (;;) {
      const lines = buf.split("\r\n");
      for (let i = 0; i < lines.length - 1; i++) {
        if (/^\d{3} /.test(lines[i])) {
          const got = lines.slice(0, i + 1).join("\n");
          buf = lines.slice(i + 1).join("\r\n");
          if (!got.split("\n").pop()!.startsWith(String(want))) throw new Error("mail server said " + got.slice(0, 120));
          return got;
        }
      }
      const { done, value } = await reader.read();
      if (done) throw new Error("mail server closed the connection");
      buf += dec.decode(value, { stream: true });
    }
  }
  const say = (line: string) => writer.write(enc.encode(line + "\r\n"));
  const b64 = (v: string) => btoa(unescape(encodeURIComponent(v)));
  try {
    await reply(220);
    await say("EHLO extratunnel.ai"); await reply(250);
    await say("AUTH LOGIN"); await reply(334);
    await say(b64(from)); await reply(334);
    await say(b64(env.SMTP_PASS!)); await reply(235);
    await say("MAIL FROM:<" + from + ">"); await reply(250);
    await say("RCPT TO:<" + to + ">"); await reply(250);
    await say("DATA"); await reply(354);
    const bound = "et-" + crypto.randomUUID();
    const part = (type: string, body: string) => "--" + bound + "\r\nContent-Type: " + type + "; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
      b64(body).replace(/(.{76})/g, "$1\r\n") + "\r\n";
    const msg = [
      "From: " + fromName + " <" + from + ">", "To: <" + to + ">", "Subject: " + subject, "Date: " + new Date().toUTCString(),
      "Message-ID: <" + crypto.randomUUID() + "@extratunnel.ai>", "MIME-Version: 1.0",
      'Content-Type: multipart/alternative; boundary="' + bound + '"', "",
      part("text/plain", text) + part("text/html", html) + "--" + bound + "--",
    ].join("\r\n");
    await say(msg.replace(/\r\n\./g, "\r\n..") + "\r\n."); await reply(250);
    await say("QUIT");
  } finally {
    try { writer.releaseLock(); reader.releaseLock(); await socket.close(); } catch { /* already closed */ }
  }
}

export function signInMail(link: string, workspace?: string): { subject: string; text: string; html: string } {
  const what = workspace ? `join ${workspace} on ExtraTunnel Cloud` : "sign in to ExtraTunnel Cloud";
  const subject = workspace ? `You're invited to ${workspace} on ExtraTunnel Cloud` : "Your ExtraTunnel Cloud sign-in link";
  const text = `Use this link to ${what}. It works once and expires in 15 minutes.\n\n${link}\n\nIf you did not ask for it, you can ignore this email.\n\nExtraTunnel · extratunnel.ai`;
  const html = `<div style="font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:480px;margin:auto;color:#0f1222">
<p style="font-size:18px;font-weight:600">ExtraTunnel Cloud</p>
<p>Use this button to ${escapeHtml(what)}. It works once and expires in 15 minutes.</p>
<p><a href="${escapeHtml(link)}" style="display:inline-block;background:#2b5cff;color:#fff;padding:12px 20px;border-radius:999px;text-decoration:none;font-weight:600">${workspace ? "Join workspace" : "Sign in"}</a></p>
<p style="color:#565a6e;font-size:13px">If you did not ask for it, you can ignore this email.</p></div>`;
  return { subject, text, html };
}

/** The ExtraTunnel mark (bracket, orange core, bracket on night) built from table cells so it shows with images off. */
const MARK = `<table role="presentation" cellpadding="0" cellspacing="0" style="border-collapse:separate;background:#0b0d1a;border:1px solid #2a2f4d;border-radius:9px"><tr><td style="padding:9px 8px">
<table role="presentation" cellpadding="0" cellspacing="0"><tr>
<td style="width:5px;height:20px;border-left:3px solid #ffffff;border-top:3px solid #ffffff;border-bottom:3px solid #ffffff;font-size:0;line-height:0">&nbsp;</td>
<td style="width:3px;font-size:0;line-height:0">&nbsp;</td>
<td style="vertical-align:middle"><div style="width:8px;height:8px;background:#ff5a1f;font-size:0;line-height:0">&nbsp;</div></td>
<td style="width:3px;font-size:0;line-height:0">&nbsp;</td>
<td style="width:5px;height:20px;border-right:3px solid #ffffff;border-top:3px solid #ffffff;border-bottom:3px solid #ffffff;font-size:0;line-height:0">&nbsp;</td>
</tr></table></td></tr></table>`;

/** Branded email with a 6-digit code (email verification for the ExtraTunnel apps). Night background, orange accents. */
export function emailCodeMail(code: string, name?: string | null): { subject: string; text: string; html: string } {
  const hello = name ? `Hi ${name.split(/\s+/)[0]},` : "Hi,";
  const subject = `${code} is your ExtraTunnel email code`;
  const text = `${hello}\n\nYour ExtraTunnel email code is ${code}. Enter it in the app to confirm this address. It expires in 10 minutes.\n\n` +
    `ExtraTunnel will never ask you for this code by phone, chat or email. If you did not ask for it, you can ignore this email.\n\nExtraTunnel · extratunnel.ai`;
  const digits = code.split("").map((d) => `<td style="width:44px;height:56px;background:#1e2238;border:1px solid #2f3557;border-radius:10px;text-align:center;font:600 28px ui-monospace,'SF Mono',Menlo,Consolas,monospace;color:#ffffff">${escapeHtml(d)}</td>`).join('<td style="width:8px"></td>');
  const html = `<!DOCTYPE html><html><head><meta name="color-scheme" content="dark light"><meta name="supported-color-schemes" content="dark light"></head>
<body style="margin:0;padding:0;background:#0b0d1a">
<div style="display:none;max-height:0;overflow:hidden">Your code is ${escapeHtml(code)}. It expires in 10 minutes.</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#0b0d1a"><tr><td align="center" style="padding:40px 16px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:480px;font-family:'Inter',system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:#f3f2ee">
<tr><td style="padding:0 4px 24px"><table role="presentation" cellpadding="0" cellspacing="0"><tr><td>${MARK}</td>
<td style="padding-left:12px;font-size:18px;font-weight:600;letter-spacing:-.01em;color:#f3f2ee">ExtraTunnel</td></tr></table></td></tr>
<tr><td style="background:#141729;border:1px solid #23284a;border-radius:16px;padding:32px 28px">
<div style="height:3px;width:48px;background:#ff5a1f;border-radius:3px;margin-bottom:20px"></div>
<p style="margin:0 0 8px;font-size:22px;font-weight:600;color:#ffffff">Confirm your email</p>
<p style="margin:0 0 24px;font-size:15px;line-height:1.55;color:#a3a6b8">${escapeHtml(hello)} enter this code in the ExtraTunnel app. It expires in 10 minutes.</p>
<table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 0 24px"><tr>${digits}</tr></table>
<p style="margin:0;font-size:13px;line-height:1.55;color:#8b8fa3">ExtraTunnel will never ask you for this code by phone, chat or email. If you did not ask for it, you can ignore this email.</p>
</td></tr>
<tr><td style="padding:20px 4px 0;font-size:12px;color:#6d7188">ExtraTunnel &middot; <a href="https://extratunnel.ai" style="color:#ff5a1f;text-decoration:none">extratunnel.ai</a></td></tr>
</table></td></tr></table></body></html>`;
  return { subject, text, html };
}
