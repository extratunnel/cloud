// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Credential detectors: published key formats, private-key blocks, connection strings, bearer tokens,
// values assigned to secret-looking names, and high-entropy strings.
// Ported from the desktop engine (app/extratunnel/engine/detect/secrets.py).
import { shannon } from "./validators.ts";
import type { Hit } from "./patterns.ts";

const KEYS: [string, string, string][] = [
  // [subtype, entity type, pattern]
  ["aws_access_key", "API_KEY", "(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}"],
  ["github_token", "API_KEY", "gh[pousr]_[A-Za-z0-9]{20,255}"],
  ["github_fine_pat", "API_KEY", "github_pat_[A-Za-z0-9_]{22,255}"],
  ["gitlab_token", "API_KEY", "gl(?:pat|dt|rt|cbt|ptt|ft|soat)-[A-Za-z0-9_-]{20,}"],
  ["slack_token", "API_KEY", "xox[abeoprs]-[A-Za-z0-9-]{10,}"],
  ["slack_app_token", "API_KEY", "xapp-\\d-[A-Za-z0-9-]{10,}"],
  ["stripe_key", "API_KEY", "(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}"],
  ["stripe_webhook", "API_KEY", "whsec_[A-Za-z0-9]{16,}"],
  ["anthropic_key", "API_KEY", "sk-ant-[A-Za-z0-9_-]{20,}"],
  ["openai_key", "API_KEY", "sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}"],
  ["extratunnel_key", "API_KEY", "et_(?:live|test)_[A-Za-z0-9]{24,}"],
  ["google_api_key", "API_KEY", "AIza[0-9A-Za-z_-]{35}"],
  ["google_oauth", "ACCESS_TOKEN", "ya29\\.[0-9A-Za-z_-]{20,}"],
  ["sendgrid_key", "API_KEY", "SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}"],
  ["twilio_key", "API_KEY", "(?:SK|AC)[0-9a-f]{32}"],
  ["npm_token", "API_KEY", "npm_[A-Za-z0-9]{36}"],
  ["pypi_token", "API_KEY", "pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}"],
  ["huggingface_token", "API_KEY", "hf_[A-Za-z0-9]{30,}"],
  ["digitalocean_token", "API_KEY", "do[opr]_v1_[a-f0-9]{64}"],
  ["shopify_token", "API_KEY", "shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}"],
  ["mailgun_key", "API_KEY", "key-[0-9a-f]{32}"],
  ["telegram_bot", "API_KEY", "\\d{8,10}:AA[A-Za-z0-9_-]{33}"],
  ["square_token", "API_KEY", "sq0(?:atp|csp)-[A-Za-z0-9_-]{22,}"],
  ["databricks_token", "API_KEY", "dapi[0-9a-f]{32}"],
  ["linear_key", "API_KEY", "lin_api_[A-Za-z0-9]{40}"],
  ["generic_sk", "API_KEY", "(?:sk|rk)-[A-Za-z0-9_-]{16,}"],
  ["jwt", "JWT", "eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}"],
];
const GATES: Record<string, string[]> = {
  aws_access_key: ["AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA"], github_token: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
  github_fine_pat: ["github_pat_"], gitlab_token: ["glpat-", "gldt-", "glrt-", "glcbt-", "glptt-", "glft-", "glsoat-"], slack_token: ["xox"],
  slack_app_token: ["xapp-"], stripe_key: ["_live_", "_test_"], stripe_webhook: ["whsec_"], anthropic_key: ["sk-ant-"], openai_key: ["sk-"],
  extratunnel_key: ["et_live_", "et_test_"], google_api_key: ["AIza"], google_oauth: ["ya29."], sendgrid_key: ["SG."], twilio_key: ["SK", "AC"],
  npm_token: ["npm_"], pypi_token: ["pypi-"], huggingface_token: ["hf_"], digitalocean_token: ["_v1_"], shopify_token: ["shp"],
  mailgun_key: ["key-"], telegram_bot: [":AA"], square_token: ["sq0"], databricks_token: ["dapi"], linear_key: ["lin_api_"],
  generic_sk: ["sk-", "rk-"], jwt: ["eyJ"],
};
const KEY_RX = KEYS.map(([sub, type, rx]) => [sub, type, new RegExp(`(?<![A-Za-z0-9_-])(?:${rx})(?![A-Za-z0-9_-])`, "g")] as const);

const SECRET_GATE = /pass|pwd|secret|token|key|auth|credential|bearer|cookie|session|pin|cvv|otp/gi;
const RE_PEM = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|$)/g;
const RE_CONN = /(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,30}):\/\/([^\s:/@"'<>]{1,128}):([^\s/@"'<>]{1,256})@([A-Za-z0-9.\-_[\]:]+)/g;
const RE_KV_CONN = /(?:^|;\s?)(?:AccountKey|SharedAccessKey|SharedAccessSignature|Password|Pwd|PWD|password|pwd)=([^;\s"']{6,})/g;
const RE_AUTH_HEADER = /(?<![A-Za-z])(?:Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{16,})(?![A-Za-z0-9])/g;
const RE_URL_SECRET = /[?&](?:api[_-]?key|apikey|key|token|access[_-]?token|auth|secret|signature|sig|password|pwd)=([^&\s"'#<>]{6,})/gi;
const SECRET_WORD = "pass(?:word|wd|phrase|code)?|pwd|secret|token|api[_ -]?key|apikey|access[_ -]?key|private[_ -]?key|signing[_ -]?key|" +
  "encryption[_ -]?key|master[_ -]?key|client[_ -]?secret|auth(?:orization)?|credentials?|bearer|cookie|session[_ -]?id|" +
  "pin|mpin|cvv|cvc|otp|totp|passkey|recovery[_ -]?code|licen[cs]e[_ -]?key|key";
const RE_ASSIGN = new RegExp(
  `(?<![A-Za-z0-9])(["']?)((?:[A-Za-z0-9]+[_.\\- ]){0,5}?(?:${SECRET_WORD})(?:[_ ](?:id|value|string|b64|hex))?)\\1` +
  `(\\s*(?:=>|:=|=|:)\\s*)(?:"((?:[^"\\\\\\n]|\\\\.){1,4096})"|'((?:[^'\\\\\\n]|\\\\.){1,4096})'|\`([^\`\\n]{1,4096})\`|([^\\s,;"'\`)\\]}]{1,4096}))`, "gi");
const RE_PROSE = /(?<![A-Za-z0-9_])(password|passcode|passphrase|pwd|pin|cvv|otp|secret|api[ _-]?key|token)(?:\s+(?:code|number))?(\s+(?:is|was)\s+|\s+)([^\s,;"'=:]+)/gi;
const NOT_A_VALUE = new Set(["none", "null", "nil", "true", "false", "undefined", "required", "optional", "string", "str", "int", "bool",
  "changeme", "redacted", "hidden", "xxx", "xxxx", "xxxxx", "todo", "tbd", "yes", "no", "self", "this", "env", "os", "reset", "the", "a",
  "and", "for", "to", "is", "was", "field", "here", "below", "above", "manager", "expired", "please", "with", "of", "in", "on"]);
const CODEY = /^(?:[A-Za-z_][\w]*\s*[(\[.]|\$\{?[A-Za-z_]|\{\{|<[A-Za-z_ -]+>$|%\(|process\.env|os\.environ|getenv|env\(|vault:|\*{3,}|x{4,}$|•+$|\[[A-Z_]+\]$|tok_)/;
const HIGH_ENTROPY = /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,512}={0,2}(?![A-Za-z0-9+/_-])/g;
const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

function wordy(value: string): boolean {
  const parts = value.split(/[_\-./:]+/).filter(Boolean);
  if (parts.length < 3) return false;
  const words = parts.filter((p) => p.length >= 2 && /^[a-zA-Z]+$/.test(p)).reduce((t, p) => t + p.length, 0);
  return words >= 0.6 * parts.reduce((t, p) => t + p.length, 0);
}

export function looksRandom(v: string, minLen = 20): boolean {
  if (v.length < minLen || v.includes(" ")) return false;
  if (/^[0-9a-fA-F]+$/.test(v)) return false;
  const classes = +/[a-z]/.test(v) + +/[A-Z]/.test(v) + +/\d/.test(v);
  return classes >= 2 && shannon(v) >= 3.6;
}

function each(rx: RegExp, text: string, fn: (m: RegExpExecArray) => void, from = 0, to = text.length) {
  const seg = from === 0 && to === text.length ? text : text.slice(from, to);
  rx.lastIndex = 0;
  for (let m; (m = rx.exec(seg)); ) {
    if (from) (m as any).index += from;
    fn(m);
    if (m[0].length === 0) rx.lastIndex++;
  }
}

export function scanSecrets(text: string): Hit[] {
  const out: Hit[] = [];
  const add = (s: number, e: number, type: string, detector: string, conf: number, subtype?: string) =>
    out.push({ start: s, end: e, type, detector, conf, subtype });
  if (text.includes("-----BEGIN")) each(RE_PEM, text, (m) => add(m.index, m.index + m[0].length, "PRIVATE_KEY", "pem", 0.99, "pem"));
  for (const [sub, type, rx] of KEY_RX) {
    if (!GATES[sub].some((g) => text.includes(g))) continue;
    each(rx, text, (m) => add(m.index, m.index + m[0].length, type, "key_format", sub === "generic_sk" ? 0.8 : 0.98, sub));
  }
  if (text.includes("://")) {
    each(RE_CONN, text, (m) => {
      if (/^https?$/i.test(m[1]) && m[3].length < 3) return;
      const ps = m.index + m[1].length + 3 + m[2].length + 1;
      add(ps, ps + m[3].length, "PASSWORD", "connection_string", 0.95, "connection_password");
    });
    each(RE_URL_SECRET, text, (m) => { const s = m.index + m[0].length - m[1].length; add(s, s + m[1].length, "CREDENTIAL", "url_param", 0.85, "url_secret"); });
  }
  if (text.includes("=") && /AccountKey|SharedAccess|Password=|Pwd=|password=|pwd=/.test(text))
    each(RE_KV_CONN, text, (m) => {
      const s = m.index + m[0].length - m[1].length;
      if (!CODEY.test(m[1]) && !NOT_A_VALUE.has(m[1].toLowerCase())) add(s, s + m[1].length, "PASSWORD", "connection_string", 0.9, "connection_password");
    });
  each(RE_AUTH_HEADER, text, (m) => { const s = m.index + m[0].length - m[1].length; add(s, s + m[1].length, "ACCESS_TOKEN", "auth_header", 0.9, "bearer"); });

  // expensive patterns only on lines that mention a secret-like word
  const lines: [number, number][] = [];
  let last = -1;
  SECRET_GATE.lastIndex = 0;
  for (let g; (g = SECRET_GATE.exec(text)); ) {
    if (g.index < last) continue;
    const a = text.lastIndexOf("\n", g.index) + 1;
    let b = text.indexOf("\n", g.index);
    if (b < 0) b = text.length;
    lines.push([a, b]);
    last = b;
    SECRET_GATE.lastIndex = b;
  }
  for (const [a, b] of lines) {
    each(RE_ASSIGN, text, (m) => {
      const name = m[2].toLowerCase().trim();
      let g = 4;
      while (g <= 7 && m[g] === undefined) g++;
      if (g > 7) return;
      const quoted = g !== 7;
      let value = m[g];
      // locate the value: it is the tail of the match (plus a closing quote when quoted)
      let e = m.index + m[0].length - (quoted ? 1 : 0);
      let s = e - value.length;
      if (!quoted) { while (e > s && ".,;:)]}".includes(text[e - 1])) e--; value = text.slice(s, e); }
      const parts = name.split(/[_.\- ]/);
      let tail = parts[parts.length - 1];
      if (["id", "value", "string", "b64", "hex"].includes(tail) && parts.length > 1) tail = parts[parts.length - 2];
      if (tail === "key" && !/api|access|private|secret|signing|encryption|master|licen|auth|stripe|aws|ssh/.test(name)) {
        if (!(looksRandom(value, 12) || (value.length >= 12 && /\d/.test(value) && /[A-Za-z]/.test(value)))) return;
      }
      const v = value.trim();
      if (v.length < 3 || NOT_A_VALUE.has(v.toLowerCase())) return;
      if (!quoted && /^(Bearer|Basic|Token|Digest)$/i.test(v)) return; // the token after it is caught on its own
      if (!quoted && CODEY.test(v)) return;
      // a variable passed by name (aws_access_key_id=AWS_ACCESS_KEY_ID) is a reference, not the secret itself
      if (!quoted && /^[A-Za-z_][A-Za-z0-9_]*$/.test(v) && v.includes("_") &&
          (v.toLowerCase() === name.replace(/[\s"']/g, "") || new RegExp(`(?<![\\w])${v}\\s*[=:]`).test(text))) return;
      if (quoted && CODEY.test(v) && !/^[A-Za-z0-9+/=_.-]{12,}$/.test(v)) return;
      if (/^(Bearer|Basic|Token) /.test(value)) s += value.indexOf(" ") + 1;
      const isPw = /pass|pwd|pin|cvv|cvc|otp/.test(tail);
      add(s, e, isPw ? "PASSWORD" : "CREDENTIAL", "assignment", 0.88, isPw ? "password" : "assigned_secret");
    }, a, b);
    each(RE_PROSE, text, (m) => {
      let e = m.index + m[0].length;
      let s = e - m[3].length;
      while (e > s && ".,;:?)]}\"'".includes(text[e - 1])) e--;
      const value = text.slice(s, e);
      const explicit = m[2].trim() !== "";
      if (!value || NOT_A_VALUE.has(value.toLowerCase()) || CODEY.test(value)) return;
      if (/^[a-z]+$/i.test(value) && !explicit) return;
      if (/^[a-z]+$/.test(value) && value.length < 6) return;
      const kind = m[1].toLowerCase();
      const isPw = /pass|pwd|pin|cvv|otp/.test(kind);
      if (kind === "pin" && !/^\d{4,8}$/.test(value)) return;
      add(s, e, isPw ? "PASSWORD" : "CREDENTIAL", "stated", 0.8, "stated_secret");
    }, a, b);
  }
  each(HIGH_ENTROPY, text, (m) => {
    const v = m[0];
    if (!looksRandom(v, 24) || /^sha(1|256|384|512)-/.test(v)) return;
    const digits = (v.match(/\d/g) || []).length;
    const pathish = (v.match(/\//g) || []).length >= 2 && digits < 6;
    if (inLocalPath(text, m.index, m.index + v.length)) return;
    if (digits >= 2 && !pathish && !UUID.test(v) && !wordy(v)) add(m.index, m.index + v.length, "CREDENTIAL", "entropy", 0.6, "high_entropy");
  });
  return out;
}

/** A folder name inside a local file path (/var/folders/j3/pq2zh…/T, ~/.claude/projects/-private-var-…) is not a secret.
 * URLs are not covered: a token in https://…/hooks/… can be one. */
function inLocalPath(text: string, s: number, e: number): boolean {
  let a = s, b = e;
  while (a > 0 && !/[\s`'"(<\[{=,]/.test(text[a - 1])) a--;
  while (b < text.length && !/[\s`'")>\]},;]/.test(text[b])) b++;
  const tok = text.slice(a, b);
  return /^(\/(?!\/)|~\/|\.{1,2}\/|[A-Za-z]:\\)/.test(tok) && (tok.match(/[\/\\]/g) || []).length >= 2;
}
