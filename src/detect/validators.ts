// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Check-digit validators. Ported from the desktop engine (app/extratunnel/engine/detect/validators.py)
// and extended (NL BSN, PL PESEL, SE personnummer, bech32, base58check). Pure and synchronous.

export const digitsOf = (s: string): string => s.replace(/\D/g, "");
export const alnumOf = (s: string): string => s.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
const n = (c: string) => c.charCodeAt(0) - 48;

export function luhn(s: string): boolean {
  const d = digitsOf(s);
  if (d.length < 2) return false;
  let total = 0;
  for (let i = 0; i < d.length; i++) {
    let v = n(d[d.length - 1 - i]);
    if (i % 2) { v *= 2; if (v > 9) v -= 9; }
    total += v;
  }
  return total % 10 === 0;
}

export function luhnCheckDigit(body: string): string {
  for (let c = 0; c <= 9; c++) if (luhn(body + c)) return String(c);
  return "0";
}

const VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
  [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
const VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],
  [4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];

export function verhoeff(s: string): boolean {
  const d = digitsOf(s);
  let c = 0;
  for (let i = 0; i < d.length; i++) c = VD[c][VP[i % 8][n(d[d.length - 1 - i])]];
  return d.length > 0 && c === 0;
}

export function mod97(s: string): number {
  let r = 0;
  for (const ch of s) {
    const v = parseInt(ch, 36);
    if (Number.isNaN(v)) return -1;
    for (const c of String(v)) r = (r * 10 + n(c)) % 97;
  }
  return r;
}

export function card(s: string): boolean {
  const d = digitsOf(s);
  return d.length >= 13 && d.length <= 19 && "23456".includes(d[0]) && new Set(d).size > 1 && luhn(d);
}

export const IBAN_LEN: Record<string, number> = { AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29,
  BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22,
  GI: 23, GL: 18, GR: 27, GT: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32,
  LI: 21, LT: 20, LU: 20, LV: 21, MC: 27, MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15, PK: 24, PL: 28, PS: 29,
  PT: 25, QA: 29, RO: 24, RS: 22, SA: 24, SC: 31, SE: 24, SI: 19, SK: 24, SM: 27, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20 };

export function iban(s: string): boolean {
  const a = alnumOf(s);
  if (a.length < 15 || !/^[A-Z]{2}\d{2}/.test(a)) return false;
  const want = IBAN_LEN[a.slice(0, 2)];
  if (want !== undefined && a.length !== want) return false;
  if (want === undefined) return false;
  return mod97(a.slice(4) + a.slice(0, 4)) === 1;
}

const COUNTRIES = new Set(("AD AE AF AG AL AM AO AR AT AU AZ BA BB BD BE BF BG BH BI BJ BM BN BO BR BS BT BW BY BZ CA CD CF CG " +
  "CH CI CL CM CN CO CR CU CV CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FR GA GB GD GE GH GI GM GN GQ GR GT GW GY " +
  "HK HN HR HT HU ID IE IL IN IQ IR IS IT JM JO JP KE KG KH KM KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME " +
  "MG MK ML MM MN MO MR MT MU MV MW MX MY MZ NA NE NG NI NL NO NP NZ OM PA PE PG PH PK PL PS PT PY QA RO RS RU RW SA SB " +
  "SC SD SE SG SI SK SL SM SN SO SR SV SY SZ TD TG TH TJ TM TN TO TR TT TW TZ UA UG US UY UZ VA VE VG VN YE ZA ZM ZW XK").split(" "));

export function bic(s: string): boolean {
  const a = alnumOf(s);
  return (a.length === 8 || a.length === 11) && /^[A-Z]{4}/.test(a) && COUNTRIES.has(a.slice(4, 6));
}

export function aba(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 9) return false;
  const p = +d.slice(0, 2);
  if (!((p >= 1 && p <= 12) || (p >= 21 && p <= 32) || (p >= 61 && p <= 72) || p === 80)) return false;
  const v = [...d].map(n);
  return (3 * (v[0] + v[3] + v[6]) + 7 * (v[1] + v[4] + v[7]) + (v[2] + v[5] + v[8])) % 10 === 0;
}

export function usSsn(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 9) return false;
  const area = +d.slice(0, 3), group = +d.slice(3, 5), serial = +d.slice(5);
  return area !== 0 && area !== 666 && area < 900 && group !== 0 && serial !== 0 && d !== "123456789" && d !== "078051120";
}

export function usItin(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 9 || d[0] !== "9") return false;
  const g = +d.slice(3, 5);
  return (g >= 50 && g <= 65) || (g >= 70 && g <= 88) || (g >= 90 && g <= 92) || (g >= 94 && g <= 99);
}

export function ukNino(s: string): boolean {
  const a = alnumOf(s);
  if (!/^[A-Z]{2}\d{6}[A-D]$/.test(a)) return false;
  if ("DFIQUV".includes(a[0]) || "DFIOQUV".includes(a[1])) return false;
  return !["BG", "GB", "NK", "KN", "TN", "NT", "ZZ"].includes(a.slice(0, 2));
}

export function ukNhs(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 10) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += n(d[i]) * (10 - i);
  let check = 11 - (sum % 11);
  if (check === 11) check = 0;
  return check !== 10 && check === n(d[9]);
}

export function caSin(s: string): boolean {
  const d = digitsOf(s);
  return d.length === 9 && d[0] !== "8" && new Set(d).size > 1 && luhn(d);
}

export function auTfn(s: string): boolean {
  const d = digitsOf(s);
  const w = [1, 4, 3, 7, 5, 8, 6, 9, 10];
  return d.length === 9 && [...d].reduce((t, c, i) => t + n(c) * w[i], 0) % 11 === 0;
}

export function auAbn(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 11) return false;
  const v = [...d].map(n);
  v[0] -= 1;
  const w = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
  return v.reduce((t, x, i) => t + x * w[i], 0) % 89 === 0;
}

export function auMedicare(s: string): boolean {
  const d = digitsOf(s);
  if ((d.length !== 10 && d.length !== 11) || !"23456".includes(d[0])) return false;
  const w = [1, 3, 7, 9, 1, 3, 7, 9];
  return [...d.slice(0, 8)].reduce((t, c, i) => t + n(c) * w[i], 0) % 10 === n(d[8]);
}

export function inAadhaar(s: string): boolean {
  const d = digitsOf(s);
  return d.length === 12 && "23456789".includes(d[0]) && verhoeff(d);
}

export function inPan(s: string): boolean {
  const a = alnumOf(s);
  return /^[A-Z]{5}\d{4}[A-Z]$/.test(a) && "PCHFATBLJG".includes(a[3]);
}

const B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
export function inGstin(s: string): boolean {
  const a = alnumOf(s);
  if (a.length !== 15 || !/^\d{2}/.test(a) || +a.slice(0, 2) < 1 || +a.slice(0, 2) > 38 || a[13] !== "Z") return false;
  let total = 0;
  for (let i = 0; i < 14; i++) {
    const p = B36.indexOf(a[i]) * (i % 2 ? 2 : 1);
    total += Math.floor(p / 36) + (p % 36);
  }
  return B36[(36 - (total % 36)) % 36] === a[14];
}

export function deSteuerId(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 11 || d[0] === "0") return false;
  const counts = new Map<string, number>();
  for (const c of d.slice(0, 10)) counts.set(c, (counts.get(c) || 0) + 1);
  const vals = [...counts.values()];
  if (!vals.some((v) => v === 2 || v === 3) || vals.filter((v) => v === 1).length < 7) return false;
  let product = 10;
  for (const c of d.slice(0, 10)) {
    const t = (n(c) + product) % 10 || 10;
    product = (t * 2) % 11;
  }
  const check = 11 - product;
  return (check === 10 ? 0 : check) === n(d[10]);
}

export function frNir(s: string): boolean {
  const a = alnumOf(s);
  if (a.length !== 15 || !"12378".includes(a[0])) return false;
  const body = a.slice(0, 13).replace("2A", "19").replace("2B", "18");
  if (!/^\d+$/.test(body) || !/^\d+$/.test(a.slice(13))) return false;
  const m = +a.slice(3, 5);
  if (!((m >= 1 && m <= 12) || (m >= 20 && m <= 42) || (m >= 50 && m <= 99))) return false;
  return 97 - Number(BigInt(body) % 97n) === +a.slice(13);
}

const DNI = "TRWAGMYFPDXBNJZSQVHLCKE";
export const esDni = (s: string): boolean => { const a = alnumOf(s); return /^\d{8}[A-Z]$/.test(a) && DNI[+a.slice(0, 8) % 23] === a[8]; };
export const esNie = (s: string): boolean => {
  const a = alnumOf(s);
  return /^[XYZ]\d{7}[A-Z]$/.test(a) && DNI[+("XYZ".indexOf(a[0]) + a.slice(1, 8)) % 23] === a[8];
};
export const esDniLetter = (digits8: string): string => DNI[+digits8 % 23];

const CF_ODD: Record<string, number> = {};
[1, 0, 5, 7, 9, 13, 15, 17, 19, 21].forEach((v, i) => (CF_ODD[String(i)] = v));
"ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("").forEach((c, i) =>
  (CF_ODD[c] = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23][i]));

export function itCf(s: string): boolean {
  const a = alnumOf(s);
  if (!/^[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]$/.test(a) || !"ABCDEHLMPRST".includes(a[8])) return false;
  let total = 0;
  for (let i = 0; i < 15; i++) {
    const ch = a[i];
    total += i % 2 === 0 ? CF_ODD[ch] : /\d/.test(ch) ? n(ch) : ch.charCodeAt(0) - 65;
  }
  return String.fromCharCode(65 + (total % 26)) === a[15];
}

export function nlBsn(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 9 || d === "000000000") return false;
  let t = 0;
  for (let i = 0; i < 8; i++) t += n(d[i]) * (9 - i);
  t -= n(d[8]);
  return t % 11 === 0;
}

export function plPesel(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 11) return false;
  const w = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3];
  const sum = [...d.slice(0, 10)].reduce((t, c, i) => t + n(c) * w[i], 0);
  if ((10 - (sum % 10)) % 10 !== n(d[10])) return false;
  const mm = +d.slice(2, 4) % 20, dd = +d.slice(4, 6);
  return mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31;
}

export function sePersonnummer(s: string): boolean {
  let d = digitsOf(s);
  if (d.length === 12) d = d.slice(2);
  if (d.length !== 10) return false;
  const mm = +d.slice(2, 4), dd = +d.slice(4, 6) % 60;
  return mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31 && luhn(d);
}

export function brCpf(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 11 || new Set(d).size === 1) return false;
  const v = [...d].map(n);
  for (const k of [9, 10]) {
    let sum = 0;
    for (let i = 0; i < k; i++) sum += v[i] * (k + 1 - i);
    if (((sum * 10) % 11) % 10 !== v[k]) return false;
  }
  return true;
}

export function brCnpj(s: string): boolean {
  const d = digitsOf(s);
  if (d.length !== 14 || new Set(d).size === 1) return false;
  const v = [...d].map(n);
  const ws: [number, number[]][] = [[12, [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]], [13, [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]]];
  for (const [k, w] of ws) {
    const r = w.reduce((t, x, i) => t + x * v[i], 0) % 11;
    if ((r < 2 ? 0 : 11 - r) !== v[k]) return false;
  }
  return true;
}

export function sgNric(s: string): boolean {
  const a = alnumOf(s);
  if (!/^[STFGM]\d{7}[A-Z]$/.test(a)) return false;
  const w = [2, 7, 6, 5, 4, 3, 2];
  let total = [...a.slice(1, 8)].reduce((t, c, i) => t + n(c) * w[i], 0);
  total += ({ S: 0, T: 4, F: 0, G: 4, M: 3 } as Record<string, number>)[a[0]];
  const table = "ST".includes(a[0]) ? "JZIHGFEDCBA" : "FG".includes(a[0]) ? "XWUTRQPNMLK" : "KLJNPQRTUWX";
  const idx = total % 11;
  return table[a[0] !== "M" ? idx : 10 - idx] === a[8];
}

const VAT: Record<string, (b: string) => boolean> = {
  AT: (b) => /^U\d{8}$/.test(b), BE: (b) => /^\d{10}$/.test(b) && 97 - (+b.slice(0, 8) % 97) === +b.slice(8),
  DE: (b) => /^[1-9]\d{8}$/.test(b), DK: (b) => /^\d{8}$/.test(b), ES: (b) => /^[A-Z0-9]\d{7}[A-Z0-9]$/.test(b) && /[A-Z]/.test(b),
  FI: (b) => /^\d{8}$/.test(b), FR: (b) => /^[A-Z0-9]{2}\d{9}$/.test(b), GB: (b) => /^(\d{9}|\d{12})$/.test(b),
  IE: (b) => /^\d[A-Z0-9]\d{5}[A-Z]{1,2}$/.test(b), IT: (b) => /^\d{11}$/.test(b) && luhn(b), NL: (b) => /^\d{9}B\d{2}$/.test(b),
  PL: (b) => /^\d{10}$/.test(b), PT: (b) => /^\d{9}$/.test(b), SE: (b) => /^\d{12}$/.test(b), LU: (b) => /^\d{8}$/.test(b),
  CZ: (b) => /^\d{8,10}$/.test(b), HU: (b) => /^\d{8}$/.test(b), EL: (b) => /^\d{9}$/.test(b), RO: (b) => /^\d{2,10}$/.test(b),
  SK: (b) => /^\d{10}$/.test(b), SI: (b) => /^\d{8}$/.test(b), HR: (b) => /^\d{11}$/.test(b), BG: (b) => /^\d{9,10}$/.test(b),
  CY: (b) => /^\d{8}[A-Z]$/.test(b), EE: (b) => /^\d{9}$/.test(b), LT: (b) => /^(\d{9}|\d{12})$/.test(b), LV: (b) => /^\d{11}$/.test(b),
  MT: (b) => /^\d{8}$/.test(b),
};
export function euVat(s: string): boolean {
  const a = alnumOf(s);
  const rule = VAT[a.slice(0, 2)];
  return !!rule && a.length > 4 && rule(a.slice(2));
}

export function ipv4(s: string): boolean {
  const p = s.split(".");
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && +x <= 255 && (x === "0" || x[0] !== "0"));
}

export function ipv6(s: string): boolean {
  s = s.split("%")[0];
  if ((s.match(/::/g) || []).length > 1 || s.includes(":::")) return false;
  let parts = s.split(":");
  if (parts[parts.length - 1].includes(".")) {
    if (!ipv4(parts[parts.length - 1])) return false;
    parts = [...parts.slice(0, -1), "0", "0"];
  }
  if (s.includes("::")) { if (parts.filter(Boolean).length > 7) return false; }
  else if (parts.length !== 8) return false;
  const hx = parts.filter(Boolean);
  return hx.length >= 2 && hx.every((p) => /^[0-9a-fA-F]{1,4}$/.test(p));
}

// ---------------------------------------------------------------- crypto addresses
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function btcBase58(s: string): boolean {
  if (s.length < 26 || s.length > 35 || !"13".includes(s[0])) return false;
  let num = 0n;
  for (const ch of s) {
    const k = B58.indexOf(ch);
    if (k < 0) return false;
    num = num * 58n + BigInt(k);
  }
  const raw = new Uint8Array(25);
  for (let i = 24; i >= 0; i--) { raw[i] = Number(num & 0xffn); num >>= 8n; }
  if (num !== 0n) return false;
  const h = sha256(sha256(raw.subarray(0, 21)));
  return h[0] === raw[21] && h[1] === raw[22] && h[2] === raw[23] && h[3] === raw[24];
}

const BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
export function bech32(s: string): boolean {
  const low = s.toLowerCase();
  const pos = low.lastIndexOf("1");
  if (pos < 1 || pos + 7 > low.length || low.length > 90) return false;
  const hrp = low.slice(0, pos);
  const data: number[] = [];
  for (const c of low.slice(pos + 1)) { const v = BECH.indexOf(c); if (v < 0) return false; data.push(v); }
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  const vals = [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31), ...data];
  for (const v of vals) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= G[i];
  }
  return chk === 1 || chk === 0x2bc830a3; // bech32 or bech32m
}

export function shannon(s: string): number {
  if (!s) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const c of counts.values()) { const p = c / s.length; h -= p * Math.log2(p); }
  return h;
}

// Small synchronous SHA-256 (detection must stay synchronous; WebCrypto is async).
const K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,
  0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
  0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,
  0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
  0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,
  0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
export function sha256(msg: Uint8Array): Uint8Array {
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const l = msg.length, bl = ((l + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(bl);
  buf.set(msg); buf[l] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(bl - 4, l * 8); dv.setUint32(bl - 8, Math.floor((l * 8) / 2 ** 32));
  const w = new Uint32Array(64);
  const rotr = (x: number, r: number) => (x >>> r) | (x << (32 - r));
  for (let o = 0; o < bl; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i]);
  return out;
}
