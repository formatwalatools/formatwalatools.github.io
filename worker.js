// FormatWala API — Cloudflare Worker (no dependencies)
// Accounts (PBKDF2 password hash + salt, or Google Sign-In ID-token),
// sessions (hashed, 30d), secure
// API keys (SHA-256 hash only), conversion-minutes balance, usage history, rate limits.
// Honest scope: text/data conversions server-side. Image/audio/video need
// WASM or an external engine — returned as 422, never faked.

export const PLANS = {
  free:         { label: "Free",     minutesPerDay: 20,   maxFileMB: 200,   ratePerMin: 10,  concurrent: 1 },
  basic:        { label: "Basic",    minutesPerMonth: 1500, monthlyInr: 349, maxFileMB: 1024,  ratePerMin: 300, concurrent: 2 },
  standard:     { label: "Standard", minutesPerMonth: 2000, monthlyInr: 549, maxFileMB: 2048,  ratePerMin: 300, concurrent: 4 },
  pro:          { label: "Pro",      minutesPerMonth: 4000, monthlyInr: 899, maxFileMB: 5120,  ratePerMin: 600, concurrent: 8 },
  scale:        { label: "Scale",    minutesPerMonth: "custom", maxFileMB: 20480, ratePerMin: 1000, concurrent: "custom" },
  // legacy plan keys (existing accounts)
  subscription: { label: "Basic",    minutesPerMonth: 1500, monthlyInr: 349, maxFileMB: 1024,  ratePerMin: 300, concurrent: 2 },
  payg:         { label: "Top-up",   maxFileMB: 1024,  ratePerMin: 300, concurrent: 2 },
  enterprise:   { label: "Scale",    minutesPerMonth: "custom", maxFileMB: 20480, ratePerMin: 1000, concurrent: "custom" },
};
export const SIGNUP_BONUS_MINUTES = 100;
export const FREE_TRIAL_CREDITS = SIGNUP_BONUS_MINUTES; // legacy export
export const FREE_MINUTES_PER_DAY = 20;
export const FREE_MAX_MINUTES_PER_FILE = 5;
// Conversion minutes: most photo/document files 1 min, audio 2, video/large 3.
export const MINUTE_COSTS = { text: 1, document: 1, image: 1, audio: 2, video: 3 };
export const CREDIT_COSTS = MINUTE_COSTS; // legacy export
export function creditCost(from, to) {
  const video = ["mp4","webm","mov","m4v","mkv","avi","gif"];
  const audio = ["mp3","wav","ogg","m4a","aac","flac"];
  const image = ["png","jpg","jpeg","webp","bmp","svg","ico","tiff","heic"];
  if (video.includes(from) || video.includes(to)) return MINUTE_COSTS.video;
  if (audio.includes(from) || audio.includes(to)) return MINUTE_COSTS.audio;
  if (image.includes(from) || image.includes(to)) return MINUTE_COSTS.image;
  return MINUTE_COSTS.text;
}
export const SUBSCRIPTIONS = [
  { plan: "basic",    minutes: 1500, monthlyInr: 349 },
  { plan: "standard", minutes: 2000, monthlyInr: 549 },
  { plan: "pro",      minutes: 4000, monthlyInr: 899 },
]; // yearly billing = 2 months free (pay 10 months)
export const TOPUPS = [
  { id: "topup_500",  minutes: 500,  priceInr: 199, expiresDays: 30 },
  { id: "topup_1500", minutes: 1500, priceInr: 499, expiresDays: 30 },
  { id: "topup_4000", minutes: 4000, priceInr: 999, expiresDays: 30 },
]; // one-time top-up minutes expire 30 days after purchase
export const PACKS = TOPUPS; // legacy export

export const SUPPORTED = [
  "csv->json", "json->csv", "json->xml", "xml->json",
  "txt->html", "txt->md", "md->html", "md->txt", "html->txt",
  "txt->base64", "base64->txt", "srt->vtt", "vtt->srt", "json->json",
];

const enc = new TextEncoder();
const dec = new TextDecoder();

async function sha256Hex(s) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(s));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function randomKey() {
  const a = new Uint8Array(24); crypto.getRandomValues(a);
  return "fw_live_" + [...a].map(b => b.toString(16).padStart(2, "0")).join("");
}

function randomToken(prefix, bytes = 24) {
  const a = new Uint8Array(bytes); crypto.getRandomValues(a);
  return prefix + [...a].map(b => b.toString(16).padStart(2, "0")).join("");
}
const hexOf = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const bytesOfHex = h => Uint8Array.from(h.match(/../g) || [], x => parseInt(x, 16));
// PBKDF2-HMAC-SHA256, 100k iterations, 16-byte random salt. Never store plain.
export const PBKDF2_ITERATIONS = 100000;
async function hashPassword(password, saltHex) {
  const salt = saltHex ? bytesOfHex(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const km = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, km, 256);
  return { salt: hexOf(salt), hash: hexOf(bits), iterations: PBKDF2_ITERATIONS };
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
export const SESSION_TTL_SECONDS = 30 * 24 * 3600;
export const ALLOWED_ORIGINS = [
  "https://formatwalatools.github.io",
  "https://formatwala.pages.dev",
  "http://localhost:8000", "http://localhost:3000", "http://127.0.0.1:8000",
];
function applyCors(req, res) {
  const origin = req.headers.get("origin") || "";
  const headers = new Headers(res.headers);
  if (origin === "null" || ALLOWED_ORIGINS.includes(origin) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) {
    headers.set("access-control-allow-origin", origin);
    headers.set("vary", "Origin");
  } else if (origin) {
    headers.delete("access-control-allow-origin");
  } // no Origin (curl/server) -> keep * for API-key clients
  headers.set("access-control-allow-headers", "authorization, content-type");
  headers.set("access-control-allow-methods", "GET, POST, OPTIONS");
  headers.set("access-control-max-age", "86400");
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}
const validEmail = e => typeof e === "string" && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e) && e.length <= 254;

function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-headers": "authorization, content-type",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "cache-control": "no-store",
      ...extra,
    },
  });
}
const err = (status, code, message, extra = {}) =>
  json({ error: { code, message, ...extra } }, status);

// ---- converters (pure, testable) ----
export function parseCsv(text) {
  const rows = []; let row = [], cur = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') { cur += '"'; i++; }
      else if (c === '"') q = false;
      else cur += c;
    } else if (c === '"') q = true;
    else if (c === ",") { row.push(cur); cur = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(cur); cur = "";
      if (row.length > 1 || row[0] !== "") rows.push(row);
      row = [];
    } else cur += c;
  }
  if (cur !== "" || row.length) { row.push(cur); rows.push(row); }
  return rows;
}
const csvCell = v => /[",\n]/.test(String(v ?? "")) ? '"' + String(v).replace(/"/g, '""') + '"' : String(v ?? "");
const escXml = s => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const escHtml = escXml;

export function convertText(from, to, text) {
  const pair = `${from}->${to}`;
  switch (pair) {
    case "csv->json": {
      const rows = parseCsv(text.trim());
      if (!rows.length) return "[]";
      const head = rows[0];
      return JSON.stringify(rows.slice(1).map(r =>
        Object.fromEntries(head.map((h, i) => [h, r[i] ?? ""]))), null, 2);
    }
    case "json->csv": {
      const data = JSON.parse(text);
      const arr = Array.isArray(data) ? data : [data];
      const head = [...new Set(arr.flatMap(o => Object.keys(o || {})))];
      return [head.join(","), ...arr.map(o => head.map(h => csvCell(o?.[h])).join(","))].join("\n");
    }
    case "json->json": return JSON.stringify(JSON.parse(text), null, 2);
    case "json->xml": {
      const data = JSON.parse(text);
      const walk = (v, name) => Array.isArray(v)
        ? v.map(x => walk(x, name)).join("")
        : v && typeof v === "object"
          ? `<${name}>${Object.entries(v).map(([k, x]) => walk(x, k.replace(/[^\w.-]/g, "_"))).join("")}</${name}>`
          : `<${name}>${escXml(v ?? "")}</${name}>`;
      return `<?xml version="1.0" encoding="UTF-8"?>\n` + walk(data, "root");
    }
    case "xml->json": {
      // Simple well-formed subset: elements + text, no attributes/namespaces.
      const tokens = text.replace(/<\?xml[^>]*\?>/, "").match(/<[^>]+>|[^<]+/g) || [];
      const stack = [{ name: "root", children: {}, text: "" }];
      for (const t of tokens) {
        if (t.startsWith("</")) {
          const node = stack.pop(), parent = stack[stack.length - 1];
          const val = Object.keys(node.children).length ? node.children : node.text.trim();
          if (parent.children[node.name] === undefined) parent.children[node.name] = val;
          else if (Array.isArray(parent.children[node.name])) parent.children[node.name].push(val);
          else parent.children[node.name] = [parent.children[node.name], val];
        } else if (t.startsWith("<")) {
          const name = t.slice(1, -1).replace(/\/$/, "").split(/\s/)[0];
          const node = { name, children: {}, text: "" };
          if (t.endsWith("/>")) {
            const parent = stack[stack.length - 1];
            parent.children[name] = "";
          } else stack.push(node);
        } else stack[stack.length - 1].text += t;
      }
      return JSON.stringify(stack[0].children, null, 2);
    }
    case "txt->html":
      return `<!DOCTYPE html>\n<html><head><meta charset="utf-8"><title>Converted</title></head><body>\n` +
        text.split(/\n\s*\n/).map(p => `<p>${escHtml(p.trim()).replace(/\n/g, "<br>")}</p>`).join("\n") +
        `\n</body></html>`;
    case "txt->md": return text;
    case "md->txt":
      return text.replace(/^#{1,6}\s+/gm, "").replace(/\*\*([^*]+)\*\*/g, "$1")
        .replace(/\*([^*]+)\*/g, "$1").replace(/\[([^\]]+)\]\([^)]+\)/g, "$1").replace(/`([^`]+)`/g, "$1");
    case "md->html": {
      const lines = text.split("\n"); let html = "", inList = false;
      const inline = s => escHtml(s).replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
        .replace(/\*([^*]+)\*/g, "<em>$1</em>").replace(/`([^`]+)`/g, "<code>$1</code>")
        .replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2">$1</a>');
      for (const line of lines) {
        const h = line.match(/^(#{1,6})\s+(.*)/), li = line.match(/^\s*[-*]\s+(.*)/);
        if (li) { if (!inList) { html += "<ul>\n"; inList = true; } html += `<li>${inline(li[1])}</li>\n`; continue; }
        if (inList) { html += "</ul>\n"; inList = false; }
        if (h) html += `<h${h[1].length}>${inline(h[2])}</h${h[1].length}>\n`;
        else if (line.trim()) html += `<p>${inline(line.trim())}</p>\n`;
      }
      if (inList) html += "</ul>\n";
      return `<!DOCTYPE html>\n<html><head><meta charset="utf-8"><title>Converted</title></head><body>\n${html}</body></html>`;
    }
    case "html->txt":
      return text.replace(/<script[\s\S]*?<\/script>/gi, "").replace(/<style[\s\S]*?<\/style>/gi, "")
        .replace(/<\/(p|div|h[1-6]|li|tr)>/gi, "\n").replace(/<br\s*\/?>/gi, "\n")
        .replace(/<[^>]+>/g, "")
        .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'")
        .replace(/\n{3,}/g, "\n\n").trim();
    case "txt->base64": {
      const bytes = enc.encode(text); let bin = "";
      bytes.forEach(b => bin += String.fromCharCode(b));
      return btoa(bin);
    }
    case "base64->txt": {
      const bin = atob(text.trim()); const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
      return dec.decode(bytes);
    }
    case "srt->vtt":
      return "WEBVTT\n\n" + text.replace(/\r\n/g, "\n").replace(/(\d{2}:\d{2}:\d{2}),(\d{3})/g, "$1.$2");
    case "vtt->srt":
      return text.replace(/^WEBVTT.*\n/, "").replace(/(\d{2}:\d{2}:\d{2})\.(\d{3})/g, "$1,$2").trim() + "\n";
    default:
      throw Object.assign(new Error(`Unsupported conversion ${pair}`), { code: "unsupported_conversion" });
  }
}

// ---- auth / limits ----
async function auth(req, env) {
  const h = req.headers.get("authorization") || "";
  const m = h.match(/^Bearer\s+(fw_live_[0-9a-f]+)$/);
  if (!m) return null;
  const hash = await sha256Hex(m[1]);
  const rec = await env.KV.get(`key:${hash}`, "json");
  if (!rec) return null;
  return { hash, ...rec, plan: PLANS[rec.plan] ? rec.plan : "free" };
}
async function checkRate(env, hash, plan) {
  const minute = new Date().toISOString().slice(0, 16);
  const k = `rate:${hash}:${minute}`;
  const n = parseInt((await env.KV.get(k)) || "0", 10);
  if (n >= PLANS[plan].ratePerMin) return false;
  await env.KV.put(k, String(n + 1), { expirationTtl: 120 });
  return true;
}
async function creditsUsedOf(env, hash) {
  return parseInt((await env.KV.get(`credits_used:${hash}`)) || "0", 10);
}
async function saveUser(env, user) {
  await env.KV.put(`key:${user.hash}`, JSON.stringify({
    email: user.email, name: user.name || "", plan: user.plan, credits: user.credits,
    keyLast4: user.keyLast4 || "", created: user.created }));
}

// ---- accounts, sessions, usage history ----
// KV layout: account:<email> {name,email,pass:{salt,hash,iterations},keyHash,created}
//            session:<sha256(token)> {email,expires} (TTL 30d)
//            key:<sha256(apiKey)> {email,name,plan,credits,keyLast4,created}
//            email:<email> -> keyHash (legacy)   usage:<email> -> recent[] (max 50)
async function getAccount(env, email) { return env.KV.get(`account:${email}`, "json"); }
async function getUserByKeyHash(env, hash) {
  const rec = hash && await env.KV.get(`key:${hash}`, "json");
  return rec ? { hash, ...rec, plan: PLANS[rec.plan] ? rec.plan : "free" } : null;
}
async function createSession(env, email) {
  const token = randomToken("fw_sess_");
  const expires = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
  await env.KV.put(`session:${await sha256Hex(token)}`,
    JSON.stringify({ email, expires }), { expirationTtl: SESSION_TTL_SECONDS });
  return { token, expires };
}
async function authSession(req, env) {
  const m = (req.headers.get("authorization") || "").match(/^Bearer\s+(fw_sess_[0-9a-f]+)$/);
  if (!m) return null;
  const hash = await sha256Hex(m[1]);
  const rec = await env.KV.get(`session:${hash}`, "json");
  if (!rec || new Date(rec.expires).getTime() < Date.now()) return null;
  const account = await getAccount(env, rec.email);
  if (!account) return null;
  const user = await getUserByKeyHash(env, account.keyHash);
  return { sessionHash: hash, account, user, email: rec.email };
}
async function logUsage(env, email, entry) {
  const k = `usage:${email}`;
  const list = (await env.KV.get(k, "json")) || [];
  list.unshift({ ...entry, at: new Date().toISOString() });
  await env.KV.put(k, JSON.stringify(list.slice(0, 50)));
}
async function usageHistory(env, email) { return (await env.KV.get(`usage:${email}`, "json")) || []; }
const maskedKey = user => "fw_live_••••" + (user?.keyLast4 || "????");
function publicProfile(account, user, history) {
  return { name: account.name, email: account.email, plan: user?.plan || "free",
    minutes: user?.credits ?? 0, minutes_remaining: user?.credits ?? 0,
    credits: user?.credits ?? 0, credits_remaining: user?.credits ?? 0,
    api_key_masked: maskedKey(user), member_since: account.created,
    auth_provider: account.authProvider || (account.googleSub ? "google" : "password"),
    has_password: !!account.pass, google_linked: !!account.googleSub,
    usage_history: history || [],
    offers: { plans: SUBSCRIPTIONS, subscriptions: SUBSCRIPTIONS,
      yearly: "2 months free", topups: TOPUPS, packs: TOPUPS, scale: "custom" },
    minute_costs: MINUTE_COSTS, credit_costs: MINUTE_COSTS };
}
async function authRateOk(env, req, bucket) {
  const ip = req.headers.get("cf-connecting-ip") || "local";
  const k = `authrate:${bucket}:${ip}:${new Date().toISOString().slice(0, 13)}`;
  const n = parseInt((await env.KV.get(k)) || "0", 10);
  if (n >= 30) return false;
  await env.KV.put(k, String(n + 1), { expirationTtl: 3700 });
  return true;
}
async function issueApiKey(env, { email, name, plan, credits, created }) {
  const key = randomKey(), hash = await sha256Hex(key);
  await env.KV.put(`key:${hash}`, JSON.stringify(
    { email, name: name || "", plan, credits, keyLast4: key.slice(-4), created }));
  await env.KV.put(`email:${email}`, hash);
  return { key, hash };
}


// ---- Google Sign-In ----
// The browser sends the Google ID token (credential); we verify it with
// Google's tokeninfo endpoint and check audience/issuer/expiry/email.
// No Google password ever reaches us. Config: env.GOOGLE_CLIENT_ID.
export const GOOGLE_ISSUERS = ["accounts.google.com", "https://accounts.google.com"];
export async function verifyGoogleCredential(credential, env) {
  const clientId = String(env?.GOOGLE_CLIENT_ID || "").trim();
  if (!clientId || clientId === "YOUR_GOOGLE_CLIENT_ID") return { error: "not_configured" };
  if (!credential || typeof credential !== "string" || credential.length > 8192)
    return { error: "invalid" };
  let info;
  try {
    const res = await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" +
      encodeURIComponent(credential));
    if (!res.ok) return { error: "invalid" };
    info = await res.json();
  } catch { return { error: "invalid" }; }
  const email = String(info.email || "").trim().toLowerCase();
  const verified = info.email_verified === true || info.email_verified === "true";
  if (info.aud !== clientId || !GOOGLE_ISSUERS.includes(info.iss) ||
      !info.sub || !validEmail(email) || !verified ||
      !(Number(info.exp) * 1000 > Date.now()))
    return { error: "invalid" };
  return { sub: String(info.sub), email,
           name: String(info.name || "").trim().slice(0, 80),
           picture: String(info.picture || "").slice(0, 500) };
}

export default {
  async fetch(req, env) { return applyCors(req, await handle(req, env)); },
};
async function handle(req, env) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/$/, "") || "/";
    if (req.method === "OPTIONS") return new Response(null, { status: 204 });
    try {
      if (path === "/" || path === "/v1") {
        return json({ name: "FormatWala API", version: "v1", status: "mvp",
          pricing: { system: "conversion_minutes", free_minutes_per_day: FREE_MINUTES_PER_DAY,
            free_max_minutes_per_file: FREE_MAX_MINUTES_PER_FILE,
            signup_bonus_minutes: SIGNUP_BONUS_MINUTES, minute_costs: MINUTE_COSTS,
            plans: SUBSCRIPTIONS, yearly: "2 months free", topups: TOPUPS,
            scale: "custom up to 1,000,000 minutes/month" },
          plans: PLANS, supported_conversions: SUPPORTED,
          auth: { signup: "POST /v1/auth/signup", login: "POST /v1/auth/login",
            google: "POST /v1/auth/google",
            google_configured: !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_ID !== "YOUR_GOOGLE_CLIENT_ID"),
            me: "GET /v1/me", deduct: "POST /v1/minutes/deduct", refund: "POST /v1/minutes/refund" },
          note: "Image, audio and video conversions are not available through the API yet and return 422. Website conversions deduct conversion minutes via /v1/minutes/deduct. Only successful conversions are charged; failed conversions are refunded." });
      }


      // POST /v1/auth/signup {name,email,password} -> account + 100 credits + API key + session
      if (path === "/v1/auth/signup" && req.method === "POST") {
        if (!(await authRateOk(env, req, "signup")))
          return err(429, "rate_limited", "Too many attempts. Please try again in an hour.");
        const b = await req.json().catch(() => ({}));
        const name = String(b.name || "").trim().slice(0, 80);
        const email = String(b.email || "").trim().toLowerCase();
        const password = String(b.password || "");
        if (!name) return err(400, "invalid_name", "Please enter your name.");
        if (!validEmail(email)) return err(400, "invalid_email", "Please enter a valid email address.");
        if (password.length < 8) return err(400, "weak_password", "Your password must be at least 8 characters.");
        if (await getAccount(env, email))
          return err(409, "email_exists", "Account already exists for this email. Please log in.");
        // Claim a legacy email-only key if present: keep its credits/plan, issue fresh key.
        const legacyHash = await env.KV.get(`email:${email}`);
        const legacy = legacyHash && await getUserByKeyHash(env, legacyHash);
        const created = new Date().toISOString();
        const { key, hash } = await issueApiKey(env, { email, name,
          plan: legacy?.plan || "free",
          credits: legacy ? (legacy.credits ?? 0) : FREE_TRIAL_CREDITS,
          created: legacy?.created || created });
        if (legacyHash && legacyHash !== hash) await env.KV.delete(`key:${legacyHash}`);
        const account = { name, email, pass: await hashPassword(password), keyHash: hash, created };
        await env.KV.put(`account:${email}`, JSON.stringify(account));
        const session = await createSession(env, email);
        const user = await getUserByKeyHash(env, hash);
        return json({ session_token: session.token, session_expires: session.expires,
          api_key: key, warning: "Please save this API key now. Only its hash is stored, so it cannot be shown again. You can rotate it at any time from your dashboard.",
          ...publicProfile(account, user, []) }, 201);
      }


      // POST /v1/auth/google {credential} -> find-or-create account + session.
      // New Google users get 100 free credits + an API key (shown once);
      // existing accounts keep their balance, plan and key.
      if (path === "/v1/auth/google" && req.method === "POST") {
        if (!(await authRateOk(env, req, "google")))
          return err(429, "rate_limited", "Too many attempts. Please try again in an hour.");
        const b = await req.json().catch(() => ({}));
        const g = await verifyGoogleCredential(b.credential, env);
        if (g.error === "not_configured")
          return err(501, "google_not_configured",
            "Google Sign-In is not set up yet. Please sign up with your email and password instead.");
        if (g.error)
          return err(401, "invalid_google_token",
            "Google sign-in could not be verified. Please try again, or log in with your email and password.");
        const { email } = g;
        let account = await getAccount(env, email);
        let apiKey = null, isNew = false;
        if (account) {
          if (account.googleSub && account.googleSub !== g.sub)
            return err(409, "google_account_mismatch",
              "This email is linked to a different Google account. Please log in with your email and password.");
          let changed = false;
          if (!account.googleSub) { account.googleSub = g.sub; changed = true; }
          if (!account.name && g.name) { account.name = g.name; changed = true; }
          if (changed) await env.KV.put(`account:${email}`, JSON.stringify(account));
        } else {
          // Claim a legacy email-only key if present: keep credits/plan.
          const legacyHash = await env.KV.get(`email:${email}`);
          const legacy = legacyHash && await getUserByKeyHash(env, legacyHash);
          const created = new Date().toISOString();
          const name = g.name || email.split("@")[0];
          const issued = await issueApiKey(env, { email, name,
            plan: legacy?.plan || "free",
            credits: legacy ? (legacy.credits ?? 0) : FREE_TRIAL_CREDITS,
            created: legacy?.created || created });
          apiKey = issued.key;
          if (legacyHash && legacyHash !== issued.hash) await env.KV.delete(`key:${legacyHash}`);
          account = { name, email, pass: null, googleSub: g.sub,
                      authProvider: "google", keyHash: issued.hash, created };
          await env.KV.put(`account:${email}`, JSON.stringify(account));
          isNew = !legacy;
        }
        const session = await createSession(env, email);
        const user = await getUserByKeyHash(env, account.keyHash);
        return json({ session_token: session.token, session_expires: session.expires,
          is_new_user: isNew,
          ...(apiKey ? { api_key: apiKey,
            warning: "Please save this API key now. Only its hash is stored, so it cannot be shown again. You can rotate it at any time from your dashboard." } : {}),
          ...publicProfile(account, user, await usageHistory(env, email)) },
          isNew ? 201 : 200);
      }

      // POST /v1/auth/login {email,password} -> session token (30 days)
      if (path === "/v1/auth/login" && req.method === "POST") {
        if (!(await authRateOk(env, req, "login")))
          return err(429, "rate_limited", "Too many attempts. Please try again in an hour.");
        const b = await req.json().catch(() => ({}));
        const email = String(b.email || "").trim().toLowerCase();
        const account = validEmail(email) && await getAccount(env, email);
        // Same error for unknown email / wrong password (no account enumeration).
        const ok = account?.pass && timingSafeEqual(
          (await hashPassword(String(b.password || ""), account.pass.salt)).hash, account.pass.hash);
        if (!ok) return err(401, "invalid_credentials", "Incorrect email or password.");
        const session = await createSession(env, email);
        const user = await getUserByKeyHash(env, account.keyHash);
        return json({ session_token: session.token, session_expires: session.expires,
          ...publicProfile(account, user, await usageHistory(env, email)) });
      }

      // Session-authenticated account routes
      if (path === "/v1/auth/logout" || path === "/v1/auth/set-password" || path === "/v1/me" ||
          path === "/v1/me/api-key/rotate" || path === "/v1/me/keys") {
        const sess = await authSession(req, env);
        if (!sess) return err(401, "unauthorized", "Your session is missing or has expired. Please log in again.");
        if (path === "/v1/auth/logout" && req.method === "POST") {
          await env.KV.delete(`session:${sess.sessionHash}`);
          return json({ ok: true, message: "You have been logged out." });
        }
        // Set/change password while logged in (e.g. Google users adding
        // password login). Same email-keyed account: credits/key/history
        // are untouched, so Google and password login share one balance.
        if (path === "/v1/auth/set-password" && req.method === "POST") {
          const b = await req.json().catch(() => ({}));
          const password = String(b.password || "");
          if (password.length < 8)
            return err(400, "weak_password", "Your password must be at least 8 characters.");
          if (sess.account.pass) {
            const curOk = timingSafeEqual(
              (await hashPassword(String(b.current_password || ""), sess.account.pass.salt)).hash,
              sess.account.pass.hash);
            if (!curOk) return err(401, "invalid_credentials", "Your current password is incorrect.");
          }
          sess.account.pass = await hashPassword(password);
          await env.KV.put(`account:${sess.email}`, JSON.stringify(sess.account));
          return json({ ok: true, has_password: true,
            message: "Password saved. You can now log in with Google or with your email and password — your minutes stay in the same account." });
        }
        if (path === "/v1/me" && req.method === "GET")
          return json(publicProfile(sess.account, sess.user, await usageHistory(env, sess.email)));
        if (path === "/v1/me/keys" && req.method === "GET")
          return json({ keys: [{ api_key_masked: maskedKey(sess.user), plan: sess.user?.plan || "free",
            minutes: sess.user?.credits ?? 0, credits: sess.user?.credits ?? 0, created: sess.user?.created || sess.account.created }] });
        if (path === "/v1/me/api-key/rotate" && req.method === "POST") {
          const old = sess.user;
          const { key, hash } = await issueApiKey(env, { email: sess.email, name: sess.account.name,
            plan: old?.plan || "free", credits: old?.credits ?? 0, created: old?.created || sess.account.created });
          if (old && old.hash !== hash) await env.KV.delete(`key:${old.hash}`);
          sess.account.keyHash = hash;
          await env.KV.put(`account:${sess.email}`, JSON.stringify(sess.account));
          return json({ api_key: key, api_key_masked: "fw_live_••••" + key.slice(-4),
            minutes: old?.credits ?? 0, credits: old?.credits ?? 0,
            warning: "Your old key has been revoked. Please save the new key now; it cannot be shown again." });
        }
        return err(404, "not_found", "Endpoint not found.");
      }

      // POST /v1/credits/deduct {tool,category,count} — session OR API key.
      // Website conversions run in the browser; this charges the credit cost.
      if ((path === "/v1/minutes/deduct" || path === "/v1/credits/deduct") && req.method === "POST") {
        const sess = await authSession(req, env);
        const user = sess?.user || await auth(req, env);
        if (!user) return err(401, "unauthorized", "Please log in or provide a valid Bearer API key.");
        if (!(await checkRate(env, user.hash, user.plan)))
          return err(429, "rate_limited", "Too many requests. Please wait a minute and try again.", { retry_after_seconds: 60 });
        const b = await req.json().catch(() => ({}));
        const category = String(b.category || "text").toLowerCase();
        if (!(category in MINUTE_COSTS))
          return err(400, "invalid_category", "Category must be one of: text, document, image, audio, video.");
        const count = Math.min(50, Math.max(1, parseInt(b.count, 10) || 1));
        const cost = MINUTE_COSTS[category] * count;
        const tool = String(b.tool || "website-conversion").slice(0, 80);
        if ((user.credits ?? 0) < cost)
          return err(402, "minutes_exhausted",
            `Not enough conversion minutes: this requires ${cost} minutes, but your balance is ${user.credits ?? 0}. Please upgrade your plan or top up minutes.`,
            { minutes_remaining: user.credits ?? 0, minute_cost: cost,
              credits_remaining: user.credits ?? 0, credit_cost: cost, upgrade: "/pricing/" });
        user.credits = (user.credits ?? 0) - cost;
        await saveUser(env, user);
        await env.KV.put(`credits_used:${user.hash}`,
          String((await creditsUsedOf(env, user.hash)) + cost));
        await logUsage(env, user.email, { tool, category, cost, status: "success", balance_after: user.credits, via: sess ? "website" : "api" });
        return json({ ok: true, tool, category, count, minute_cost: cost, minutes_remaining: user.credits, credit_cost: cost, credits_remaining: user.credits });
      }

      // POST /v1/credits/refund {tool,category,count} — failed conversion:
      // credits are charged only on success; this records the refund in
      // history (status "refunded", cost 0) without touching the balance.
      if ((path === "/v1/minutes/refund" || path === "/v1/credits/refund") && req.method === "POST") {
        const sess = await authSession(req, env);
        const user = sess?.user || await auth(req, env);
        if (!user) return err(401, "unauthorized", "Please log in or provide a valid Bearer API key.");
        const b = await req.json().catch(() => ({}));
        const category = String(b.category || "text").toLowerCase();
        if (!(category in MINUTE_COSTS))
          return err(400, "invalid_category", "Category must be one of: text, document, image, audio, video.");
        const tool = String(b.tool || "website-conversion").slice(0, 80);
        await logUsage(env, user.email, { tool, category, cost: 0, status: "refunded",
          balance_after: user.credits ?? 0, via: sess ? "website" : "api" });
        return json({ ok: true, status: "refunded", minute_cost: 0, credit_cost: 0,
          minutes_remaining: user.credits ?? 0, credits_remaining: user.credits ?? 0,
          message: "Failed conversions are never charged. No minutes were deducted." });
      }

      // POST /v1/keys  {email} -> free key (shown once)
      if (path === "/v1/keys" && req.method === "POST") {
        const { email } = await req.json().catch(() => ({}));
        if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))
          return err(400, "invalid_email", "Please enter a valid email address.");
        const e = email.toLowerCase();
        if (await env.KV.get(`email:${e}`))
          return err(409, "email_exists", "An API key already exists for this email. Please log in to manage it, or rotate it if you have lost it.");
        const key = randomKey(), hash = await sha256Hex(key);
        await env.KV.put(`key:${hash}`, JSON.stringify({ email: e, name: "", plan: "free", credits: FREE_TRIAL_CREDITS, keyLast4: key.slice(-4), created: new Date().toISOString() }));
        await env.KV.put(`email:${e}`, hash);
        return json({ api_key: key, plan: "free", minutes: SIGNUP_BONUS_MINUTES, credits: FREE_TRIAL_CREDITS,
          warning: "Please save this key now. Only its hash is stored, so it cannot be shown again." }, 201);
      }

      const sessUser = (await authSession(req, env))?.user;
      const user = sessUser || await auth(req, env);
      if (!user) return err(401, "unauthorized", "Missing or invalid API key or session. Please log in or provide a valid Bearer API key.");
      if (!(await checkRate(env, user.hash, user.plan)))
        return err(429, "rate_limited", `Rate limit exceeded: ${PLANS[user.plan].ratePerMin} requests per minute on the ${user.plan} plan. Please slow down and try again.`, { retry_after_seconds: 60 });

      if (path === "/v1/usage" && req.method === "GET") {
        const usedTotal = await creditsUsedOf(env, user.hash);
        return json({ plan: user.plan, minutes_remaining: user.credits ?? 0,
          minutes_used_total: usedTotal, minute_costs: MINUTE_COSTS,
          credits_remaining: user.credits ?? 0, credits_used_total: usedTotal,
          credit_costs: MINUTE_COSTS });
      }

      if (path === "/v1/keys/rotate" && req.method === "POST") {
        const key = randomKey(), hash = await sha256Hex(key);
        await env.KV.put(`key:${hash}`, JSON.stringify({ email: user.email, name: user.name || "", plan: user.plan, credits: user.credits ?? 0, keyLast4: key.slice(-4), created: user.created }));
        await env.KV.put(`email:${user.email}`, hash);
        const acct = await getAccount(env, user.email);
        if (acct) { acct.keyHash = hash; await env.KV.put(`account:${user.email}`, JSON.stringify(acct)); }
        await env.KV.delete(`key:${user.hash}`);
        return json({ api_key: key, plan: user.plan, warning: "Your old key has been revoked. Please save the new key now." });
      }

      if (path === "/v1/billing/upgrade" && req.method === "POST") {
        const b = await req.json().catch(() => ({}));
        let offer = null;
        if (b.type === "topup" || b.type === "pack") {
          const pack = TOPUPS.find(x => x.id === b.pack || x.id === b.topup);
          if (pack) offer = { type: "topup", pack: pack.id, minutes: pack.minutes,
            credits: pack.minutes, expires_days: pack.expiresDays, price_inr: pack.priceInr };
        } else if (b.type === "plan" || b.type === "subscription") {
          const sub = SUBSCRIPTIONS.find(x => x.plan === b.plan || x.minutes === b.minutes || x.minutes === b.credits);
          if (sub) {
            const yearly = b.billing === "yearly";
            offer = { type: "plan", plan: sub.plan, minutes_per_month: sub.minutes,
              credits_per_month: sub.minutes,
              billing: yearly ? "yearly" : "monthly",
              price_inr: yearly ? sub.monthlyInr * 10 : sub.monthlyInr };
          }
        }
        if (!offer) return err(400, "invalid_offer",
          "Choose {type:'topup',pack:'topup_500|topup_1500|topup_4000'} or {type:'plan',plan:'basic|standard|pro',billing:'monthly|yearly'}");
        // Razorpay-ready placeholder: create order/subscription + webhook credit
        // top-up here once Razorpay account + KYC + webhook secret exist.
        return json({ status: "not_live", ...offer,
          message: "Payments are not available yet. No charge has been made and no minutes have been added." }, 501);
      }

      if (path === "/v1/convert" && req.method === "POST") {
        const form = await req.formData().catch(() => null);
        const file = form?.get("file"), to = String(form?.get("to") || "").toLowerCase();
        if (!file || typeof file === "string" || !to)
          return err(400, "invalid_request", "Please provide the multipart form fields: file and to.");
        const plan = PLANS[user.plan];
        if (file.size > plan.maxFileMB * 1024 * 1024)
          return err(413, "file_too_large", `File is too large: the ${user.plan} plan allows files up to ${plan.maxFileMB} MB.`, { upgrade: "/v1/billing/upgrade" });
        const from = (file.name.split(".").pop() || "").toLowerCase();
        const cost = creditCost(from, to);
        if ((user.credits ?? 0) < cost)
          return err(402, "minutes_exhausted",
            `Not enough conversion minutes: this conversion costs ${cost} minutes, but your balance is ${user.credits ?? 0}. Please upgrade your plan or top up minutes.`,
            { minutes_remaining: user.credits ?? 0, minute_cost: cost,
              credits_remaining: user.credits ?? 0, credit_cost: cost, upgrade: "/pricing/" });
        const pair = `${from}->${to}`;
        if (!SUPPORTED.includes(pair))
          return err(422, "unsupported_conversion",
            `Conversion ${pair} is not supported by the API yet. Supported conversions are listed in the response.`,
            { supported: SUPPORTED });
        let result;
        try { result = convertText(from, to, await file.text()); }
        catch (e) { return err(422, "conversion_failed", e.message); }
        const id = "job_" + [...crypto.getRandomValues(new Uint8Array(9))]
          .map(b => b.toString(16).padStart(2, "0")).join("");
        const outName = file.name.replace(/\.[^.]+$/, "") + "." + (to === "base64" ? "txt" : to);
        await env.KV.put(`job:${id}`, JSON.stringify({
          owner: user.hash, status: "done", from, to, filename: outName,
          result, created: new Date().toISOString(),
        }), { expirationTtl: 3600 }); // auto-delete 1h
        user.credits = (user.credits ?? 0) - cost;
        await saveUser(env, user);
        await env.KV.put(`credits_used:${user.hash}`,
          String((await creditsUsedOf(env, user.hash)) + cost));
        await logUsage(env, user.email, { tool: pair, category: cost >= 3 ? "video" : cost === 2 ? "audio" : "text", cost, status: "success", balance_after: user.credits, via: "api" });
        return json({ job_id: id, status: "done", from, to, minute_cost: cost,
          minutes_remaining: user.credits, credit_cost: cost, credits_remaining: user.credits,
          download_url: `/v1/jobs/${id}/download` }, 201);
      }

      const jobMatch = path.match(/^\/v1\/jobs\/([\w-]+)(\/download)?$/);
      if (jobMatch && req.method === "GET") {
        const job = await env.KV.get(`job:${jobMatch[1]}`, "json");
        if (!job || job.owner !== user.hash) return err(404, "job_not_found", "Job not found or expired. Download links are valid for 1 hour.");
        if (jobMatch[2]) {
          return new Response(job.result, { headers: {
            "content-type": "application/octet-stream",
            "content-disposition": `attachment; filename="${job.filename}"`,
            "x-content-type-options": "nosniff", "cache-control": "no-store",
            "access-control-allow-origin": "*",
          }});
        }
        return json({ job_id: jobMatch[1], status: job.status, from: job.from, to: job.to, filename: job.filename });
      }

      return err(404, "not_found", "Endpoint not found.");
    } catch (e) {
      return err(500, "internal_error", "Something went wrong. Please try again.");
    }
}
