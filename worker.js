// FormatWala API MVP — Cloudflare Worker (no dependencies)
// Secure keys (SHA-256 hash only), credit balance, rate limits.
// Honest scope: text/data conversions server-side. Image/audio/video need
// WASM or an external engine — returned as 422, never faked.

export const PLANS = {
  free:         { label: "Free Trial",   maxFileMB: 5,   ratePerMin: 10 },
  subscription: { label: "Subscription", maxFileMB: 100, ratePerMin: 300 },
  payg:         { label: "Pay As You Go",maxFileMB: 100, ratePerMin: 300 },
  enterprise:   { label: "Enterprise",   maxFileMB: 500, ratePerMin: 1000 },
};
export const FREE_TRIAL_CREDITS = 100;
// 1 credit = 1 standard conversion. Heavy work costs more credits.
export const CREDIT_COSTS = { text: 1, document: 1, image: 2, audio: 3, video: 5 };
export function creditCost(from, to) {
  const video = ["mp4","webm","mov","m4v","mkv","avi","gif"];
  const audio = ["mp3","wav","ogg","m4a","aac","flac"];
  const image = ["png","jpg","jpeg","webp","bmp","svg","ico","tiff","heic"];
  if (video.includes(from) || video.includes(to)) return CREDIT_COSTS.video;
  if (audio.includes(from) || audio.includes(to)) return CREDIT_COSTS.audio;
  if (image.includes(from) || image.includes(to)) return CREDIT_COSTS.image;
  return CREDIT_COSTS.text;
}
export const SUBSCRIPTIONS = [
  { credits: 500,  monthlyInr: 149 },
  { credits: 1500, monthlyInr: 349 },
  { credits: 5000, monthlyInr: 899 },
]; // yearly = 20% off monthly price x 12
export const PACKS = [
  { id: "payg_250",  credits: 250,  priceInr: 99 },
  { id: "payg_1000", credits: 1000, priceInr: 299 },
  { id: "payg_3000", credits: 3000, priceInr: 699 },
]; // pay-as-you-go credits roll over, never expire while account active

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
    email: user.email, plan: user.plan, credits: user.credits, created: user.created }));
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/$/, "") || "/";
    if (req.method === "OPTIONS") return json({}, 204);
    try {
      if (path === "/" || path === "/v1") {
        return json({ name: "FormatWala API", version: "v1", status: "mvp",
          pricing: { free_trial_credits: FREE_TRIAL_CREDITS, credit_costs: CREDIT_COSTS,
            subscriptions: SUBSCRIPTIONS, yearly_discount_percent: 20, packs: PACKS,
            enterprise: "custom" },
          plans: PLANS, supported_conversions: SUPPORTED,
          note: "Image/audio/video conversions need WASM/external engine — not in MVP, returns 422." });
      }

      // POST /v1/keys  {email} -> free key (shown once)
      if (path === "/v1/keys" && req.method === "POST") {
        const { email } = await req.json().catch(() => ({}));
        if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))
          return err(400, "invalid_email", "Valid email required");
        const e = email.toLowerCase();
        if (await env.KV.get(`email:${e}`))
          return err(409, "email_exists", "Key already exists for this email. Use rotate if lost.");
        const key = randomKey(), hash = await sha256Hex(key);
        await env.KV.put(`key:${hash}`, JSON.stringify({ email: e, plan: "free", credits: FREE_TRIAL_CREDITS, created: new Date().toISOString() }));
        await env.KV.put(`email:${e}`, hash);
        return json({ api_key: key, plan: "free", credits: FREE_TRIAL_CREDITS,
          warning: "Save this key now — only its hash is stored, it cannot be shown again." }, 201);
      }

      const user = await auth(req, env);
      if (!user) return err(401, "unauthorized", "Missing or invalid Bearer API key");
      if (!(await checkRate(env, user.hash, user.plan)))
        return err(429, "rate_limited", `Rate limit ${PLANS[user.plan].ratePerMin}/min for ${user.plan} plan`, { retry_after_seconds: 60 });

      if (path === "/v1/usage" && req.method === "GET") {
        return json({ plan: user.plan, credits_remaining: user.credits ?? 0,
          credits_used_total: await creditsUsedOf(env, user.hash),
          credit_costs: CREDIT_COSTS });
      }

      if (path === "/v1/keys/rotate" && req.method === "POST") {
        const key = randomKey(), hash = await sha256Hex(key);
        await env.KV.put(`key:${hash}`, JSON.stringify({ email: user.email, plan: user.plan, credits: user.credits ?? 0, created: user.created }));
        await env.KV.put(`email:${user.email}`, hash);
        await env.KV.delete(`key:${user.hash}`);
        return json({ api_key: key, plan: user.plan, warning: "Old key revoked. Save the new key now." });
      }

      if (path === "/v1/billing/upgrade" && req.method === "POST") {
        const b = await req.json().catch(() => ({}));
        let offer = null;
        if (b.type === "pack") {
          const pack = PACKS.find(x => x.id === b.pack);
          if (pack) offer = { type: "pack", pack: pack.id, credits: pack.credits, price_inr: pack.priceInr };
        } else if (b.type === "subscription") {
          const sub = SUBSCRIPTIONS.find(x => x.credits === b.credits);
          if (sub) {
            const yearly = b.billing === "yearly";
            offer = { type: "subscription", credits_per_month: sub.credits,
              billing: yearly ? "yearly" : "monthly",
              price_inr: yearly ? Math.round(sub.monthlyInr * 12 * 0.8) : sub.monthlyInr };
          }
        }
        if (!offer) return err(400, "invalid_offer",
          "Choose {type:'pack',pack:'payg_250|payg_1000|payg_3000'} or {type:'subscription',credits:500|1500|5000,billing:'monthly|yearly'}");
        // Razorpay-ready placeholder: create order/subscription + webhook credit
        // top-up here once Razorpay account + KYC + webhook secret exist.
        return json({ status: "not_live", ...offer,
          message: "Payments not live yet. Razorpay integration pending merchant KYC. No charge made, no credits added." }, 501);
      }

      if (path === "/v1/convert" && req.method === "POST") {
        const form = await req.formData().catch(() => null);
        const file = form?.get("file"), to = String(form?.get("to") || "").toLowerCase();
        if (!file || typeof file === "string" || !to)
          return err(400, "invalid_request", "Multipart fields required: file, to");
        const plan = PLANS[user.plan];
        if (file.size > plan.maxFileMB * 1024 * 1024)
          return err(413, "file_too_large", `${user.plan} plan max ${plan.maxFileMB}MB`, { upgrade: "/v1/billing/upgrade" });
        const from = (file.name.split(".").pop() || "").toLowerCase();
        const cost = creditCost(from, to);
        if ((user.credits ?? 0) < cost)
          return err(402, "credits_exhausted",
            `Not enough credits: this conversion costs ${cost}, balance is ${user.credits ?? 0}. Buy a pack or subscribe.`,
            { credits_remaining: user.credits ?? 0, credit_cost: cost, upgrade: "/v1/billing/upgrade" });
        const pair = `${from}->${to}`;
        if (!SUPPORTED.includes(pair))
          return err(422, "unsupported_conversion",
            `${pair} not supported in API MVP yet (image/audio/video need WASM/external engine)`,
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
        return json({ job_id: id, status: "done", from, to, credit_cost: cost,
          credits_remaining: user.credits,
          download_url: `/v1/jobs/${id}/download` }, 201);
      }

      const jobMatch = path.match(/^\/v1\/jobs\/([\w-]+)(\/download)?$/);
      if (jobMatch && req.method === "GET") {
        const job = await env.KV.get(`job:${jobMatch[1]}`, "json");
        if (!job || job.owner !== user.hash) return err(404, "job_not_found", "Job not found or expired (1h)");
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

      return err(404, "not_found", "Unknown endpoint");
    } catch (e) {
      return err(500, "internal_error", "Something went wrong");
    }
  },
};
