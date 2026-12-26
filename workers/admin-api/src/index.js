const COLLECTIONS = new Set(["projects", "services", "posts", "faqs", "site_settings"]);
const COOKIE_SESSION = "__Host-gmd_admin";
const COOKIE_STATE = "__Host-gmd_oauth_state";
const SESSION_TTL = 8 * 60 * 60;
const STATE_TTL = 10 * 60;
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
}
function redirect(url, headers = {}) {
  const responseHeaders = new Headers({ location: url, "cache-control": "no-store" });
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === "set-cookie" && Array.isArray(value)) {
      for (const item of value) responseHeaders.append("set-cookie", item);
    } else {
      responseHeaders.set(key, value);
    }
  }
  return new Response(null, { status: 302, headers: responseHeaders });
}
function cookie(request, name) {
  const raw = request.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i >= 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return "";
}
function setCookie(name, value, maxAge) {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
function clearCookie(name) {
  return `${name}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}
function b64url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function encodeText(value) {
  return b64url(encoder.encode(value));
}
function decodeText(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  return new TextDecoder().decode(Uint8Array.from(atob(padded), c => c.charCodeAt(0)));
}
async function hmac(secret, value) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}
async function signSession(payload, secret) {
  const body = encodeText(JSON.stringify(payload));
  return body + "." + b64url(await hmac(secret, body));
}
async function verifySession(token, secret) {
  if (!token || token.length > 2048) return null;
  const [body, signature, extra] = token.split(".");
  if (!body || !signature || extra) return null;
  const expected = b64url(await hmac(secret, body));
  if (signature.length !== expected.length) return null;
  let diff = 0;
  for (let i = 0; i < signature.length; i++) diff |= signature.charCodeAt(i) ^ expected.charCodeAt(i);
  if (diff !== 0) return null;
  try {
    const payload = JSON.parse(decodeText(body));
    if (!payload.login || payload.login !== "getmoddevice" || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}
function randomToken(bytes = 32) {
  const value = new Uint8Array(bytes);
  crypto.getRandomValues(value);
  return b64url(value);
}
function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function currentAdmin(request, env) {
  const payload = await verifySession(cookie(request, COOKIE_SESSION), env.SESSION_SECRET);
  if (!payload) return null;
  return payload;
}
function validOrigin(request) {
  const origin = request.headers.get("origin");
  return !origin || origin === new URL(request.url).origin;
}
async function audit(env, actor, action, collection = null, recordId = null, details = {}) {
  await env.DB.prepare(
    "INSERT INTO admin_audit_logs (id, actor, action, collection, record_id, details_json) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(crypto.randomUUID(), actor, action, collection, recordId, JSON.stringify(details)).run();
}
async function oauth(request, env, url) {
  if (url.pathname === "/auth/login") {
    const state = randomToken();
    return redirect("https://github.com/login/oauth/authorize?client_id=" + encodeURIComponent(env.GITHUB_CLIENT_ID) +
      "&redirect_uri=" + encodeURIComponent(env.GITHUB_CALLBACK_URL) + "&scope=read:user&state=" + state,
      { "set-cookie": setCookie(COOKIE_STATE, state, STATE_TTL) });
  }
  if (url.pathname === "/auth/callback") {
    const state = url.searchParams.get("state") || "";
    const savedState = cookie(request, COOKIE_STATE);
    const code = url.searchParams.get("code") || "";
    if (!code || !state || !safeEqual(state, savedState)) return json({ error: "Invalid OAuth state" }, 400, { "set-cookie": clearCookie(COOKIE_STATE) });
    const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { accept: "application/json", "content-type": "application/json" },
      body: JSON.stringify({ client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET, code, redirect_uri: env.GITHUB_CALLBACK_URL }),
    });
    if (!tokenResponse.ok) return json({ error: "GitHub token exchange failed" }, 502);
    const tokenData = await tokenResponse.json();
    if (!tokenData.access_token) return json({ error: "GitHub authorization failed" }, 401);
    const userResponse = await fetch("https://api.github.com/user", {
      headers: { authorization: "Bearer " + tokenData.access_token, accept: "application/vnd.github+json", "user-agent": "GETMODDEVICE-Admin" },
    });
    if (!userResponse.ok) return json({ error: "Could not verify GitHub account" }, 502);
    const user = await userResponse.json();
    if (user.login !== "getmoddevice") return json({ error: "This GitHub account is not allowed" }, 403, { "set-cookie": clearCookie(COOKIE_STATE) });
    const now = Math.floor(Date.now() / 1000);
    const payload = { login: user.login, exp: now + SESSION_TTL, csrf: randomToken(24) };
    const session = await signSession(payload, env.SESSION_SECRET);
    return redirect("/admin/", { "set-cookie": [setCookie(COOKIE_SESSION, session, SESSION_TTL), clearCookie(COOKIE_STATE)] });
  }
  if (url.pathname === "/auth/logout" && request.method === "POST") {
    const admin = await currentAdmin(request, env);
    if (!admin) return json({ error: "Authentication required" }, 401);
    if (!validOrigin(request) || request.headers.get("x-csrf-token") !== admin.csrf) return json({ error: "Invalid CSRF token" }, 403);
    return json({ ok: true }, 200, { "set-cookie": clearCookie(COOKIE_SESSION) });
  }
  return json({ error: "Not found" }, 404);
}
async function api(request, env, url, admin) {
  if (url.pathname === "/api/me" && request.method === "GET") {
    return json({ authenticated: true, login: admin.login, csrf: admin.csrf });
  }
  if (!validOrigin(request)) return json({ error: "Invalid origin" }, 403);
  if (request.method !== "GET" && request.headers.get("x-csrf-token") !== admin.csrf) return json({ error: "Invalid CSRF token" }, 403);
  if (url.pathname === "/api/content" && request.method === "GET") {
    const collection = url.searchParams.get("collection") || "";
    if (!COLLECTIONS.has(collection)) return json({ error: "Invalid collection" }, 400);
    const result = await env.DB.prepare(
      "SELECT id, collection, slug, title, data_json, status, sort_order, created_at, updated_at FROM content_records WHERE collection = ? ORDER BY sort_order, updated_at DESC LIMIT 200"
    ).bind(collection).all();
    return json({ records: result.results || [] });
  }
  if (url.pathname === "/api/content" && request.method === "POST") {
    const body = await request.json().catch(() => null);
    if (!body || !COLLECTIONS.has(body.collection) || typeof body.title !== "string" || typeof body.slug !== "string") return json({ error: "Invalid record" }, 400);
    if (body.title.length > 180 || body.slug.length > 180 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(body.slug)) return json({ error: "Invalid title or slug" }, 400);
    const status = ["draft", "published", "archived"].includes(body.status) ? body.status : "draft";
    const data = body.data && typeof body.data === "object" && !Array.isArray(body.data) ? body.data : {};
    const id = crypto.randomUUID();
    try {
      await env.DB.prepare("INSERT INTO content_records (id, collection, slug, title, data_json, status, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(id, body.collection, body.slug, body.title.trim(), JSON.stringify(data), status, Number.isInteger(body.sort_order) ? body.sort_order : 0).run();
    } catch { return json({ error: "Could not create record; check for duplicate slug" }, 409); }
    await audit(env, admin.login, "create", body.collection, id);
    return json({ id }, 201);
  }
  const match = url.pathname.match(/^\/api\/content\/([0-9a-f-]{36})$/i);
  if (match && request.method === "PUT") {
    const body = await request.json().catch(() => null);
    if (!body || typeof body.title !== "string" || typeof body.slug !== "string" || body.title.length > 180 || body.slug.length > 180 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(body.slug)) return json({ error: "Invalid record" }, 400);
    const status = ["draft", "published", "archived"].includes(body.status) ? body.status : "draft";
    const data = body.data && typeof body.data === "object" && !Array.isArray(body.data) ? body.data : {};
    const result = await env.DB.prepare("UPDATE content_records SET slug = ?, title = ?, data_json = ?, status = ?, sort_order = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
      .bind(body.slug, body.title.trim(), JSON.stringify(data), status, Number.isInteger(body.sort_order) ? body.sort_order : 0, match[1]).run();
    if (!result.meta?.changes) return json({ error: "Record not found" }, 404);
    await audit(env, admin.login, "update", null, match[1]);
    return json({ ok: true });
  }
  if (match && request.method === "DELETE") {
    const result = await env.DB.prepare("DELETE FROM content_records WHERE id = ?").bind(match[1]).run();
    if (!result.meta?.changes) return json({ error: "Record not found" }, 404);
    await audit(env, admin.login, "delete", null, match[1]);
    return json({ ok: true });
  }
  if (url.pathname === "/api/audit" && request.method === "GET") {
    const result = await env.DB.prepare("SELECT actor, action, collection, record_id, created_at FROM admin_audit_logs ORDER BY created_at DESC LIMIT 50").all();
    return json({ logs: result.results || [] });
  }
  return json({ error: "Not found" }, 404);
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/auth/")) {
        for (const key of ["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "GITHUB_CALLBACK_URL", "SESSION_SECRET"]) {
          if (!env[key]) return json({ error: "Admin authentication is not configured" }, 503);
        }
        return await oauth(request, env, url);
      }
      if (url.pathname.startsWith("/api/")) {
        if (!env.SESSION_SECRET || !env.DB) return json({ error: "Admin API is not configured" }, 503);
        const admin = await currentAdmin(request, env);
        if (!admin) return json({ error: "Authentication required" }, 401);
        return await api(request, env, url, admin);
      }
      if (url.pathname === "/admin" || url.pathname === "/admin/") {
        return env.ASSETS.fetch(new Request(new URL("/index.html", url.origin), request));
      }
      return env.ASSETS.fetch(request);
    } catch {
      return json({ error: "Internal server error" }, 500);
    }
  },
};
