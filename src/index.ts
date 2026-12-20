// Family Vault: private login-only file/photo site on Cloudflare Workers + D1 + R2.
type Env = { DB: any; FILES: any; ASSETS: any; SETUP_TOKEN: string };

const enc = new TextEncoder();
const PBKDF2_ITER = 100000; // Workers' maximum for PBKDF2
const SESSION_DAYS = 14;
const MAX_UPLOAD = 100 * 1024 * 1024; // Workers request body limit (free/pro plans)
const INLINE_TYPES = ["image/jpeg", "image/png", "image/gif", "image/webp", "application/pdf"];

const json = (data: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...headers } });
const err = (msg: string, status = 400) => json({ error: msg }, status);

const hex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b as ArrayBuffer)].map((x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (s: string) => new Uint8Array((s.match(/../g) || []).map((h) => parseInt(h, 16)));
const rand = (n: number) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s: string) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

async function hashPw(pw: string, saltHex: string) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: fromHex(saltHex), iterations: PBKDF2_ITER }, key, 256));
}
function safeEq(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// ---- TOTP (RFC 6238), compatible with Google Authenticator / Authy / 1Password ----
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32encode(buf: Uint8Array) {
  let bits = 0, val = 0, out = "";
  for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function b32decode(s: string) {
  let bits = 0, val = 0; const out: number[] = [];
  for (const c of s) { const i = B32.indexOf(c); if (i < 0) continue; val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  return new Uint8Array(out);
}
async function totp(secret: string, counter: number) {
  const key = await crypto.subtle.importKey("raw", b32decode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new Uint8Array(8); new DataView(msg.buffer).setUint32(4, counter);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[19] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1000000).padStart(6, "0");
}
async function totpOk(secret: string, code: string) {
  const c = Math.floor(Date.now() / 30000);
  for (const d of [-1, 0, 1]) if (safeEq(await totp(secret, c + d), String(code || "").trim())) return true;
  return false;
}

// ---- sessions & rate limiting ----
const cookie = (req: Request, name: string) => (req.headers.get("cookie") || "").split(/;\s*/).map((c) => c.split("=")).find((p) => p[0] === name)?.[1];
const sessionCookie = (v: string, maxAge: number) => `vault_session=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;

async function currentUser(req: Request, env: Env) {
  const t = cookie(req, "vault_session");
  if (!t) return null;
  return await env.DB.prepare(
    "SELECT u.id,u.email,u.name,u.role,u.totp_enabled FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?"
  ).bind(await sha256(t), Date.now()).first();
}
async function startSession(env: Env, userId: string) {
  const t = rand(32);
  await env.DB.prepare("INSERT INTO sessions VALUES(?,?,?)").bind(await sha256(t), userId, Date.now() + SESSION_DAYS * 864e5).run();
  return sessionCookie(t, SESSION_DAYS * 86400);
}
async function tooMany(env: Env, keys: string[]) {
  const since = Date.now() - 15 * 60000;
  for (const k of keys) {
    const r = await env.DB.prepare("SELECT COUNT(*) c FROM attempts WHERE key=? AND ts>?").bind(k, since).first();
    if (r.c >= 8) return true;
  }
  return false;
}
const failed = (env: Env, keys: string[]) => env.DB.batch(keys.map((k) => env.DB.prepare("INSERT INTO attempts VALUES(?,?)").bind(k, Date.now())));

const strongPw = (p: unknown) => typeof p === "string" && p.length >= 12 && p.length <= 200;
const validEmail = (e: unknown) => typeof e === "string" && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e) && e.length < 200;

async function createUser(env: Env, email: string, name: string, role: string, pw: string) {
  const salt = rand(16), id = crypto.randomUUID();
  await env.DB.prepare("INSERT INTO users(id,email,name,role,pw_hash,pw_salt,created) VALUES(?,?,?,?,?,?,?)")
    .bind(id, email.toLowerCase(), name.slice(0, 80), role, await hashPw(pw, salt), salt, Date.now()).run();
  return id;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    if (!path.startsWith("/api/")) return env.ASSETS.fetch(req);

    // CSRF: SameSite=Strict cookie + require JSON/custom header on state changes.
    if (req.method !== "GET" && req.method !== "HEAD" && req.headers.get("x-vault") !== "1") return err("bad request", 403);

    const ip = req.headers.get("cf-connecting-ip") || "unknown";
    try {
      // ---- public routes ----
      if (path === "/api/status" && req.method === "GET") {
        const n = await env.DB.prepare("SELECT COUNT(*) c FROM users").first();
        return json({ needsSetup: n.c === 0 });
      }
      if (path === "/api/setup" && req.method === "POST") {
        const b: any = await req.json();
        const n = await env.DB.prepare("SELECT COUNT(*) c FROM users").first();
        if (n.c > 0) return err("already set up", 403);
        if (await tooMany(env, ["setup:" + ip])) return err("too many attempts", 429);
        if (!env.SETUP_TOKEN || !safeEq(String(b.setupToken || ""), env.SETUP_TOKEN)) { await failed(env, ["setup:" + ip]); return err("wrong setup token", 403); }
        if (!validEmail(b.email) || !b.name || !strongPw(b.password)) return err("need valid email, name and password of 12+ characters");
        const id = await createUser(env, b.email, b.name, "admin", b.password);
        return json({ ok: true }, 200, { "set-cookie": await startSession(env, id) });
      }
      if (path === "/api/login" && req.method === "POST") {
        const b: any = await req.json();
        const email = String(b.email || "").toLowerCase();
        const keys = ["ip:" + ip, "em:" + email];
        if (await tooMany(env, keys)) return err("too many attempts, try again in 15 minutes", 429);
        const u = await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(email).first();
        // always hash, so timing doesn't reveal whether the account exists
        const h = await hashPw(String(b.password || ""), u ? u.pw_salt : "00".repeat(16));
        if (!u || !safeEq(h, u.pw_hash)) { await failed(env, keys); return err("wrong email or password", 401); }
        if (u.totp_enabled) {
          if (!b.code) return json({ needCode: true });
          if (!(await totpOk(u.totp_secret, b.code))) { await failed(env, keys); return err("wrong code", 401); }
        }
        await env.DB.prepare("DELETE FROM attempts WHERE key=?").bind("em:" + email).run();
        return json({ ok: true }, 200, { "set-cookie": await startSession(env, u.id) });
      }
      if (path === "/api/register" && req.method === "POST") {
        const b: any = await req.json();
        if (await tooMany(env, ["reg:" + ip])) return err("too many attempts", 429);
        const inv = await env.DB.prepare("SELECT * FROM invites WHERE token_hash=? AND expires>?").bind(await sha256(String(b.token || "")), Date.now()).first();
        if (!inv) { await failed(env, ["reg:" + ip]); return err("invite invalid or expired", 403); }
        if (!b.name || !strongPw(b.password)) return err("need name and password of 12+ characters");
        let id: string;
        try { id = await createUser(env, inv.email, b.name, inv.role, b.password); } catch { return err("account already exists", 409); }
        await env.DB.prepare("DELETE FROM invites WHERE token_hash=?").bind(inv.token_hash).run();
        return json({ ok: true }, 200, { "set-cookie": await startSession(env, id) });
      }

      // ---- everything below needs a login ----
      const me = await currentUser(req, env);
      if (!me) return err("not logged in", 401);

      if (path === "/api/me") return json({ user: me });
      if (path === "/api/logout" && req.method === "POST") {
        await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(cookie(req, "vault_session")!)).run();
        return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
      }
      if (path === "/api/password" && req.method === "POST") {
        const b: any = await req.json();
        const u = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(me.id).first();
        if (!safeEq(await hashPw(String(b.current || ""), u.pw_salt), u.pw_hash)) return err("current password is wrong", 403);
        if (!strongPw(b.next)) return err("new password needs 12+ characters");
        const salt = rand(16);
        await env.DB.batch([
          env.DB.prepare("UPDATE users SET pw_hash=?,pw_salt=? WHERE id=?").bind(await hashPw(b.next, salt), salt, me.id),
          env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(me.id), // log out everywhere
        ]);
        return json({ ok: true }, 200, { "set-cookie": await startSession(env, me.id) });
      }

      // two-factor setup
      if (path === "/api/totp/setup" && req.method === "POST") {
        const secret = b32encode(crypto.getRandomValues(new Uint8Array(20)));
        await env.DB.prepare("UPDATE users SET totp_pending=? WHERE id=?").bind(secret, me.id).run();
        return json({ secret, uri: `otpauth://totp/Family%20Vault:${encodeURIComponent(me.email)}?secret=${secret}&issuer=Family%20Vault` });
      }
      if (path === "/api/totp/enable" && req.method === "POST") {
        const b: any = await req.json();
        const u = await env.DB.prepare("SELECT totp_pending FROM users WHERE id=?").bind(me.id).first();
        if (!u.totp_pending || !(await totpOk(u.totp_pending, b.code))) return err("wrong code");
        await env.DB.prepare("UPDATE users SET totp_secret=totp_pending,totp_pending=NULL,totp_enabled=1 WHERE id=?").bind(me.id).run();
        return json({ ok: true });
      }

      // admin
      if (path.startsWith("/api/admin/")) {
        if (me.role !== "admin") return err("admins only", 403);
        if (path === "/api/admin/invite" && req.method === "POST") {
          const b: any = await req.json();
          if (!validEmail(b.email)) return err("invalid email");
          const t = rand(24);
          await env.DB.prepare("INSERT INTO invites VALUES(?,?,?,?)").bind(await sha256(t), b.email.toLowerCase(), b.role === "admin" ? "admin" : "member", Date.now() + 3 * 864e5).run();
          return json({ link: `${url.origin}/#invite=${t}` }); // valid 3 days, one use
        }
        if (path === "/api/admin/users" && req.method === "GET") {
          const r = await env.DB.prepare("SELECT id,email,name,role,totp_enabled FROM users ORDER BY created").all();
          return json({ users: r.results });
        }
        const m = path.match(/^\/api\/admin\/users\/([\w-]+)\/(reset2fa|remove)$/);
        if (m && req.method === "POST") {
          if (m[1] === me.id) return err("can't do that to yourself");
          if (m[2] === "reset2fa") await env.DB.prepare("UPDATE users SET totp_enabled=0,totp_secret=NULL WHERE id=?").bind(m[1]).run();
          else await env.DB.batch([
            env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(m[1]),
            env.DB.prepare("DELETE FROM users WHERE id=?").bind(m[1]),
          ]);
          return json({ ok: true });
        }
      }

      // files
      if (path === "/api/files" && req.method === "GET") {
        const r = await env.DB.prepare("SELECT f.id,f.name,f.type,f.size,f.created,f.owner_id,u.name owner FROM files f JOIN users u ON u.id=f.owner_id ORDER BY f.created DESC LIMIT 1000").all();
        return json({ files: r.results });
      }
      if (path === "/api/files" && req.method === "PUT") {
        const size = Number(req.headers.get("content-length") || 0);
        if (!size || size > MAX_UPLOAD) return err("file must be under 100 MB", 413);
        const name = (url.searchParams.get("name") || "file").replace(/[\x00-\x1f\\/]/g, "_").slice(0, 200);
        const type = (req.headers.get("content-type") || "application/octet-stream").split(";")[0];
        const id = crypto.randomUUID();
        await env.FILES.put(id, req.body, { httpMetadata: { contentType: type } });
        await env.DB.prepare("INSERT INTO files VALUES(?,?,?,?,?,?)").bind(id, name, type, size, me.id, Date.now()).run();
        return json({ ok: true, id });
      }
      const fm = path.match(/^\/api\/files\/([\w-]+)$/);
      if (fm) {
        const f = await env.DB.prepare("SELECT * FROM files WHERE id=?").bind(fm[1]).first();
        if (!f) return err("not found", 404);
        if (req.method === "GET") {
          const obj = await env.FILES.get(f.id);
          if (!obj) return err("not found", 404);
          const inline = INLINE_TYPES.includes(f.type);
          return new Response(obj.body, { headers: {
            "content-type": inline ? f.type : "application/octet-stream",
            "content-disposition": `${inline ? "inline" : "attachment"}; filename*=UTF-8''${encodeURIComponent(f.name)}`,
            "x-content-type-options": "nosniff", "content-security-policy": "sandbox", "cache-control": "private, max-age=3600" } });
        }
        if (req.method === "DELETE") {
          if (f.owner_id !== me.id && me.role !== "admin") return err("not yours", 403);
          await env.FILES.delete(f.id);
          await env.DB.prepare("DELETE FROM files WHERE id=?").bind(f.id).run();
          return json({ ok: true });
        }
      }
      return err("not found", 404);
    } catch (e: any) {
      return err("something went wrong", 500);
    }
  },
};
