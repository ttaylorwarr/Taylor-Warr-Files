const app = document.getElementById("app");
const $ = (t, a = {}, ...kids) => { const e = document.createElement(t); for (const [k, v] of Object.entries(a)) k.startsWith("on") ? e.addEventListener(k.slice(2), v) : e[k] = v; e.append(...kids.flat().filter(x => x != null)); return e; };
async function api(path, method = "GET", body, raw) {
  const r = await fetch("/api" + path, { method, headers: { "x-vault": "1", ...(raw ? raw.headers : body ? { "content-type": "application/json" } : {}) }, body: raw ? raw.body : body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({})); if (!r.ok) throw new Error(d.error || "error"); return d;
}
const msg = $("p", { className: "err" });
const field = (ph, type = "text", ac) => $("input", { placeholder: ph, type, autocomplete: ac || "off" });
const show = (...n) => { app.replaceChildren(...n); };
const fail = e => { msg.textContent = e.message; };

async function start() {
  const inv = location.hash.match(/invite=(\w+)/);
  try { await api("/me"); return home(); } catch {}
  const st = await api("/status");
  if (st.needsSetup) return setup();
  if (inv) return register(inv[1]);
  login();
}
function login() {
  const email = field("Email", "email", "username"), pw = field("Password", "password", "current-password"), code = field("6-digit code", "text", "one-time-code");
  code.style.display = "none";
  const go = async () => { try { const r = await api("/login", "POST", { email: email.value, password: pw.value, code: code.value });
    if (r.needCode) { code.style.display = ""; code.focus(); msg.textContent = "Enter your authenticator code."; } else home(); } catch (e) { fail(e); } };
  show($("div", { className: "card narrow" }, $("h2", {}, "Family Vault"), email, pw, code, $("button", { onclick: go }, "Log in"), msg));
}
function setup() {
  const t = field("Setup token"), n = field("Your name"), e = field("Email", "email"), p = field("Password (12+ characters)", "password", "new-password");
  show($("div", { className: "card narrow" }, $("h2", {}, "First-time setup"), $("p", { className: "muted" }, "Creates the admin account."), t, n, e, p,
    $("button", { onclick: async () => { try { await api("/setup", "POST", { setupToken: t.value, name: n.value, email: e.value, password: p.value }); home(); } catch (x) { fail(x); } } }, "Create admin"), msg));
}
function register(token) {
  const n = field("Your name"), p = field("Choose a password (12+ characters)", "password", "new-password");
  show($("div", { className: "card narrow" }, $("h2", {}, "Join Family Vault"), n, p,
    $("button", { onclick: async () => { try { await api("/register", "POST", { token, name: n.value, password: p.value }); location.hash = ""; home(); } catch (x) { fail(x); } } }, "Create account"), msg));
}
const fmt = b => b > 1e9 ? (b / 1e9).toFixed(1) + " GB" : b > 1e6 ? (b / 1e6).toFixed(1) + " MB" : Math.ceil(b / 1e3) + " KB";
async function home() {
  const { user: me } = await api("/me"); const { files } = await api("/files");
  const pick = $("input", { type: "file", multiple: true, style: "display:none" });
  const bar = $("p", { className: "muted" });
  pick.onchange = async () => { for (const f of pick.files) { bar.textContent = "Uploading " + f.name + "…";
    try { await api("/files?name=" + encodeURIComponent(f.name), "PUT", null, { headers: { "content-type": f.type || "application/octet-stream" }, body: f }); } catch (e) { bar.textContent = f.name + ": " + e.message; return; } } home(); };
  const items = files.map(f => $("div", { className: "item" },
    f.type.startsWith("image/") && f.type !== "image/svg+xml" ? $("a", { href: "/api/files/" + f.id, target: "_blank" }, $("img", { src: "/api/files/" + f.id, loading: "lazy", alt: f.name })) : $("a", { href: "/api/files/" + f.id, target: "_blank" }, $("div", { className: "ph" }, (f.name.split(".").pop() || "file").slice(0, 5).toUpperCase())),
    f.name, $("div", { className: "muted" }, fmt(f.size) + " · " + f.owner),
    (f.owner_id === me.id || me.role === "admin") ? $("button", { className: "del", onclick: async () => { if (confirm("Delete " + f.name + "?")) { await api("/files/" + f.id, "DELETE"); home(); } } }, "Delete") : null));
  show(
    $("header", {}, $("h2", {}, "Family Vault"), $("div", {}, $("span", { className: "muted" }, me.name + " "),
      $("button", { className: "sec", onclick: account }, "Account"), " ", $("button", { className: "sec", onclick: async () => { await api("/logout", "POST"); login(); } }, "Log out"))),
    $("div", { className: "card" }, $("button", { onclick: () => pick.click() }, "Upload photos & documents"), pick, bar),
    $("div", { className: "grid" }, items.length ? items : $("p", { className: "muted" }, "Nothing here yet.")));
}
async function account() {
  const { user: me } = await api("/me"); const out = $("div"); const m = $("p", { className: "err" });
  const cur = field("Current password", "password", "current-password"), nxt = field("New password (12+)", "password", "new-password");
  const card = [$("header", {}, $("h2", {}, "Account"), $("button", { className: "sec", onclick: home }, "Back")),
    $("div", { className: "card" }, $("h3", {}, "Change password"), cur, nxt, $("button", { onclick: async () => { try { await api("/password", "POST", { current: cur.value, next: nxt.value }); m.textContent = "Changed. Other devices were logged out."; } catch (e) { m.textContent = e.message; } } }, "Change"), m),
    $("div", { className: "card" }, $("h3", {}, "Two-step login: " + (me.totp_enabled ? "ON" : "OFF")), out,
      me.totp_enabled ? null : $("button", { onclick: async () => { const r = await api("/totp/setup", "POST"); const c = field("6-digit code");
        out.replaceChildren($("p", {}, "Add this key to an authenticator app (Google Authenticator, Authy, 1Password): "), $("code", {}, r.secret), $("p", { className: "muted" }, "Then type the code it shows:"), c,
          $("button", { onclick: async () => { try { await api("/totp/enable", "POST", { code: c.value }); account(); } catch (e) { alert(e.message); } } }, "Turn on")); } }, "Set up 2-step login"))];
  if (me.role === "admin") {
    const { users } = await api("/admin/users"); const em = field("Family member's email", "email"); const link = $("p", { className: "muted" });
    card.push($("div", { className: "card" }, $("h3", {}, "Invite someone"), em, $("button", { onclick: async () => { try { const r = await api("/admin/invite", "POST", { email: em.value }); link.textContent = "Send them this link (works once, 3 days): " + r.link; } catch (e) { link.textContent = e.message; } } }, "Create invite link"), link,
      $("h3", {}, "Members"), ...users.map(u => $("p", {}, `${u.name} (${u.email}) ${u.role} · 2FA ${u.totp_enabled ? "on" : "off"} `,
        u.id === me.id ? null : [$("button", { className: "sec", onclick: async () => { await api(`/admin/users/${u.id}/reset2fa`, "POST"); account(); } }, "Reset 2FA"), " ",
          $("button", { className: "del", onclick: async () => { if (confirm("Remove " + u.name + "?")) { await api(`/admin/users/${u.id}/remove`, "POST"); account(); } } }, "Remove")]))));
  }
  show(...card);
}
start();
