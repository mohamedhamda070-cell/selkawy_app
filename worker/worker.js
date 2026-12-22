// selkawy-api worker — نسخة مرجعية من الكود المنشور على Cloudflare
// سُحبت من لوحة Cloudflare بتاريخ 2026-12-22 (إصدار 6c318922).
// لا تُنشر من هنا: النشر بيتم من لوحة Cloudflare نفسها.
var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// worker.js
var JSON_H = { "content-type": "application/json; charset=utf-8" };
var json = /* @__PURE__ */ __name((o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: JSON_H }), "json");
var bad = /* @__PURE__ */ __name((m, s = 400) => json({ error: m }, s), "bad");
var LIMITS = { post: 20, comment: 60, like: 300, follow: 100, report: 20, media: 60 };
var REACTIONS = ["like", "laugh", "heart", "deep"];
var MAX_IMG = 300 * 1024;
var MAX_IMAGES = 7;
var now = /* @__PURE__ */ __name(() => Date.now(), "now");
var id = /* @__PURE__ */ __name((p) => p + "-" + crypto.randomUUID().replace(/-/g, "").slice(0, 20), "id");
function b64e(u8) {
  let s = "";
  for (const b of u8) s += String.fromCharCode(b);
  return btoa(s);
}
__name(b64e, "b64e");
function b64d(s) {
  const bin = atob(s);
  const u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return u8;
}
__name(b64d, "b64d");
async function hashPassword(password, saltB64) {
  const enc = new TextEncoder();
  const salt = saltB64 ? b64d(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 1e5, hash: "SHA-256" }, key, 256);
  return { hash: b64e(new Uint8Array(bits)), salt: b64e(salt) };
}
__name(hashPassword, "hashPassword");
async function sign(env, payload) {
  const body = b64e(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
  return body + "." + b64e(new Uint8Array(sig)).replace(/=+$/, "");
}
__name(sign, "sign");
async function verify(env, token) {
  if (!token || token.indexOf(".") < 0) return null;
  const parts = token.split(".");
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("HMAC", key, b64d(parts[1]), new TextEncoder().encode(parts[0]));
  if (!ok) return null;
  try {
    const p = JSON.parse(new TextDecoder().decode(b64d(parts[0])));
    return p.exp && p.exp < now() ? null : p;
  } catch (e) {
    return null;
  }
}
__name(verify, "verify");
function clean(s, max) {
  return typeof s === "string" ? s.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max) : "";
}
__name(clean, "clean");
function safeUrl(u) {
  return typeof u === "string" && /^https:\/\//i.test(u) ? u.slice(0, 500) : null;
}
__name(safeUrl, "safeUrl");
async function rateLimit(env, userId, kind) {
  const bucket = Math.floor(now() / 36e5);
  const key = kind + ":" + userId + ":" + bucket;
  await env.DB.prepare("INSERT INTO rate_limits(key,n) VALUES(?,1) ON CONFLICT(key) DO UPDATE SET n = n + 1").bind(key).run();
  const row = await env.DB.prepare("SELECT n FROM rate_limits WHERE key=?").bind(key).first();
  return (row ? row.n : 1) <= (LIMITS[kind] || 60);
}
__name(rateLimit, "rateLimit");
async function auth(req, env) {
  const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const p = await verify(env, token);
  if (!p) return null;
  const u = await env.DB.prepare("SELECT id,handle,display_name,photo_url,badge,verified,banned,is_admin FROM users WHERE id=?").bind(p.sub).first();
  return !u || u.banned ? null : u;
}
__name(auth, "auth");
var publicUser = /* @__PURE__ */ __name((u) => ({ id: u.id, handle: u.handle, display_name: u.display_name, photo_url: u.photo_url, badge: u.badge, verified: !!u.verified, is_admin: !!u.is_admin }), "publicUser");
var routes = [];
var on = /* @__PURE__ */ __name((method, path, fn) => routes.push({ method, path, fn }), "on");
on("POST", "/auth/register", async (req, env) => {
  const b = await req.json().catch(() => ({}));
  const handle = clean(b.handle, 24).toLowerCase().replace(/[^a-z0-9_]/g, "");
  const name = clean(b.display_name, 40);
  const photo = safeUrl(b.photo_url);
  if (handle.length < 3) return bad("\u0627\u0633\u0645 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 \u0644\u0627\u0632\u0645 3 \u062D\u0631\u0648\u0641 \u0639\u0644\u0649 \u0627\u0644\u0623\u0642\u0644");
  if (!name) return bad("\u0627\u0644\u0627\u0633\u0645 \u0645\u0637\u0644\u0648\u0628");
  if (!photo) return bad("\u0627\u0644\u0635\u0648\u0631\u0629 \u0627\u0644\u0634\u062E\u0635\u064A\u0629 \u0645\u0637\u0644\u0648\u0628\u0629");
  if (!b.password || String(b.password).length < 8) return bad("\u0643\u0644\u0645\u0629 \u0627\u0644\u0633\u0631 \u0644\u0627\u0632\u0645 8 \u062D\u0631\u0648\u0641 \u0639\u0644\u0649 \u0627\u0644\u0623\u0642\u0644");
  const dup = await env.DB.prepare("SELECT id FROM users WHERE handle=?").bind(handle).first();
  if (dup) return bad("\u0627\u0633\u0645 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 \u0645\u062D\u062C\u0648\u0632");
  const { hash, salt } = await hashPassword(String(b.password));
  const uid = id("u");
  await env.DB.prepare("INSERT INTO users(id,handle,display_name,photo_url,provider,created_at,badge,verified,banned,pass_hash,pass_salt) VALUES(?,?,?,?,?,?,NULL,0,0,?,?)").bind(uid, handle, name, photo, "password", now(), hash, salt).run();
  const token = await sign(env, { sub: uid, exp: now() + 2592e6 });
  return json({ token, user: { id: uid, handle, display_name: name, photo_url: photo, badge: null, verified: false } });
});
var GOOGLE_CLIENT_ID = "458437238787-d02hn2coeuamvh1gd1kgkcvjhj7gf13c.apps.googleusercontent.com";
function b64urlToBytes(str) {
  const s = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = s + "=".repeat((4 - s.length % 4) % 4);
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
__name(b64urlToBytes, "b64urlToBytes");
async function googleKeys(env) {
  try {
    const cached = await env.MEDIA.get("google:jwks", "json");
    if (cached && cached.exp > Date.now() && Array.isArray(cached.keys)) return cached.keys;
  } catch (e) {
  }
  const r = await fetch("https://www.googleapis.com/oauth2/v3/certs");
  const j = await r.json();
  const keys = j.keys || [];
  try {
    await env.MEDIA.put("google:jwks", JSON.stringify({ exp: Date.now() + 3600 * 1e3, keys }), { expirationTtl: 3600 });
  } catch (e) {
  }
  return keys;
}
__name(googleKeys, "googleKeys");
async function verifyGoogleIdToken(env, idToken) {
  const parts = String(idToken || "").split(".");
  if (parts.length !== 3) return null;
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1])));
  } catch (e) {
    return null;
  }
  if (payload.aud !== GOOGLE_CLIENT_ID) return null;
  if (payload.iss !== "https://accounts.google.com" && payload.iss !== "accounts.google.com") return null;
  if (!payload.exp || payload.exp * 1e3 < Date.now()) return null;
  const keys = await googleKeys(env);
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) return null;
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const sig = b64urlToBytes(parts[2]);
  const data = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const ok = await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, sig, data);
  return ok ? payload : null;
}
__name(verifyGoogleIdToken, "verifyGoogleIdToken");
on("POST", "/auth/google", async (req, env) => {
  const b = await req.json().catch(() => ({}));
  const payload = await verifyGoogleIdToken(env, b.credential);
  if (!payload) return bad("\u062A\u0633\u062C\u064A\u0644 \u0627\u0644\u062F\u062E\u0648\u0644 \u0628\u062C\u0648\u062C\u0644 \u0645\u0634 \u0635\u0627\u0644\u062D", 401);
  if (!payload.email_verified) return bad("\u0625\u064A\u0645\u064A\u0644 \u062C\u0648\u062C\u0644 \u0645\u0634 \u0645\u062A\u0623\u0643\u062F", 401);
  const sub = String(payload.sub || "");
  let u = await env.DB.prepare("SELECT * FROM users WHERE google_sub=?").bind(sub).first();
  if (!u) {
    u = await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(String(payload.email || "").toLowerCase()).first();
    if (u) await env.DB.prepare("UPDATE users SET google_sub=? WHERE id=?").bind(sub, u.id).run();
  }
  if (!u) {
    const base = String(payload.email || "user").split("@")[0].replace(/[^a-z0-9_]/gi, "").toLowerCase().slice(0, 16) || "user";
    let handle = base;
    for (let i = 0; i < 40; i++) {
      const taken = await env.DB.prepare("SELECT id FROM users WHERE handle=?").bind(handle).first();
      if (!taken) break;
      handle = base.slice(0, 12) + Math.floor(Math.random() * 9e3 + 1e3);
    }
    const uid = id("u");
    await env.DB.prepare("INSERT INTO users(id,handle,display_name,photo_url,badge,verified,banned,created_at,email,google_sub) VALUES(?,?,?,?,?,?,?,?,?,?)").bind(uid, handle, clean(payload.name, 60) || handle, safeUrl(payload.picture), null, 0, 0, now(), String(payload.email || "").toLowerCase(), sub).run();
    u = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(uid).first();
  }
  if (u.banned) return bad("\u0627\u0644\u062D\u0633\u0627\u0628 \u0645\u0648\u0642\u0648\u0641", 403);
  return json({ token: await sign(env, { sub: u.id, exp: now() + 2592e6 }), user: publicUser(u), is_new: !u.pass_hash });
});
on("POST", "/auth/login", async (req, env) => {
  const b = await req.json().catch(() => ({}));
  const handle = clean(b.handle, 24).toLowerCase();
  const u = await env.DB.prepare("SELECT * FROM users WHERE handle=?").bind(handle).first();
  if (!u || !u.pass_hash) return bad("\u0628\u064A\u0627\u0646\u0627\u062A \u0627\u0644\u062F\u062E\u0648\u0644 \u063A\u0644\u0637", 401);
  const r = await hashPassword(String(b.password || ""), u.pass_salt);
  if (r.hash !== u.pass_hash) return bad("\u0628\u064A\u0627\u0646\u0627\u062A \u0627\u0644\u062F\u062E\u0648\u0644 \u063A\u0644\u0637", 401);
  if (u.banned) return bad("\u0627\u0644\u062D\u0633\u0627\u0628 \u0645\u0648\u0642\u0648\u0641", 403);
  return json({ token: await sign(env, { sub: u.id, exp: now() + 2592e6 }), user: publicUser(u) });
});
async function reactionState(env, postId, userId) {
  const rows = await env.DB.prepare("SELECT kind, COUNT(*) AS n FROM reactions WHERE post_id=? GROUP BY kind").bind(postId).all();
  const counts = { like: 0, laugh: 0, heart: 0, deep: 0 };
  let total = 0;
  (rows.results || []).forEach(function(r) {
    counts[r.kind] = r.n;
    total += r.n;
  });
  let mine = null;
  if (userId) {
    const m = await env.DB.prepare("SELECT kind FROM reactions WHERE post_id=? AND user_id=?").bind(postId, userId).first();
    mine = m ? m.kind : null;
  }
  return { counts, total, mine };
}
__name(reactionState, "reactionState");
on("POST", "/media", async (req, env, me) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  if (!await rateLimit(env, me.id, "media")) return bad("\u0628\u062A\u0631\u0641\u0639 \u0643\u062A\u064A\u0631\u060C \u0627\u0633\u062A\u0646\u0649 \u0634\u0648\u064A\u0629", 429);
  const b = await req.json().catch(() => ({}));
  const mime = String(b.type || "");
  if (["image/jpeg", "image/png", "image/webp"].indexOf(mime) < 0) return bad("\u0646\u0648\u0639 \u0627\u0644\u0635\u0648\u0631\u0629 \u063A\u064A\u0631 \u0645\u0633\u0645\u0648\u062D (jpeg \u0623\u0648 png \u0623\u0648 webp)");
  const bin = b64d(String(b.data || ""));
  if (!bin.length) return bad("\u0627\u0644\u0635\u0648\u0631\u0629 \u0641\u0627\u0636\u064A\u0629");
  if (bin.length > MAX_IMG) return bad("\u0627\u0644\u0635\u0648\u0631\u0629 \u0623\u0643\u0628\u0631 \u0645\u0646 300 \u0643\u064A\u0644\u0648");
  const okJpeg = bin[0] === 255 && bin[1] === 216;
  const okPng = bin[0] === 137 && bin[1] === 80;
  const okWebp = bin[8] === 87 && bin[9] === 69 && bin[10] === 66 && bin[11] === 80;
  if (!(mime === "image/jpeg" && okJpeg || mime === "image/png" && okPng || mime === "image/webp" && okWebp)) return bad("\u0627\u0644\u0645\u0644\u0641 \u0645\u0634 \u0635\u0648\u0631\u0629 \u0633\u0644\u064A\u0645\u0629");
  const key = "img-" + crypto.randomUUID().replace(/-/g, "").slice(0, 24);
  await env.MEDIA.put(key, bin, { metadata: { mime, by: me.id, at: now() } });
  await env.DB.prepare("INSERT INTO media(key,user_id,mime,bytes,created_at) VALUES(?,?,?,?,?)").bind(key, me.id, mime, bin.length, now()).run();
  return json({ key, url: "/img/" + key });
});
on("GET", "/img/:key", async (req, env, me, p) => {
  const v = await env.MEDIA.getWithMetadata(p.key, "arrayBuffer");
  if (!v || !v.value) return new Response("not found", { status: 404 });
  return new Response(v.value, { headers: { "content-type": v.metadata && v.metadata.mime || "image/jpeg", "cache-control": "public, max-age=31536000, immutable", "access-control-allow-origin": "*" } });
});
on("GET", "/stats", async (req, env) => {
  const row = await env.DB.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(bytes),0) AS b FROM media").first();
  return json({ images: row.n, bytes: row.b, limit_bytes: 1073741824, used_pct: Math.round(row.b / 1073741824 * 1e3) / 10 });
});
on("GET", "/me", async (req, env, me) => me ? json({ user: publicUser(me) }) : bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401));
on("GET", "/feed", async (req, env, me) => {
  const url = new URL(req.url);
  const limit = Math.min(parseInt(url.searchParams.get("limit") || "20", 10), 50);
  const rows = await env.DB.prepare(`SELECT p.id,p.body,p.image_url,p.created_at,u.id AS uid,u.display_name,u.handle,u.photo_url,u.badge,u.verified,
      (SELECT COUNT(*) FROM reactions r WHERE r.post_id=p.id) AS likes,
      (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id AND c.deleted=0) AS comments,
      (SELECT COUNT(*) FROM shares s WHERE s.post_id=p.id) AS shares,
      (? IS NOT NULL AND EXISTS(SELECT 1 FROM reactions r2 WHERE r2.post_id=p.id AND r2.user_id=?)) AS liked,
      (SELECT r3.kind FROM reactions r3 WHERE r3.post_id=p.id AND r3.user_id=?) AS mine
    FROM posts p JOIN users u ON u.id=p.user_id WHERE p.deleted=0 AND u.banned=0 ORDER BY p.created_at DESC LIMIT ?`).bind(me ? me.id : null, me ? me.id : null, me ? me.id : null, limit).all();
  const posts = rows.results || [];
  if (posts.length) {
    const ids = posts.map(function(p) {
      return p.id;
    });
    const imgs = await env.DB.prepare("SELECT post_id,key,position FROM post_images WHERE post_id IN (" + ids.map(function() {
      return "?";
    }).join(",") + ") ORDER BY position").bind(...ids).all();
    const byPost = {};
    (imgs.results || []).forEach(function(r) {
      (byPost[r.post_id] = byPost[r.post_id] || []).push(r.key);
    });
    posts.forEach(function(p) {
      p.images = byPost[p.id] || [];
    });
  }
  return json({ posts });
});
on("POST", "/posts", async (req, env, me) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  if (!await rateLimit(env, me.id, "post")) return bad("\u0628\u062A\u0628\u0639\u062A \u0643\u062A\u064A\u0631\u060C \u0627\u0633\u062A\u0646\u0649 \u0634\u0648\u064A\u0629", 429);
  const b = await req.json().catch(() => ({}));
  const body = clean(b.body, 2e3), image = safeUrl(b.image_url);
  const keys = Array.isArray(b.images) ? b.images.filter(function(k) {
    return typeof k === "string" && /^img-[a-z0-9]{10,40}$/.test(k);
  }).slice(0, MAX_IMAGES) : [];
  if (!body && !image && !keys.length) return bad("\u0627\u0644\u0645\u0646\u0634\u0648\u0631 \u0641\u0627\u0636\u064A");
  if (keys.length) {
    const own = await env.DB.prepare("SELECT COUNT(*) AS n FROM media WHERE key IN (" + keys.map(function() {
      return "?";
    }).join(",") + ") AND user_id=?").bind(...keys, me.id).first();
    if (!own || own.n !== keys.length) return bad("\u0641\u064A \u0635\u0648\u0631\u0629 \u0645\u0634 \u0628\u062A\u0627\u0639\u062A\u0643");
  }
  const pid = id("p");
  await env.DB.prepare("INSERT INTO posts(id,user_id,body,image_url,created_at,deleted) VALUES(?,?,?,?,?,0)").bind(pid, me.id, body, image, now()).run();
  for (let i = 0; i < keys.length; i++) {
    await env.DB.prepare("INSERT INTO post_images(post_id,position,key) VALUES(?,?,?)").bind(pid, i, keys[i]).run();
  }
  return json({ id: pid, images: keys.length });
});
on("POST", "/posts/:id/react", async (req, env, me, p) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  if (!await rateLimit(env, me.id, "like")) return bad("\u0628\u062A\u0628\u0639\u062A \u0643\u062A\u064A\u0631\u060C \u0627\u0633\u062A\u0646\u0649 \u0634\u0648\u064A\u0629", 429);
  const b = await req.json().catch(() => ({}));
  const kind = REACTIONS.indexOf(b.kind) >= 0 ? b.kind : "like";
  const cur = await env.DB.prepare("SELECT kind FROM reactions WHERE post_id=? AND user_id=?").bind(p.id, me.id).first();
  if (cur && cur.kind === kind) await env.DB.prepare("DELETE FROM reactions WHERE post_id=? AND user_id=?").bind(p.id, me.id).run();
  else await env.DB.prepare("INSERT INTO reactions(post_id,user_id,kind,created_at) VALUES(?,?,?,?) ON CONFLICT(post_id,user_id) DO UPDATE SET kind=excluded.kind").bind(p.id, me.id, kind, now()).run();
  const st = await reactionState(env, p.id, me.id);
  return json({ liked: !!st.mine, likes: st.total, reactions: st.counts, mine: st.mine });
});
on("POST", "/posts/:id/like", async (req, env, me, p) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  if (!await rateLimit(env, me.id, "like")) return bad("\u0628\u062A\u0628\u0639\u062A \u0643\u062A\u064A\u0631\u060C \u0627\u0633\u062A\u0646\u0649 \u0634\u0648\u064A\u0629", 429);
  const cur = await env.DB.prepare("SELECT kind FROM reactions WHERE post_id=? AND user_id=?").bind(p.id, me.id).first();
  if (cur) await env.DB.prepare("DELETE FROM reactions WHERE post_id=? AND user_id=?").bind(p.id, me.id).run();
  else await env.DB.prepare("INSERT INTO reactions(post_id,user_id,kind,created_at) VALUES(?,?,?,?)").bind(p.id, me.id, "like", now()).run();
  const st = await reactionState(env, p.id, me.id);
  return json({ liked: !!st.mine, likes: st.total, reactions: st.counts, mine: st.mine });
});
on("GET", "/posts/:id", async (req, env, me, p) => {
  const post = await env.DB.prepare("SELECT p.id,p.body,p.image_url,p.created_at,u.id AS uid,u.display_name,u.handle,u.photo_url,u.badge,u.verified FROM posts p JOIN users u ON u.id=p.user_id WHERE p.id=? AND p.deleted=0").bind(p.id).first();
  if (!post) return bad("\u0627\u0644\u0645\u0646\u0634\u0648\u0631 \u0645\u0634 \u0645\u0648\u062C\u0648\u062F", 404);
  const imgs = await env.DB.prepare("SELECT key,position FROM post_images WHERE post_id=? ORDER BY position").bind(p.id).all();
  const st = await reactionState(env, p.id, me ? me.id : null);
  const cs = await env.DB.prepare("SELECT COUNT(*) AS n FROM comments WHERE post_id=? AND deleted=0").bind(p.id).first();
  const sh = await env.DB.prepare("SELECT COUNT(*) AS n FROM shares WHERE post_id=?").bind(p.id).first();
  post.images = (imgs.results || []).map(function(r) {
    return r.key;
  });
  post.reactions = st.counts;
  post.total_reactions = st.total;
  post.mine = st.mine;
  post.comments = cs.n;
  post.shares = sh.n;
  return json({ post });
});
on("POST", "/posts/:id/comments", async (req, env, me, p) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  if (!await rateLimit(env, me.id, "comment")) return bad("\u0628\u062A\u0628\u0639\u062A \u0643\u062A\u064A\u0631\u060C \u0627\u0633\u062A\u0646\u0649 \u0634\u0648\u064A\u0629", 429);
  const b = await req.json().catch(() => ({}));
  const body = clean(b.body, 500);
  if (!body) return bad("\u0627\u0644\u062A\u0639\u0644\u064A\u0642 \u0641\u0627\u0636\u064A");
  const cid = id("c");
  await env.DB.prepare("INSERT INTO comments(id,post_id,user_id,body,created_at,deleted) VALUES(?,?,?,?,?,0)").bind(cid, p.id, me.id, body, now()).run();
  return json({ id: cid });
});
on("GET", "/posts/:id/comments", async (req, env, me, p) => {
  const rows = await env.DB.prepare(`SELECT c.id,c.body,c.created_at,u.display_name,u.handle,u.photo_url,u.badge FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? AND c.deleted=0 ORDER BY c.created_at ASC LIMIT 100`).bind(p.id).all();
  return json({ comments: rows.results || [] });
});
on("POST", "/posts/:id/share", async (req, env, me, p) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  await env.DB.prepare("INSERT INTO shares(post_id,user_id,created_at) VALUES(?,?,?)").bind(p.id, me.id, now()).run();
  const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM shares WHERE post_id=?").bind(p.id).first();
  return json({ shares: c.n });
});
on("POST", "/users/:id/follow", async (req, env, me, p) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  if (me.id === p.id) return bad("\u0645\u0634 \u0645\u0645\u0643\u0646 \u062A\u062A\u0627\u0628\u0639 \u0646\u0641\u0633\u0643");
  if (!await rateLimit(env, me.id, "follow")) return bad("\u0628\u062A\u0628\u0639\u062A \u0643\u062A\u064A\u0631\u060C \u0627\u0633\u062A\u0646\u0649 \u0634\u0648\u064A\u0629", 429);
  const exists = await env.DB.prepare("SELECT 1 FROM follows WHERE follower=? AND following=?").bind(me.id, p.id).first();
  if (exists) await env.DB.prepare("DELETE FROM follows WHERE follower=? AND following=?").bind(me.id, p.id).run();
  else await env.DB.prepare("INSERT INTO follows(follower,following,created_at) VALUES(?,?,?)").bind(me.id, p.id, now()).run();
  return json({ following: !exists });
});
on("GET", "/suggestions", async (req, env, me) => {
  const rows = await env.DB.prepare(`SELECT id,display_name,handle,photo_url,badge,verified FROM users WHERE id != COALESCE(?,'') AND banned=0 AND id NOT IN (SELECT following FROM follows WHERE follower=COALESCE(?,'')) ORDER BY created_at DESC LIMIT 10`).bind(me ? me.id : null, me ? me.id : null).all();
  return json({ users: rows.results || [] });
});
on("POST", "/verify/request", async (req, env, me) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  const b = await req.json().catch(() => ({}));
  const kind = ["org", "public", "reciter", "other"].indexOf(b.kind) >= 0 ? b.kind : "other";
  const link = safeUrl(b.link);
  if (!link) return bad("\u0645\u062D\u062A\u0627\u062C \u0644\u064A\u0646\u0643 \u064A\u062B\u0628\u062A \u0637\u0644\u0628\u0643 (https)");
  const open = await env.DB.prepare("SELECT id FROM verify_requests WHERE user_id=? AND status='pending'").bind(me.id).first();
  if (open) return bad("\u0639\u0646\u062F\u0643 \u0637\u0644\u0628 \u0642\u064A\u062F \u0627\u0644\u0645\u0631\u0627\u062C\u0639\u0629 \u0628\u0627\u0644\u0641\u0639\u0644");
  await env.DB.prepare("INSERT INTO verify_requests(id,user_id,kind,link,note,status,created_at) VALUES(?,?,?,?,?,?,?)").bind(id("v"), me.id, kind, link, clean(b.note, 300), "pending", now()).run();
  return json({ ok: true, status: "pending" });
});
on("GET", "/verify/me", async (req, env, me) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  const r = await env.DB.prepare("SELECT status,reason,created_at,decided_at FROM verify_requests WHERE user_id=? ORDER BY created_at DESC LIMIT 1").bind(me.id).first();
  return json({ request: r || null, verified: !!me.verified });
});
on("GET", "/admin/verify", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const rows = await env.DB.prepare("SELECT v.id,v.kind,v.link,v.note,v.created_at,u.id AS uid,u.display_name,u.handle,u.photo_url,u.verified FROM verify_requests v JOIN users u ON u.id=v.user_id WHERE v.status='pending' ORDER BY v.created_at ASC LIMIT 100").all();
  return json({ requests: rows.results || [] });
});
on("POST", "/admin/verify/:id", async (req, env, me, p) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  const action = b.action === "approve" ? "approve" : "reject";
  const v = await env.DB.prepare("SELECT id,user_id FROM verify_requests WHERE id=? AND status=?").bind(p.id, "pending").first();
  if (!v) return bad("\u0627\u0644\u0637\u0644\u0628 \u0645\u0634 \u0645\u0648\u062C\u0648\u062F \u0623\u0648 \u0627\u062A\u062D\u0633\u0645", 404);
  if (action === "approve") {
    await env.DB.prepare("UPDATE verify_requests SET status='approved',decided_at=?,decided_by=? WHERE id=?").bind(now(), me.id, p.id).run();
    await env.DB.prepare("UPDATE users SET verified=1 WHERE id=?").bind(v.user_id).run();
    return json({ ok: true, status: "approved" });
  }
  await env.DB.prepare("UPDATE verify_requests SET status='rejected',reason=?,decided_at=?,decided_by=? WHERE id=?").bind(clean(b.reason, 300), now(), me.id, p.id).run();
  return json({ ok: true, status: "rejected" });
});
on("POST", "/reports", async (req, env, me) => {
  if (!me) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u0633\u062C\u064A\u0644 \u062F\u062E\u0648\u0644", 401);
  if (!await rateLimit(env, me.id, "report")) return bad("\u0628\u062A\u0628\u0639\u062A \u0643\u062A\u064A\u0631\u060C \u0627\u0633\u062A\u0646\u0649 \u0634\u0648\u064A\u0629", 429);
  const b = await req.json().catch(() => ({}));
  const type = b.target_type === "user" || b.target_type === "comment" ? b.target_type : "post";
  const target = clean(b.target_id, 60);
  if (!target) return bad("\u0645\u062D\u062A\u0627\u062C \u062A\u062D\u062F\u064A\u062F \u0627\u0644\u062D\u0627\u062C\u0629 \u0627\u0644\u0644\u064A \u0647\u062A\u0628\u0644\u0651\u063A \u0639\u0646\u0647\u0627");
  await env.DB.prepare("INSERT INTO reports(id,target_type,target_id,reporter,reason,status,created_at) VALUES(?,?,?,?,?,?,?)").bind(id("r"), type, target, me.id, clean(b.reason, 300), "open", now()).run();
  return json({ ok: true });
});
on("GET", "/announcements", async (req, env, me) => {
  const rows = await env.DB.prepare("SELECT id,title,body,kind,created_at FROM announcements WHERE active=1 ORDER BY created_at DESC LIMIT 50").all();
  return json({ announcements: rows.results || [] });
});
on("GET", "/radio", async (req, env) => {
  const rows = await env.DB.prepare("SELECT id,name,stream_url,city,locked,sort FROM radio ORDER BY sort").all();
  return json({ stations: rows.results || [] });
});
on("POST", "/admin/badge", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  const target = clean(b.user_id, 60);
  const badge = clean(b.badge, 40);
  if (!target) return bad("\u0645\u062D\u062A\u0627\u062C \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645");
  const u = await env.DB.prepare("SELECT id FROM users WHERE id=?").bind(target).first();
  if (!u) return bad("\u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 \u0645\u0634 \u0645\u0648\u062C\u0648\u062F", 404);
  await env.DB.prepare("UPDATE users SET badge=?, badge_granted_by=? WHERE id=?").bind(badge || null, me.id, target).run();
  return json({ ok: true, user_id: target, badge: badge || null });
});
on("POST", "/admin/announce", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  const title = clean(b.title, 120), body = clean(b.body, 2e3);
  if (!title) return bad("\u0627\u0644\u0639\u0646\u0648\u0627\u0646 \u0645\u0637\u0644\u0648\u0628");
  const kind = b.kind === "contest" ? "contest" : "notice";
  const aid = id("a");
  await env.DB.prepare("INSERT INTO announcements(id,title,body,kind,active,created_at,created_by) VALUES(?,?,?,?,1,?,?)").bind(aid, title, body, kind, now(), me.id).run();
  return json({ id: aid });
});
on("GET", "/admin/users", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const url = new URL(req.url);
  const q = clean(url.searchParams.get("q") || "", 40);
  const rows = await env.DB.prepare("SELECT id,handle,display_name,photo_url,badge,verified,banned,created_at FROM users WHERE handle LIKE ? OR display_name LIKE ? ORDER BY created_at DESC LIMIT 50").bind("%" + q + "%", "%" + q + "%").all();
  return json({ users: rows.results || [] });
});
on("POST", "/admin/user/:id", async (req, env, me, p) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  if (typeof b.banned === "boolean") await env.DB.prepare("UPDATE users SET banned=? WHERE id=?").bind(b.banned ? 1 : 0, p.id).run();
  if (typeof b.verified === "boolean") await env.DB.prepare("UPDATE users SET verified=? WHERE id=?").bind(b.verified ? 1 : 0, p.id).run();
  return json({ ok: true });
});
on("GET", "/admin/content", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const [ser, ep, ban, ann] = await Promise.all([
    env.DB.prepare("SELECT s.id,s.title,s.narrator,s.locked,s.sort,s.image_url,(SELECT COUNT(*) FROM episodes e WHERE e.series_id=s.id) AS eps FROM series s ORDER BY s.sort").all(),
    env.DB.prepare("SELECT id,series_id,title,audio_url,duration_sec,published_at FROM episodes ORDER BY published_at DESC LIMIT 300").all(),
    env.DB.prepare("SELECT id,title,image_url,link_url,kind,active,sort FROM banners ORDER BY sort").all(),
    env.DB.prepare("SELECT id,title,body,kind,active,created_at FROM announcements ORDER BY created_at DESC LIMIT 60").all()
  ]);
  return json({ series: ser.results || [], episodes: ep.results || [], banners: ban.results || [], announcements: ann.results || [] });
});
on("POST", "/admin/series", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  const title = clean(b.title, 120);
  if (!title) return bad("\u0627\u0633\u0645 \u0627\u0644\u0633\u0644\u0633\u0644\u0629 \u0645\u0637\u0644\u0648\u0628");
  const sid = id("s");
  await env.DB.prepare("INSERT INTO series(id,title,narrator,locked,sort,image_url) VALUES(?,?,?,?,?,?)").bind(sid, title, clean(b.narrator, 120), b.locked ? 1 : 0, Number(b.sort) || 0, safeUrl(b.image_url)).run();
  return json({ id: sid });
});
on("POST", "/admin/series/:id", async (req, env, me, p) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  const s = await env.DB.prepare("SELECT id FROM series WHERE id=?").bind(p.id).first();
  if (!s) return bad("\u0627\u0644\u0633\u0644\u0633\u0644\u0629 \u0645\u0634 \u0645\u0648\u062C\u0648\u062F\u0629", 404);
  if (typeof b.locked === "boolean") await env.DB.prepare("UPDATE series SET locked=? WHERE id=?").bind(b.locked ? 1 : 0, p.id).run();
  if (b.title) await env.DB.prepare("UPDATE series SET title=? WHERE id=?").bind(clean(b.title, 120), p.id).run();
  if (b.narrator !== void 0) await env.DB.prepare("UPDATE series SET narrator=? WHERE id=?").bind(clean(b.narrator, 120), p.id).run();
  if (b.image_url !== void 0) await env.DB.prepare("UPDATE series SET image_url=? WHERE id=?").bind(safeUrl(b.image_url), p.id).run();
  return json({ ok: true });
});
on("POST", "/admin/episode", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  const title = clean(b.title, 160), audio = safeUrl(b.audio_url);
  const ser = await env.DB.prepare("SELECT id FROM series WHERE id=?").bind(clean(b.series_id, 60)).first();
  if (!ser) return bad("\u0627\u062E\u062A\u0627\u0631 \u0627\u0644\u0633\u0644\u0633\u0644\u0629");
  if (!title) return bad("\u0639\u0646\u0648\u0627\u0646 \u0627\u0644\u062D\u0644\u0642\u0629 \u0645\u0637\u0644\u0648\u0628");
  const eid = id("e");
  await env.DB.prepare("INSERT INTO episodes(id,series_id,title,audio_url,duration_sec,published_at) VALUES(?,?,?,?,?,?)").bind(eid, ser.id, title, audio || null, Number(b.duration_sec) || null, now()).run();
  return json({ id: eid });
});
on("POST", "/admin/banner", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  const bid = id("b");
  await env.DB.prepare("INSERT INTO banners(id,title,image_url,link_url,kind,active,sort) VALUES(?,?,?,?,?,1,?)").bind(bid, clean(b.title, 120), safeUrl(b.image_url), safeUrl(b.link_url), clean(b.kind, 20) || "news", Number(b.sort) || 0).run();
  return json({ id: bid });
});
on("POST", "/admin/announce/:id", async (req, env, me, p) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  if (typeof b.active === "boolean") await env.DB.prepare("UPDATE announcements SET active=? WHERE id=?").bind(b.active ? 1 : 0, p.id).run();
  return json({ ok: true });
});
on("POST", "/admin/reciter", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const b = await req.json().catch(() => ({}));
  const name = clean(b.name, 120);
  if (!name) return bad("\u0627\u0633\u0645 \u0627\u0644\u0642\u0627\u0631\u0626 \u0645\u0637\u0644\u0648\u0628");
  const rid = id("rc");
  await env.DB.prepare("INSERT INTO reciters(id,name,kind,server,sort,image_url,bio) VALUES(?,?,?,?,?,?,?)").bind(rid, name, clean(b.kind, 40) || "tilawa", clean(b.server, 200) || null, Number(b.sort) || 0, safeUrl(b.image_url), clean(b.bio, 400)).run();
  return json({ id: rid });
});
on("GET", "/admin/reciters", async (req, env, me) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const rows = await env.DB.prepare("SELECT id,name,kind,server,sort,image_url,bio FROM reciters ORDER BY sort").all();
  return json({ reciters: rows.results || [] });
});
on("POST", "/admin/audio/:key", async (req, env, me, p) => {
  if (!me || !me.is_admin) return bad("\u0644\u0644\u0645\u0634\u0631\u0641\u064A\u0646 \u0628\u0633", 403);
  const key = String(p.key || "").replace(/[^\w.\-]/g, "");
  if (!key) return bad("\u0645\u0641\u062A\u0627\u062D \u063A\u064A\u0631 \u0635\u0627\u0644\u062D");
  const buf = await req.arrayBuffer();
  if (!buf || buf.byteLength < 1e3) return bad("\u0627\u0644\u0645\u0644\u0641 \u0641\u0627\u0636\u064A");
  if (buf.byteLength > 25 * 1024 * 1024) return bad("\u0627\u0644\u0645\u0644\u0641 \u0623\u0643\u0628\u0631 \u0645\u0646 \u0662\u0665 \u0645\u064A\u062C\u0627");
  await env.MEDIA.put("audio:" + key, buf, { metadata: { mime: "audio/mpeg" } });
  return json({ ok: true, key, bytes: buf.byteLength });
});
on("GET", "/audio/:key", async (req, env, me, p) => {
  const key = String(p.key || "").replace(/[^\w.\-]/g, "");
  const v = await env.MEDIA.getWithMetadata("audio:" + key, "arrayBuffer");
  if (!v || !v.value) return bad("\u0645\u0634 \u0645\u0648\u062C\u0648\u062F", 404);
  const buf = v.value;
  const total = buf.byteLength;
  const range = req.headers.get("range");
  const base = {
    "content-type": "audio/mpeg",
    "accept-ranges": "bytes",
    "cache-control": "public, max-age=31536000",
    "access-control-allow-origin": "*"
  };
  if (range) {
    const m = /bytes=(\d*)-(\d*)/.exec(range);
    if (m) {
      const start = m[1] ? parseInt(m[1], 10) : 0;
      const end = m[2] ? Math.min(parseInt(m[2], 10), total - 1) : total - 1;
      if (start <= end) {
        const slice = buf.slice(start, end + 1);
        return new Response(slice, {
          status: 206,
          headers: Object.assign({}, base, {
            "content-range": "bytes " + start + "-" + end + "/" + total,
            "content-length": String(slice.byteLength)
          })
        });
      }
    }
  }
  return new Response(buf, { headers: Object.assign({}, base, { "content-length": String(total) }) });
});
on("GET", "/content", async (req, env) => {
  const [rec, ser, ep, ban] = await Promise.all([
    env.DB.prepare("SELECT id,name,kind,server,sort,image_url,bio FROM reciters WHERE active=1 ORDER BY sort").all(),
    env.DB.prepare("SELECT id,title,narrator,locked,sort,image_url FROM series ORDER BY sort").all(),
    env.DB.prepare("SELECT id,series_id,title,audio_url,duration_sec,published_at FROM episodes ORDER BY published_at DESC LIMIT 200").all(),
    env.DB.prepare("SELECT id,title,image_url,link_url,kind FROM banners WHERE active=1 ORDER BY sort").all()
  ]);
  return json({ reciters: rec.results || [], series: ser.results || [], episodes: ep.results || [], banners: ban.results || [] });
});
var worker_default = {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "authorization,content-type", "access-control-allow-methods": "GET,POST,OPTIONS" } });
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const parts = r.path.split("/"), segs = url.pathname.split("/");
      if (parts.length !== segs.length) continue;
      const params = {};
      let ok = true;
      for (let i = 0; i < parts.length; i++) {
        if (parts[i].charAt(0) === ":") params[parts[i].slice(1)] = decodeURIComponent(segs[i]);
        else if (parts[i] !== segs[i]) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;
      const me = await auth(req, env);
      try {
        const res = await r.fn(req, env, me, params);
        res.headers.set("access-control-allow-origin", "*");
        return res;
      } catch (e) {
        return json({ error: "server_error", detail: String(e).slice(0, 200) }, 500);
      }
    }
    return bad("not found", 404);
  }
};
export {
  worker_default as default
};
//# sourceMappingURL=worker.js.map
