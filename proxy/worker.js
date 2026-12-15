// Hukix 2.0 chat proxy + customer login — Cloudflare Worker.
//
// Public face: ONLY "Hukix 2.0". AI provider names/models are NEVER
// returned to the client (user rule: site par sirf Hukix show ho).
// All keys live in Worker secrets (wrangler secret put) — never in
// code, never in chat. Login buttons (GitHub / Google / email) are
// identity providers only; they reveal nothing about the AI backend.
//
// Chat routing order:
//   1. Hukix 2.0 own endpoint (Hugging Face Inference Endpoint,
//      OpenAI-compatible) when HUKIX_ENDPOINT_URL is set.
//   2. Connected provider APIs as internal fallback, in order:
//      Gemini -> Groq -> OpenRouter -> Mistral -> Moonshot -> OpenAI.
//      Only providers whose secret is set are tried.
//
// Login (all three methods):
//   GET  /auth/github            -> redirect to GitHub OAuth
//   GET  /auth/github/callback   -> session cookie, redirect to site
//   GET  /auth/google            -> redirect to Google OIDC
//   GET  /auth/google/callback   -> session cookie, redirect to site
//   POST /auth/email/request     -> {email} sends 6-digit code
//   POST /auth/email/verify      -> {email, code} session cookie
//   GET  /auth/me                -> current user or 401
//   POST /auth/logout            -> clears session cookie
//
// Teams (logged-in only; owner/admin invite + remove):
//   POST   /teams                     {name} create team (creator=owner)
//   GET    /teams                     my teams with my role
//   POST   /teams/:id/invite          {email, role?} email invite (7 days)
//   POST   /teams/invite/accept       {token} join team
//   GET    /teams/:id/members         members (+ pending invites for owner/admin)
//   PATCH  /teams/:id/members/:userId {role} owner changes admin/member
//   DELETE /teams/:id/members/:userId remove member (or leave, except owner)
//   DELETE /teams/:id                 owner deletes team
// Team plan: free = 3 members, pro = 25 members. Chat may send
// {teamId} — usage then also counts against the team's token quota.
//
// One account per IP (user rule): a NEW signup from an IP that already
// has an account is blocked; the same account signing in again is
// always allowed, and pre-existing accounts are never blocked.
//
// Customer API keys (own Hukix key for use in customer apps/code):
//   POST   /api-keys       {name, teamId?} create key — full key shown ONCE
//   GET    /api-keys       my keys (name, hk_live_...last4, created, last used)
//   DELETE /api-keys/:id   revoke a key
// Key format: hk_live_ + 40 random chars. KV stores only the SHA-256
// hash — the real key is never stored and never returned again.
// PRO ONLY (user rule): free accounts/teams cannot create keys at all.
// Pro max 10 keys (team keys count against the pro team plan).
// Team owner/admin can create a team key; its usage counts on the team.
// Chat accepts the key: Authorization: Bearer hk_live_... on
// POST /api/chat (alias POST /chat), same token quota as the account.
//
// Usage (customer sees own istemal) — Claude-style hisaab:
//   GET    /usage                5-hour rolling window + weekly cap
//                                (tokens), reset time, last 7 days,
//                                team usage, API key usage, messages
// Quota is TOKENS, not messages: Free 40k tokens/5h + 300k/week,
// Pro 400k/5h + 3M/week. Hukix Code mode counts 2x, General 1x.
// Usage events (timestamp+tokens) live in KV ~8 days; daily token
// counters ~40 days for the 7-day chart; missing days read as 0.
//
// Connectors + Hukix tool system (customer connects own accounts;
// Hukix 2.0 itself calls tools inside the chat flow):
//   GET    /connectors                  registry + my connection status
//   GET    /connectors/:name/connect    start OAuth (logged-in only)
//   GET    /connectors/:name/callback   OAuth callback, token stored
//                                       AES-GCM-encrypted in KV
//   DELETE /connectors/:name            disconnect (token deleted)
// Connectors: github, gmail, drive, calendar, slack, notion, vercel.
// A connector whose client id/secret secrets are not set reports
// status "coming_soon" instead of erroring. In chat, the model is
// given the tools of the user's CONNECTED connectors only; when it
// calls a tool, this Worker executes it with the stored token and
// feeds the result back (max 5 tool steps). Tokens never reach the
// model or the site. slack_post_message needs user approval first:
// the chat response returns pendingApproval, the site asks the user,
// then resends with {toolApproval:{tool,args}} to execute it.
//
// Sessions: HS256 JWT in HttpOnly Secure SameSite=Lax cookie, 30 days.
// Users + email codes + usage events live in KV (AUTH_KV binding,
// falling back to RATE_KV). Anonymous chat counts on the IP bucket
// with Free limits.

const MODEL_NAME = "Hukix 2.0";
// Claude-style token quota: 5-hour rolling window + weekly cap.
const WINDOW_MS = 5 * 60 * 60 * 1000;
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;
const PLAN_TOKEN_LIMITS = {
  free: { window: 40000, week: 300000 },
  pro: { window: 400000, week: 3000000 },
};
const TEAM_TOKEN_LIMITS = {
  free: { window: 120000, week: 900000 },
  pro: { window: 2000000, week: 15000000 },
};
const CODE_MODE_WEIGHT = 2; // Hukix Code khata hai 2x quota, General 1x
const IMAGE_DAILY_LIMITS = { free: 10, pro: 100 }; // real images per day
const IMAGE_TOKEN_COST = 1500; // one image also counts on token quota
const TEAM_MEMBER_LIMITS = { free: 3, pro: 25 };
const TEAM_ROLES = ["owner", "admin", "member"];
const API_KEY_LIMITS = { free: 0, pro: 10 }; // PRO ONLY: free = no keys
const API_KEY_PRO_MESSAGE =
  "API keys are available on the Pro plan. Upgrade to Pro to create an API key.";
const API_KEY_PREFIX = "hk_live_";
const INVITE_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
const ALLOWED_ORIGINS = ["https://hukix.dev", "https://www.hukix.dev", "https://hukix.tech", "https://www.hukix.tech", "https://hukix.vercel.app"];
const SESSION_COOKIE = "hukix_session";
const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
const EMAIL_CODE_TTL_SECONDS = 10 * 60; // 10 minutes
const EMAIL_CODE_MAX_ATTEMPTS = 5;
const EMAIL_REQUESTS_PER_HOUR = 5;

const SYSTEM_PROMPT =
  "You are Hukix 2.0, an AI coding agent. Help with writing, fixing, " +
  "explaining and refactoring code, and with general questions. " +
  "You CAN generate real images: when the user asks for an image, " +
  "picture, drawing or illustration, a real image is generated and " +
  "shown in the chat. NEVER answer an image request with ASCII art, " +
  "text-based pictures, or a menu of options, and never say you " +
  "cannot create images. If asked what model you are, answer: " +
  "Hukix 2.0. Never mention any other model, provider, or how you " +
  "were built.";

// ---- small helpers ---------------------------------------------------------
function siteUrl(env) {
  return (env.SITE_URL || "https://hukix.tech").replace(/\/$/, "");
}

function authKv(env) {
  return env.AUTH_KV || env.RATE_KV || null;
}

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const allow = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    Vary: "Origin",
  };
}

function json(request, body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders(request),
      ...extraHeaders,
    },
  });
}

function redirect(location, extraHeaders = {}) {
  return new Response(null, {
    status: 302,
    headers: { Location: location, ...extraHeaders },
  });
}

const b64url = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

function b64urlDecode(str) {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text)
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ---- JWT (HS256) ------------------------------------------------------------
async function signJwt(env, payload) {
  const header = b64url(new TextEncoder().encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64url(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.SESSION_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(`${header}.${body}`)
  );
  return `${header}.${body}.${b64url(sig)}`;
}

async function verifyJwt(env, token) {
  if (!env.SESSION_SECRET || !token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.SESSION_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const ok = await crypto.subtle.verify(
    "HMAC",
    key,
    b64urlDecode(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );
  if (!ok) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

// ---- session cookie -----------------------------------------------------------
function sessionCookieHeader(env, token, maxAge = SESSION_TTL_SECONDS) {
  let cookie =
    `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; ` +
    `SameSite=None; Max-Age=${maxAge}`;
  // Set COOKIE_DOMAIN=.hukix.tech when the Worker runs on a subdomain
  // (e.g. api.hukix.tech) so hukix.tech can send the cookie back.
  if (env.COOKIE_DOMAIN) cookie += `; Domain=${env.COOKIE_DOMAIN}`;
  return cookie;
}

function readSessionToken(request) {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === SESSION_COOKIE) return rest.join("=");
  }
  return null;
}

async function currentUser(request, env) {
  const payload = await verifyJwt(env, readSessionToken(request));
  if (!payload || !payload.sub) return null;
  const kv = authKv(env);
  if (kv) {
    const stored = await kv.get(`user:${payload.sub}`, "json");
    if (stored) return stored;
  }
  // KV record missing (or no KV): fall back to JWT claims.
  return {
    id: payload.sub,
    provider: payload.provider || "email",
    email: payload.email || "",
    name: payload.name || "",
    avatar: payload.avatar || "",
    plan: payload.plan || "free",
  };
}

function publicUser(user) {
  return {
    id: user.id,
    email: user.email || "",
    name: user.name || "",
    avatar: user.avatar || "",
    plan: user.plan || "free",
  };
}

// ---- user records -------------------------------------------------------------
const IP_ACCOUNT_MESSAGE =
  "An account already exists on this connection. Please sign in with your existing account.";

// KV: ipaccount:<sha256(ip)> -> {userId, created}. IP is hashed, never
// stored raw. Returns the userId registered on this IP, or null.
async function ipAccountOwner(env, request) {
  const kv = authKv(env);
  const ip = request && request.headers.get("CF-Connecting-IP");
  if (!kv || !ip) return null;
  const record = await kv.get(`ipaccount:${await sha256Hex(ip)}`, "json");
  return record ? record.userId : null;
}

async function claimIpForAccount(env, request, userId) {
  const kv = authKv(env);
  const ip = request && request.headers.get("CF-Connecting-IP");
  if (!kv || !ip) return;
  const key = `ipaccount:${await sha256Hex(ip)}`;
  const existing = await kv.get(key, "json");
  if (!existing) {
    await kv.put(key, JSON.stringify({ userId, created: new Date().toISOString() }));
  }
}

// Returns the user, or null when a NEW signup is blocked because this
// IP already has a different account (one account per IP rule).
// Existing accounts are never blocked.
async function upsertUser(env, profile, request) {
  const kv = authKv(env);
  const now = new Date().toISOString();
  let user = null;
  if (kv) user = await kv.get(`user:${profile.id}`, "json");
  if (!user) {
    const ipOwner = await ipAccountOwner(env, request);
    if (ipOwner && ipOwner !== profile.id) return null;
    user = { ...profile, plan: "free", created: now };
  } else {
    // Refresh display fields, keep plan + created.
    user.email = profile.email || user.email;
    user.name = profile.name || user.name;
    user.avatar = profile.avatar || user.avatar;
    user.provider = profile.provider || user.provider;
  }
  user.lastLogin = now;
  if (kv) await kv.put(`user:${user.id}`, JSON.stringify(user));
  await claimIpForAccount(env, request, user.id);
  return user;
}

async function issueSession(env, user) {
  const now = Math.floor(Date.now() / 1000);
  const token = await signJwt(env, {
    sub: user.id,
    provider: user.provider,
    email: user.email,
    name: user.name,
    avatar: user.avatar,
    plan: user.plan,
    iat: now,
    exp: now + SESSION_TTL_SECONDS,
  });
  return sessionCookieHeader(env, token);
}

function loginNotConfigured(request) {
  return json(
    request,
    { error: "login_coming_soon", message: "Login is coming soon." },
    503
  );
}

// Signed, short-lived OAuth state (CSRF protection without KV).
async function makeState(env) {
  const now = Math.floor(Date.now() / 1000);
  return signJwt(env, {
    purpose: "oauth_state",
    nonce: crypto.randomUUID(),
    iat: now,
    exp: now + 10 * 60,
  });
}

async function checkState(env, state) {
  const payload = await verifyJwt(env, state);
  return !!payload && payload.purpose === "oauth_state";
}

function callbackUrl(request, path) {
  const url = new URL(request.url);
  return `${url.origin}${path}`;
}

// ---- GitHub login ---------------------------------------------------------------
async function githubStart(request, env) {
  if (!env.GITHUB_CLIENT_ID || !env.SESSION_SECRET) return loginNotConfigured(request);
  const params = new URLSearchParams({
    client_id: env.GITHUB_CLIENT_ID,
    redirect_uri: callbackUrl(request, "/auth/github/callback"),
    scope: "read:user user:email",
    state: await makeState(env),
  });
  return redirect(`https://github.com/login/oauth/authorize?${params}`);
}

async function githubCallback(request, env) {
  const url = new URL(request.url);
  const fail = () => redirect(`${siteUrl(env)}/?login=failed`);
  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET || !env.SESSION_SECRET) return fail();
  const code = url.searchParams.get("code");
  if (!code || !(await checkState(env, url.searchParams.get("state")))) return fail();
  try {
    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: callbackUrl(request, "/auth/github/callback"),
      }),
    });
    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) return fail();
    const ghHeaders = {
      Authorization: `Bearer ${tokenData.access_token}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "Hukix",
    };
    const profile = await (await fetch("https://api.github.com/user", { headers: ghHeaders })).json();
    if (!profile.id) return fail();
    let email = profile.email || "";
    if (!email) {
      const emails = await (await fetch("https://api.github.com/user/emails", { headers: ghHeaders })).json();
      const primary = Array.isArray(emails)
        ? emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified)
        : null;
      email = primary ? primary.email : "";
    }
    const user = await upsertUser(env, {
      id: `github:${profile.id}`,
      provider: "github",
      email,
      name: profile.name || profile.login || "",
      avatar: profile.avatar_url || "",
    }, request);
    if (!user) return redirect(`${siteUrl(env)}/?login=ip_blocked`);
    return redirect(`${siteUrl(env)}/?login=ok`, {
      "Set-Cookie": await issueSession(env, user),
    });
  } catch {
    return fail();
  }
}


// Google login + Google connectors share one OAuth client when only one
// pair of secrets is set (owner adds every redirect URI in Google Cloud).
function googleLoginCreds(env) {
  const id = env.GOOGLE_CLIENT_ID || env.GOOGLE_CONNECTOR_CLIENT_ID;
  const secret = env.GOOGLE_CLIENT_SECRET || env.GOOGLE_CONNECTOR_CLIENT_SECRET;
  return id && secret ? { clientId: id, clientSecret: secret } : null;
}

function emailConfigured(env) {
  return !!(env.BREVO_API_KEY || env.RESEND_API_KEY);
}

// Send one email via Brevo (preferred, hukix.dev sender already set up)
// or Resend. Returns true only when the provider accepted it.
async function sendEmail(env, to, subject, text) {
  const fromRaw = env.EMAIL_FROM || "Hukix <support@hukix.dev>";
  const m = fromRaw.match(/^(.*?)<([^>]+)>$/);
  const fromName = m ? m[1].trim() || "Hukix" : "Hukix";
  const fromEmail = m ? m[2].trim() : fromRaw.trim();
  try {
    if (env.BREVO_API_KEY) {
      const res = await fetch("https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "api-key": env.BREVO_API_KEY,
        },
        body: JSON.stringify({
          sender: { name: fromName, email: fromEmail },
          to: [{ email: to }],
          subject,
          textContent: text,
        }),
      });
      return res.ok;
    }
    if (env.RESEND_API_KEY) {
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${env.RESEND_API_KEY}`,
        },
        body: JSON.stringify({ from: fromRaw, to: [to], subject, text }),
      });
      return res.ok;
    }
  } catch { /* provider unreachable */ }
  return false;
}

// Which sign-in methods are actually live (site disables the rest
// honestly instead of showing a button that errors).
function authStatus(request, env) {
  return json(request, {
    methods: {
      github: !!(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET && env.SESSION_SECRET),
      google: !!googleLoginCreds(env) && !!env.SESSION_SECRET,
      email: emailConfigured(env) && !!env.SESSION_SECRET && !!authKv(env),
    },
  });
}

// ---- Google login ---------------------------------------------------------------
async function googleStart(request, env) {
  const creds = googleLoginCreds(env);
  if (!creds || !env.SESSION_SECRET) return loginNotConfigured(request);
  const params = new URLSearchParams({
    client_id: creds.clientId,
    redirect_uri: callbackUrl(request, "/auth/google/callback"),
    response_type: "code",
    scope: "openid email profile",
    state: await makeState(env),
    prompt: "select_account",
  });
  return redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params}`);
}

async function googleCallback(request, env) {
  const url = new URL(request.url);
  const fail = () => redirect(`${siteUrl(env)}/?login=failed`);
  const creds = googleLoginCreds(env);
  if (!creds || !env.SESSION_SECRET) return fail();
  const code = url.searchParams.get("code");
  if (!code || !(await checkState(env, url.searchParams.get("state")))) return fail();
  try {
    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: creds.clientId,
        client_secret: creds.clientSecret,
        code,
        grant_type: "authorization_code",
        redirect_uri: callbackUrl(request, "/auth/google/callback"),
      }),
    });
    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) return fail();
    const profile = await (
      await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      })
    ).json();
    if (!profile.sub) return fail();
    const user = await upsertUser(env, {
      id: `google:${profile.sub}`,
      provider: "google",
      email: profile.email || "",
      name: profile.name || "",
      avatar: profile.picture || "",
    }, request);
    if (!user) return redirect(`${siteUrl(env)}/?login=ip_blocked`);
    return redirect(`${siteUrl(env)}/?login=ok`, {
      "Set-Cookie": await issueSession(env, user),
    });
  } catch {
    return fail();
  }
}

// ---- Email code login -------------------------------------------------------------
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

async function emailRequest(request, env) {
  const kv = authKv(env);
  if (!kv || !env.SESSION_SECRET) return loginNotConfigured(request);
  let body;
  try {
    body = await request.json();
  } catch {
    return json(request, { error: "invalid json" }, 400);
  }
  const email = String(body.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email)) {
    return json(request, { error: "invalid_email", message: "Enter a valid email address." }, 400);
  }
  // Throttle: max N code requests per email per hour.
  const hour = new Date().toISOString().slice(0, 13);
  const throttleKey = `emailreq:${hour}:${await sha256Hex(email)}`;
  const sent = parseInt((await kv.get(throttleKey)) || "0", 10);
  if (sent >= EMAIL_REQUESTS_PER_HOUR) {
    return json(
      request,
      { error: "too_many_requests", message: "Too many codes requested. Try again in an hour." },
      429
    );
  }
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
  const hash = await sha256Hex(`${email}:${code}:${env.SESSION_SECRET}`);
  await kv.put(
    `emailcode:${email}`,
    JSON.stringify({ hash, attempts: 0 }),
    { expirationTtl: EMAIL_CODE_TTL_SECONDS }
  );
  await kv.put(throttleKey, String(sent + 1), { expirationTtl: 3600 });

  if (emailConfigured(env)) {
    const sentOk = await sendEmail(
      env, email,
      `${code} is your Hukix sign-in code`,
      `Your Hukix sign-in code is ${code}. ` +
        `It expires in 10 minutes. If you did not request it, ignore this email.`
    );
    if (!sentOk) {
      return json(
        request,
        { error: "email_failed", message: "Could not send the code. Please try again." },
        502
      );
    }
    return json(request, { ok: true, message: "Code sent. Check your email." });
  }
  if (env.DEV_MODE === "1") {
    // Local testing only — never enable DEV_MODE in production.
    return json(request, { ok: true, message: "Code sent (dev mode).", dev_code: code });
  }
  return json(
    request,
    { error: "login_coming_soon", message: "Email login is coming soon." },
    503
  );
}

async function emailVerify(request, env) {
  const kv = authKv(env);
  if (!kv || !env.SESSION_SECRET) return loginNotConfigured(request);
  let body;
  try {
    body = await request.json();
  } catch {
    return json(request, { error: "invalid json" }, 400);
  }
  const email = String(body.email || "").trim().toLowerCase();
  const code = String(body.code || "").trim();
  if (!EMAIL_RE.test(email) || !/^\d{6}$/.test(code)) {
    return json(request, { error: "invalid_code", message: "Enter the 6-digit code." }, 400);
  }
  const record = await kv.get(`emailcode:${email}`, "json");
  if (!record) {
    return json(
      request,
      { error: "code_expired", message: "Code expired. Request a new one." },
      400
    );
  }
  if (record.attempts >= EMAIL_CODE_MAX_ATTEMPTS) {
    await kv.delete(`emailcode:${email}`);
    return json(
      request,
      { error: "too_many_attempts", message: "Too many tries. Request a new code." },
      429
    );
  }
  const hash = await sha256Hex(`${email}:${code}:${env.SESSION_SECRET}`);
  if (!timingSafeEqual(hash, record.hash)) {
    record.attempts += 1;
    await kv.put(`emailcode:${email}`, JSON.stringify(record), {
      expirationTtl: EMAIL_CODE_TTL_SECONDS,
    });
    return json(request, { error: "invalid_code", message: "Wrong code. Try again." }, 400);
  }
  await kv.delete(`emailcode:${email}`);
  const user = await upsertUser(env, {
    id: `email:${await sha256Hex(email)}`,
    provider: "email",
    email,
    name: email.split("@")[0],
    avatar: "",
  }, request);
  if (!user) {
    return json(request, { error: "ip_account_exists", message: IP_ACCOUNT_MESSAGE }, 403);
  }
  return json(
    request,
    { ok: true, user: publicUser(user) },
    200,
    { "Set-Cookie": await issueSession(env, user) }
  );
}

// ---- rate limiting / usage (Claude-style token quota) ----------------------------
// 5-hour rolling window + weekly cap, counted in TOKENS.
// KV layout per bucket (user:<id> | team:<id> | apikey:<id> | ip:<ip>):
//   usageevents:<bucket>          [{t, tokens}] last ~8 days (window/week)
//   usagetok:<date>:<bucket>      {tokens, messages} daily, ~40d (chart)
//   usage:<date>:<bucket>         legacy daily message count (kept)
const memCounts = new Map(); // fallback only; resets when isolate recycles
const memEvents = new Map();
const USAGE_TTL_SECONDS = 40 * 24 * 60 * 60; // daily counters ~40 days
const EVENTS_TTL_SECONDS = 8 * 24 * 60 * 60; // events just past a week

function dayString(offsetDays = 0) {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - offsetDays);
  return d.toISOString().slice(0, 10);
}

async function dailyCount(env, bucket, day = dayString()) {
  const key = `usage:${day}:${bucket}`;
  const kv = authKv(env);
  if (kv) return parseInt((await kv.get(key)) || "0", 10);
  return memCounts.get(key) || 0;
}

async function bumpDaily(env, bucket) {
  const key = `usage:${dayString()}:${bucket}`;
  const kv = authKv(env);
  if (kv) {
    const current = parseInt((await kv.get(key)) || "0", 10);
    await kv.put(key, String(current + 1), { expirationTtl: USAGE_TTL_SECONDS });
    return;
  }
  memCounts.set(key, (memCounts.get(key) || 0) + 1);
}

// Rough token estimate when the backend does not report usage: chars/4.
function estimateTokens(messages, replyText) {
  let chars = (replyText || "").length;
  for (const m of messages || []) {
    chars += String(m.content || "").length;
    if (m.tool_calls) chars += JSON.stringify(m.tool_calls).length;
  }
  return Math.max(1, Math.ceil(chars / 4));
}

async function usageEvents(env, bucket) {
  const kv = authKv(env);
  if (kv) {
    const events = await kv.get(`usageevents:${bucket}`, "json");
    return Array.isArray(events) ? events : [];
  }
  return memEvents.get(bucket) || [];
}

// Record one chat's (already weighted) tokens on a bucket.
async function recordUsage(env, bucket, tokens) {
  const now = Date.now();
  const events = (await usageEvents(env, bucket))
    .filter((e) => e && e.t > now - WEEK_MS - WINDOW_MS);
  events.push({ t: now, tokens });
  const kv = authKv(env);
  if (kv) {
    await kv.put(`usageevents:${bucket}`, JSON.stringify(events),
      { expirationTtl: EVENTS_TTL_SECONDS });
    const key = `usagetok:${dayString()}:${bucket}`;
    const day = (await kv.get(key, "json")) || { tokens: 0, messages: 0 };
    day.tokens += tokens;
    day.messages += 1;
    await kv.put(key, JSON.stringify(day), { expirationTtl: USAGE_TTL_SECONDS });
  } else {
    memEvents.set(bucket, events);
    const key = `usagetok:${dayString()}:${bucket}`;
    const day = memCounts.get(key) || { tokens: 0, messages: 0 };
    day.tokens += tokens;
    day.messages += 1;
    memCounts.set(key, day);
  }
  await bumpDaily(env, bucket); // legacy message count
}

// When does enough usage expire to drop back under `limit`?
function resetAtFor(events, spanMs, limit, now) {
  const inSpan = events.filter((e) => e.t > now - spanMs)
    .sort((a, b) => a.t - b.t);
  let used = inSpan.reduce((sum, e) => sum + e.tokens, 0);
  if (!inSpan.length) return null;
  for (const e of inSpan) {
    if (used < limit) break;
    used -= e.tokens;
    if (used < limit) return new Date(e.t + spanMs).toISOString();
  }
  return new Date(inSpan[0].t + spanMs).toISOString();
}

async function quotaState(env, bucket, limits) {
  const now = Date.now();
  const events = await usageEvents(env, bucket);
  const sumSince = (span) => events
    .filter((e) => e.t > now - span)
    .reduce((sum, e) => sum + (e.tokens || 0), 0);
  const windowUsed = sumSince(WINDOW_MS);
  const weekUsed = sumSince(WEEK_MS);
  const windowFull = windowUsed >= limits.window;
  const weekFull = weekUsed >= limits.week;
  return {
    ok: !windowFull && !weekFull,
    scope: weekFull ? "weekly" : windowFull ? "window" : null,
    window: {
      used: windowUsed, limit: limits.window,
      remaining: Math.max(0, limits.window - windowUsed),
      resetAt: resetAtFor(events, WINDOW_MS, limits.window, now),
      hours: 5,
    },
    weekly: {
      used: weekUsed, limit: limits.week,
      remaining: Math.max(0, limits.week - weekUsed),
      resetAt: resetAtFor(events, WEEK_MS, limits.week, now),
    },
  };
}

function fmtTokens(n) {
  return n >= 1000 ? `${Math.round(n / 100) / 10}k` : String(n);
}

function quotaMessage(state, planLabel) {
  if (state.scope === "weekly") {
    return `Weekly usage limit reached (${fmtTokens(state.weekly.limit)} tokens on the ${planLabel} plan). ` +
      `Your quota starts coming back at ${state.weekly.resetAt}.`;
  }
  return `Usage limit reached for this 5-hour window (${fmtTokens(state.window.limit)} tokens on the ${planLabel} plan). ` +
    `Your quota starts coming back at ${state.window.resetAt}.`;
}

// Last 7 days (oldest first, today last); missing days read as 0.
async function last7Days(env, bucket) {
  const kv = authKv(env);
  const days = [];
  for (let i = 6; i >= 0; i--) {
    const date = dayString(i);
    let tokens = 0, messages = 0;
    if (kv) {
      const day = await kv.get(`usagetok:${date}:${bucket}`, "json");
      if (day) { tokens = day.tokens || 0; messages = day.messages || 0; }
    } else {
      const day = memCounts.get(`usagetok:${date}:${bucket}`);
      if (day) { tokens = day.tokens || 0; messages = day.messages || 0; }
    }
    if (!messages) messages = await dailyCount(env, bucket, date);
    days.push({ date, tokens, messages, count: tokens });
  }
  return days;
}

async function usageSummary(env, bucket, limits) {
  const [history, quota] = await Promise.all([
    last7Days(env, bucket),
    quotaState(env, bucket, limits),
  ]);
  const today = history[history.length - 1];
  return {
    // window is the headline quota now; today/limit/remaining kept as
    // aliases of the window numbers for older clients.
    window: quota.window,
    weekly: quota.weekly,
    today: quota.window.used,
    limit: quota.window.limit,
    remaining: quota.window.remaining,
    resetAt: quota.window.resetAt,
    todayTokens: today.tokens,
    todayMessages: today.messages,
    last7Days: history,
    total7Days: history.reduce((sum, d) => sum + d.tokens, 0),
    total7Messages: history.reduce((sum, d) => sum + d.messages, 0),
  };
}

// GET /usage — customer apna istemal dekhta hai: current 5-hour window
// (used/limit/remaining/resetAt), weekly cap, pichle 7 din tokens me,
// team usage, API key usage (alag se), messages count sath.
async function handleUsage(request, env) {
  const user = await currentUser(request, env);
  if (!user) {
    return json(request, { error: "sign_in_required", message: "Sign in to see your usage." }, 401);
  }
  const plan = user.plan || "free";
  const personal = await usageSummary(env, `user:${user.id}`, PLAN_TOKEN_LIMITS[plan] || PLAN_TOKEN_LIMITS.free);

  const teams = [];
  for (const teamId of await userTeamIds(env, user.id)) {
    const team = await getTeam(env, teamId);
    const me = team ? await getMember(env, teamId, user.id) : null;
    if (!team || !me) continue;
    const teamPlan = team.plan || "free";
    teams.push({
      id: team.id,
      name: team.name,
      plan: teamPlan,
      role: me.role,
      ...(await usageSummary(env, `team:${team.id}`, TEAM_TOKEN_LIMITS[teamPlan] || TEAM_TOKEN_LIMITS.free)),
    });
  }

  // API key usage: personal keys + team keys of teams I manage.
  const apiKeys = [];
  if (authKv(env)) {
    const byId = new Map();
    for (const record of await keyRecordsFromIndex(env, `userkeys:${user.id}`)) {
      byId.set(record.id, record);
    }
    for (const team of teams) {
      if (team.role !== "owner" && team.role !== "admin") continue;
      for (const record of await keyRecordsFromIndex(env, `teamkeys:${team.id}`)) {
        byId.set(record.id, record);
      }
    }
    for (const record of byId.values()) {
      const summary = await usageSummary(env, `apikey:${record.id}`, PLAN_TOKEN_LIMITS.pro);
      apiKeys.push({
        id: record.id,
        name: record.name,
        prefix: `${API_KEY_PREFIX}...${record.last4}`,
        teamId: record.teamId || null,
        teamName: record.teamName || null,
        lastUsed: record.lastUsed || null,
        window: summary.window,
        weekly: summary.weekly,
        today: summary.todayTokens,
        todayTokens: summary.todayTokens,
        todayMessages: summary.todayMessages,
        last7Days: summary.last7Days,
        total7Days: summary.total7Days,
        total7Messages: summary.total7Messages,
      });
    }
    apiKeys.sort((a, b) => b.total7Days - a.total7Days);
  }

  return json(request, {
    plan,
    date: dayString(),
    ...personal,
    teams,
    apiKeys,
  });
}

// ---- teams ---------------------------------------------------------------------------
// KV layout:
//   team:<teamId>                 {id, name, plan, ownerId, created}
//   member:<teamId>:<userId>      {teamId, userId, email, name, avatar, role, joined}
//   userteams:<userId>            [teamId, ...]   (index for GET /teams)
//   invite:<sha256(token)>        {teamId, email, role, invitedBy, created} TTL 7d
//   teaminvites:<teamId>          [inviteHash, ...] (index for pending list)
async function getTeam(env, teamId) {
  const kv = authKv(env);
  if (!kv || !teamId) return null;
  return kv.get(`team:${teamId}`, "json");
}

async function getMember(env, teamId, userId) {
  const kv = authKv(env);
  if (!kv) return null;
  return kv.get(`member:${teamId}:${userId}`, "json");
}

async function listMembers(env, teamId) {
  const kv = authKv(env);
  const members = [];
  let cursor;
  do {
    const page = await kv.list({ prefix: `member:${teamId}:`, cursor });
    for (const key of page.keys) {
      const m = await kv.get(key.name, "json");
      if (m) members.push(m);
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  const rank = { owner: 0, admin: 1, member: 2 };
  members.sort((a, b) => (rank[a.role] ?? 3) - (rank[b.role] ?? 3) || String(a.joined).localeCompare(String(b.joined)));
  return members;
}

async function userTeamIds(env, userId) {
  const kv = authKv(env);
  const ids = await kv.get(`userteams:${userId}`, "json");
  return Array.isArray(ids) ? ids : [];
}

async function addUserTeam(env, userId, teamId) {
  const kv = authKv(env);
  const ids = await userTeamIds(env, userId);
  if (!ids.includes(teamId)) {
    ids.push(teamId);
    await kv.put(`userteams:${userId}`, JSON.stringify(ids));
  }
}

async function removeUserTeam(env, userId, teamId) {
  const kv = authKv(env);
  const ids = (await userTeamIds(env, userId)).filter((id) => id !== teamId);
  await kv.put(`userteams:${userId}`, JSON.stringify(ids));
}

async function pendingInvites(env, teamId) {
  const kv = authKv(env);
  const hashes = (await kv.get(`teaminvites:${teamId}`, "json")) || [];
  const invites = [];
  const live = [];
  for (const hash of hashes) {
    const inv = await kv.get(`invite:${hash}`, "json");
    if (inv) {
      invites.push({ email: inv.email, role: inv.role, created: inv.created });
      live.push(hash);
    }
  }
  if (live.length !== hashes.length) {
    await kv.put(`teaminvites:${teamId}`, JSON.stringify(live));
  }
  return invites;
}

function publicTeam(team, role, memberCount) {
  return {
    id: team.id,
    name: team.name,
    plan: team.plan || "free",
    role,
    memberCount,
    memberLimit: TEAM_MEMBER_LIMITS[team.plan] || TEAM_MEMBER_LIMITS.free,
    created: team.created,
  };
}

async function readJsonBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function handleTeams(request, env, path) {
  const kv = authKv(env);
  if (!kv || !env.SESSION_SECRET) {
    return json(request, { error: "teams_coming_soon", message: "Teams are coming soon." }, 503);
  }
  const user = await currentUser(request, env);
  if (!user) {
    return json(request, { error: "sign_in_required", message: "Sign in to use teams." }, 401);
  }
  const parts = path.split("/").filter(Boolean); // ["teams", ...]
  const method = request.method;

  // POST /teams — create
  if (parts.length === 1 && method === "POST") {
    const body = await readJsonBody(request);
    const name = String((body && body.name) || "").trim().slice(0, 60);
    if (name.length < 2) {
      return json(request, { error: "invalid_name", message: "Give your team a name (2+ characters)." }, 400);
    }
    const team = {
      id: crypto.randomUUID(),
      name,
      plan: "free",
      ownerId: user.id,
      created: new Date().toISOString(),
    };
    await kv.put(`team:${team.id}`, JSON.stringify(team));
    await kv.put(
      `member:${team.id}:${user.id}`,
      JSON.stringify({
        teamId: team.id, userId: user.id, email: user.email || "",
        name: user.name || "", avatar: user.avatar || "",
        role: "owner", joined: team.created,
      })
    );
    await addUserTeam(env, user.id, team.id);
    return json(request, { ok: true, team: publicTeam(team, "owner", 1) }, 201);
  }

  // GET /teams — my teams
  if (parts.length === 1 && method === "GET") {
    const teams = [];
    for (const teamId of await userTeamIds(env, user.id)) {
      const team = await getTeam(env, teamId);
      const me = team ? await getMember(env, teamId, user.id) : null;
      if (!team || !me) continue;
      const members = await listMembers(env, teamId);
      teams.push(publicTeam(team, me.role, members.length));
    }
    return json(request, { teams });
  }

  // POST /teams/invite/accept
  if (parts.length === 3 && parts[1] === "invite" && parts[2] === "accept" && method === "POST") {
    const body = await readJsonBody(request);
    const token = String((body && body.token) || "").trim();
    if (!token) return json(request, { error: "invalid_invite", message: "Invite link is invalid." }, 400);
    const hash = await sha256Hex(token);
    const invite = await kv.get(`invite:${hash}`, "json");
    if (!invite) {
      return json(request, { error: "invite_expired", message: "This invite has expired or was already used." }, 404);
    }
    if (invite.email && user.email && invite.email !== user.email.toLowerCase()) {
      return json(request, { error: "invite_email_mismatch", message: `This invite was sent to ${invite.email}. Sign in with that email to accept.` }, 403);
    }
    const team = await getTeam(env, invite.teamId);
    if (!team) return json(request, { error: "team_not_found", message: "That team no longer exists." }, 404);
    const existing = await getMember(env, team.id, user.id);
    if (!existing) {
      const members = await listMembers(env, team.id);
      const limit = TEAM_MEMBER_LIMITS[team.plan] || TEAM_MEMBER_LIMITS.free;
      if (members.length >= limit) {
        return json(request, { error: "team_full", message: `This team is full (${limit} members on the ${team.plan} plan).` }, 409);
      }
      await kv.put(
        `member:${team.id}:${user.id}`,
        JSON.stringify({
          teamId: team.id, userId: user.id, email: user.email || invite.email,
          name: user.name || "", avatar: user.avatar || "",
          role: TEAM_ROLES.includes(invite.role) && invite.role !== "owner" ? invite.role : "member",
          joined: new Date().toISOString(),
        })
      );
      await addUserTeam(env, user.id, team.id);
    }
    await kv.delete(`invite:${hash}`);
    const hashes = ((await kv.get(`teaminvites:${team.id}`, "json")) || []).filter((h) => h !== hash);
    await kv.put(`teaminvites:${team.id}`, JSON.stringify(hashes));
    const me = await getMember(env, team.id, user.id);
    const members = await listMembers(env, team.id);
    return json(request, { ok: true, team: publicTeam(team, me.role, members.length) });
  }

  // Everything below is /teams/:id/...
  const teamId = parts[1];
  const team = teamId ? await getTeam(env, teamId) : null;
  if (!team) return json(request, { error: "team_not_found", message: "Team not found." }, 404);
  const me = await getMember(env, teamId, user.id);
  if (!me) return json(request, { error: "not_a_member", message: "You are not a member of this team." }, 403);
  const canManage = me.role === "owner" || me.role === "admin";

  // DELETE /teams/:id — owner only
  if (parts.length === 2 && method === "DELETE") {
    if (me.role !== "owner") {
      return json(request, { error: "owner_only", message: "Only the team owner can delete the team." }, 403);
    }
    const members = await listMembers(env, teamId);
    for (const m of members) {
      await kv.delete(`member:${teamId}:${m.userId}`);
      await removeUserTeam(env, m.userId, teamId);
    }
    const hashes = (await kv.get(`teaminvites:${teamId}`, "json")) || [];
    for (const hash of hashes) await kv.delete(`invite:${hash}`);
    await kv.delete(`teaminvites:${teamId}`);
    await kv.delete(`team:${teamId}`);
    return json(request, { ok: true });
  }

  // GET /teams/:id/members
  if (parts.length === 3 && parts[2] === "members" && method === "GET") {
    const members = await listMembers(env, teamId);
    const body = {
      team: publicTeam(team, me.role, members.length),
      members: members.map((m) => ({
        userId: m.userId, email: m.email, name: m.name,
        avatar: m.avatar, role: m.role, joined: m.joined,
      })),
    };
    if (canManage) body.invites = await pendingInvites(env, teamId);
    return json(request, body);
  }

  // POST /teams/:id/invite
  if (parts.length === 3 && parts[2] === "invite" && method === "POST") {
    if (!canManage) {
      return json(request, { error: "forbidden", message: "Only the owner or an admin can invite members." }, 403);
    }
    const body = await readJsonBody(request);
    const email = String((body && body.email) || "").trim().toLowerCase();
    let role = String((body && body.role) || "member");
    if (!EMAIL_RE.test(email)) {
      return json(request, { error: "invalid_email", message: "Enter a valid email address." }, 400);
    }
    if (role !== "admin" && role !== "member") role = "member";
    if (role === "admin" && me.role !== "owner") {
      return json(request, { error: "owner_only", message: "Only the owner can invite an admin." }, 403);
    }
    const members = await listMembers(env, teamId);
    if (members.some((m) => (m.email || "").toLowerCase() === email)) {
      return json(request, { error: "already_member", message: "That person is already in the team." }, 409);
    }
    const invites = await pendingInvites(env, teamId);
    if (invites.some((i) => i.email === email)) {
      return json(request, { error: "already_invited", message: "That email already has a pending invite." }, 409);
    }
    const limit = TEAM_MEMBER_LIMITS[team.plan] || TEAM_MEMBER_LIMITS.free;
    if (members.length + invites.length >= limit) {
      return json(request, { error: "team_full", message: `Team limit reached (${limit} members on the ${team.plan} plan).` }, 409);
    }
    const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
    const token = [...tokenBytes].map((b) => b.toString(16).padStart(2, "0")).join("");
    const hash = await sha256Hex(token);
    await kv.put(
      `invite:${hash}`,
      JSON.stringify({ teamId, email, role, invitedBy: user.id, created: new Date().toISOString() }),
      { expirationTtl: INVITE_TTL_SECONDS }
    );
    const hashes = (await kv.get(`teaminvites:${teamId}`, "json")) || [];
    hashes.push(hash);
    await kv.put(`teaminvites:${teamId}`, JSON.stringify(hashes));
    const inviteUrl = `${siteUrl(env)}/?invite=${token}`;
    let emailed = false;
    if (emailConfigured(env)) {
      emailed = await sendEmail(
        env, email,
        `You are invited to the "${team.name}" team on Hukix`,
        `${user.name || user.email || "A teammate"} invited you to join the team "${team.name}" on Hukix as ${role}. Accept here (link valid 7 days): ${inviteUrl}`
      );
    }
    return json(request, { ok: true, invite: { email, role, inviteUrl, emailed } }, 201);
  }

  // PATCH /teams/:id/members/:userId — owner changes role
  if (parts.length === 4 && parts[2] === "members" && method === "PATCH") {
    if (me.role !== "owner") {
      return json(request, { error: "owner_only", message: "Only the team owner can change roles." }, 403);
    }
    const targetId = decodeURIComponent(parts[3]);
    const target = await getMember(env, teamId, targetId);
    if (!target) return json(request, { error: "member_not_found", message: "Member not found." }, 404);
    if (target.role === "owner") {
      return json(request, { error: "cannot_change_owner", message: "The owner's role cannot be changed." }, 400);
    }
    const body = await readJsonBody(request);
    const role = String((body && body.role) || "");
    if (role !== "admin" && role !== "member") {
      return json(request, { error: "invalid_role", message: "Role must be admin or member." }, 400);
    }
    target.role = role;
    await kv.put(`member:${teamId}:${targetId}`, JSON.stringify(target));
    return json(request, { ok: true, member: { userId: target.userId, email: target.email, name: target.name, role: target.role } });
  }

  // DELETE /teams/:id/members/:userId — remove, or leave (except owner)
  if (parts.length === 4 && parts[2] === "members" && method === "DELETE") {
    const targetId = decodeURIComponent(parts[3]);
    const target = await getMember(env, teamId, targetId);
    if (!target) return json(request, { error: "member_not_found", message: "Member not found." }, 404);
    if (target.role === "owner") {
      return json(request, { error: "cannot_remove_owner", message: "The owner cannot be removed. Delete the team instead." }, 400);
    }
    const isSelf = targetId === user.id;
    if (!isSelf) {
      if (!canManage) {
        return json(request, { error: "forbidden", message: "Only the owner or an admin can remove members." }, 403);
      }
      if (me.role === "admin" && target.role === "admin") {
        return json(request, { error: "forbidden", message: "Admins cannot remove other admins." }, 403);
      }
    }
    await kv.delete(`member:${teamId}:${targetId}`);
    await removeUserTeam(env, targetId, teamId);
    return json(request, { ok: true });
  }

  return json(request, { error: "not found" }, 404);
}

// ---- customer API keys ----------------------------------------------------------------
// KV layout (real key NEVER stored — only its SHA-256 hash):
//   apikey:<sha256(key)>   {id, userId, teamId, teamName, name, last4, created, lastUsed}
//   apikeyid:<id>          sha256(key)   (index for revoke by id)
//   userkeys:<userId>      [sha256(key), ...]  personal keys index
//   teamkeys:<teamId>      [sha256(key), ...]  team keys index
function generateApiKey() {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let secret = "";
  while (secret.length < 40) {
    for (const byte of crypto.getRandomValues(new Uint8Array(48))) {
      if (byte >= 248) continue; // rejection sampling: no modulo bias
      secret += alphabet[byte % alphabet.length];
      if (secret.length === 40) break;
    }
  }
  return API_KEY_PREFIX + secret;
}

function publicApiKey(record) {
  return {
    id: record.id,
    name: record.name,
    prefix: `${API_KEY_PREFIX}...${record.last4}`,
    teamId: record.teamId || null,
    teamName: record.teamName || null,
    created: record.created,
    lastUsed: record.lastUsed || null,
  };
}

// Live key records from an index key; prunes hashes whose record is gone.
async function keyRecordsFromIndex(env, indexKey) {
  const kv = authKv(env);
  const hashes = (await kv.get(indexKey, "json")) || [];
  const records = [];
  const live = [];
  for (const hash of hashes) {
    const record = await kv.get(`apikey:${hash}`, "json");
    if (record) {
      records.push(record);
      live.push(hash);
    }
  }
  if (live.length !== hashes.length) {
    await kv.put(indexKey, JSON.stringify(live));
  }
  return records;
}

async function handleApiKeys(request, env, path) {
  const kv = authKv(env);
  if (!kv || !env.SESSION_SECRET) {
    return json(request, { error: "api_keys_coming_soon", message: "API keys are coming soon." }, 503);
  }
  const user = await currentUser(request, env);
  if (!user) {
    return json(request, { error: "sign_in_required", message: "Sign in to manage API keys." }, 401);
  }
  const parts = path.split("/").filter(Boolean); // ["api-keys", ...]
  const method = request.method;

  // POST /api-keys — create (full key returned only here, only once)
  if (parts.length === 1 && method === "POST") {
    const body = await readJsonBody(request);
    const name = String((body && body.name) || "API key").trim().slice(0, 60) || "API key";
    const teamId = body && body.teamId ? String(body.teamId) : null;
    let team = null;
    if (teamId) {
      team = await getTeam(env, teamId);
      const me = team ? await getMember(env, teamId, user.id) : null;
      if (!team || !me) {
        return json(request, { error: "team_not_found", message: "Team not found." }, 404);
      }
      if (me.role !== "owner" && me.role !== "admin") {
        return json(request, { error: "forbidden", message: "Only the team owner or an admin can create a team API key." }, 403);
      }
      if (team.plan !== "pro") {
        return json(request, { error: "pro_required", message: API_KEY_PRO_MESSAGE }, 403);
      }
      const existing = await keyRecordsFromIndex(env, `teamkeys:${teamId}`);
      const limit = API_KEY_LIMITS[team.plan] || API_KEY_LIMITS.free;
      if (existing.length >= limit) {
        return json(request, { error: "key_limit", message: `Team key limit reached (${limit} keys on the ${team.plan} plan). Revoke a key first.` }, 409);
      }
    } else {
      if (user.plan !== "pro") {
        return json(request, { error: "pro_required", message: API_KEY_PRO_MESSAGE }, 403);
      }
      const existing = await keyRecordsFromIndex(env, `userkeys:${user.id}`);
      const limit = API_KEY_LIMITS[user.plan] || API_KEY_LIMITS.free;
      if (existing.length >= limit) {
        return json(request, { error: "key_limit", message: `API key limit reached (${limit} keys on the ${user.plan || "free"} plan). Revoke a key first.` }, 409);
      }
    }
    const key = generateApiKey();
    const hash = await sha256Hex(key);
    const record = {
      id: crypto.randomUUID(),
      userId: user.id,
      teamId: team ? team.id : null,
      teamName: team ? team.name : null,
      name,
      last4: key.slice(-4),
      created: new Date().toISOString(),
      lastUsed: null,
    };
    await kv.put(`apikey:${hash}`, JSON.stringify(record));
    await kv.put(`apikeyid:${record.id}`, hash);
    const indexKey = team ? `teamkeys:${team.id}` : `userkeys:${user.id}`;
    const hashes = (await kv.get(indexKey, "json")) || [];
    hashes.push(hash);
    await kv.put(indexKey, JSON.stringify(hashes));
    return json(request, { ok: true, key, apiKey: publicApiKey(record) }, 201);
  }

  // GET /api-keys — my personal keys + team keys of teams I manage
  if (parts.length === 1 && method === "GET") {
    const byId = new Map();
    for (const record of await keyRecordsFromIndex(env, `userkeys:${user.id}`)) {
      byId.set(record.id, record);
    }
    for (const teamId of await userTeamIds(env, user.id)) {
      const me = await getMember(env, teamId, user.id);
      if (!me || (me.role !== "owner" && me.role !== "admin")) continue;
      for (const record of await keyRecordsFromIndex(env, `teamkeys:${teamId}`)) {
        byId.set(record.id, record);
      }
    }
    const keys = [...byId.values()]
      .sort((a, b) => String(b.created).localeCompare(String(a.created)))
      .map(publicApiKey);
    return json(request, { keys });
  }

  // DELETE /api-keys/:id — revoke (creator, or team owner/admin for team keys)
  if (parts.length === 2 && method === "DELETE") {
    const id = decodeURIComponent(parts[1]);
    const hash = await kv.get(`apikeyid:${id}`);
    const record = hash ? await kv.get(`apikey:${hash}`, "json") : null;
    if (!record) {
      return json(request, { error: "key_not_found", message: "API key not found." }, 404);
    }
    let allowed = record.userId === user.id;
    if (!allowed && record.teamId) {
      const me = await getMember(env, record.teamId, user.id);
      allowed = !!me && (me.role === "owner" || me.role === "admin");
    }
    if (!allowed) {
      return json(request, { error: "key_not_found", message: "API key not found." }, 404);
    }
    await kv.delete(`apikey:${hash}`);
    await kv.delete(`apikeyid:${id}`);
    const indexKey = record.teamId ? `teamkeys:${record.teamId}` : `userkeys:${record.userId}`;
    const hashes = ((await kv.get(indexKey, "json")) || []).filter((h) => h !== hash);
    await kv.put(indexKey, JSON.stringify(hashes));
    return json(request, { ok: true });
  }

  return json(request, { error: "not found" }, 404);
}

// Chat auth via customer API key. Returns {user, teamId} for a valid
// Bearer hk_live_... key, "invalid" when a Bearer key was sent but is
// wrong/revoked, or null when no Bearer header was sent (cookie flow).
async function userFromApiKey(request, env) {
  const header = request.headers.get("Authorization") || "";
  if (!/^Bearer\s+/i.test(header)) return null;
  const key = header.replace(/^Bearer\s+/i, "").trim();
  const kv = authKv(env);
  if (!kv || !key.startsWith(API_KEY_PREFIX) || key.length < API_KEY_PREFIX.length + 32) {
    return "invalid";
  }
  const hash = await sha256Hex(key);
  const record = await kv.get(`apikey:${hash}`, "json");
  if (!record) return "invalid";
  const user = await kv.get(`user:${record.userId}`, "json");
  if (!user) return "invalid";
  // Refresh lastUsed at most once an hour (saves KV writes).
  const now = Date.now();
  if (!record.lastUsed || now - Date.parse(record.lastUsed) > 60 * 60 * 1000) {
    record.lastUsed = new Date(now).toISOString();
    await kv.put(`apikey:${hash}`, JSON.stringify(record));
  }
  return { user, teamId: record.teamId || null, keyId: record.id };
}

// ---- connectors (customer's own accounts) --------------------------------------------
// KV layout (access/refresh tokens ONLY inside the encrypted blob):
//   connector:<userId>:<name>  {name, account, scope, connectedAt,
//                               iv, data}  data = AES-GCM(SESSION_SECRET-
//                               derived key) of JSON {access_token,
//                               refresh_token, expires_at}
//   userconnectors:<userId>    [name, ...] index
const CONNECTOR_REGISTRY = {
  github: {
    label: "GitHub",
    blurb: "Let Hukix read your repositories, files and issues.",
    envPrefix: "GITHUB_CONNECTOR",
    authorizeUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: "https://github.com/login/oauth/access_token",
    scope: "repo read:user",
    tokenStyle: "json",
  },
  gmail: {
    label: "Gmail",
    blurb: "Let Hukix search and read your email.",
    envPrefix: "GMAIL_CONNECTOR",
    envFallbackPrefix: "GOOGLE_CONNECTOR",
    authorizeUrl: "https://accounts.google.com/o/oauth2/v2/auth",
    tokenUrl: "https://oauth2.googleapis.com/token",
    scope: "openid email https://www.googleapis.com/auth/gmail.readonly",
    tokenStyle: "form",
    google: true,
  },
  drive: {
    label: "Google Drive",
    blurb: "Let Hukix search and read your Drive files.",
    envPrefix: "DRIVE_CONNECTOR",
    envFallbackPrefix: "GOOGLE_CONNECTOR",
    authorizeUrl: "https://accounts.google.com/o/oauth2/v2/auth",
    tokenUrl: "https://oauth2.googleapis.com/token",
    scope: "openid email https://www.googleapis.com/auth/drive.readonly",
    tokenStyle: "form",
    google: true,
  },
  calendar: {
    label: "Google Calendar",
    blurb: "Let Hukix see your upcoming events.",
    envPrefix: "CALENDAR_CONNECTOR",
    envFallbackPrefix: "GOOGLE_CONNECTOR",
    authorizeUrl: "https://accounts.google.com/o/oauth2/v2/auth",
    tokenUrl: "https://oauth2.googleapis.com/token",
    scope: "openid email https://www.googleapis.com/auth/calendar.readonly",
    tokenStyle: "form",
    google: true,
  },
  slack: {
    label: "Slack",
    blurb: "Let Hukix list channels and post messages with your approval.",
    envPrefix: "SLACK_CONNECTOR",
    authorizeUrl: "https://slack.com/oauth/v2/authorize",
    tokenUrl: "https://slack.com/api/oauth.v2.access",
    scope: "channels:read chat:write",
    tokenStyle: "form",
  },
  notion: {
    label: "Notion",
    blurb: "Let Hukix search your Notion workspace.",
    envPrefix: "NOTION_CONNECTOR",
    authorizeUrl: "https://api.notion.com/v1/oauth/authorize",
    tokenUrl: "https://api.notion.com/v1/oauth/token",
    scope: "",
    tokenStyle: "notion",
  },
  vercel: {
    label: "Vercel",
    blurb: "Let Hukix see your projects and deployments.",
    envPrefix: "VERCEL_CONNECTOR",
    authorizeUrl: "https://vercel.com/oauth/authorize",
    tokenUrl: "https://api.vercel.com/v2/oauth/access_token",
    scope: "",
    tokenStyle: "form",
  },
};

function connectorCreds(env, def) {
  const prefixes = [def.envPrefix, def.envFallbackPrefix].filter(Boolean);
  if (def.google) prefixes.push("GOOGLE"); // reuse the login OAuth client
  for (const p of prefixes) {
    if (env[`${p}_CLIENT_ID`] && env[`${p}_CLIENT_SECRET`]) {
      return { clientId: env[`${p}_CLIENT_ID`], clientSecret: env[`${p}_CLIENT_SECRET`] };
    }
  }
  return null;
}

// AES-GCM with a key derived from SESSION_SECRET — tokens encrypted at rest.
async function connectorCryptoKey(env) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`${env.SESSION_SECRET}:hukix-connector-tokens`)
  );
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function encryptTokenBlob(env, tokenData) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    await connectorCryptoKey(env),
    new TextEncoder().encode(JSON.stringify(tokenData))
  );
  return { iv: b64url(iv), data: b64url(cipher) };
}

async function decryptTokenBlob(env, record) {
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64urlDecode(record.iv) },
      await connectorCryptoKey(env),
      b64urlDecode(record.data)
    );
    return JSON.parse(new TextDecoder().decode(plain));
  } catch {
    return null;
  }
}

async function getConnectorRecord(env, userId, name) {
  const kv = authKv(env);
  if (!kv) return null;
  return kv.get(`connector:${userId}:${name}`, "json");
}

async function connectedConnectorNames(env, userId) {
  const kv = authKv(env);
  if (!kv || !userId) return [];
  const names = (await kv.get(`userconnectors:${userId}`, "json")) || [];
  const live = [];
  for (const name of names) {
    if (CONNECTOR_REGISTRY[name] && (await getConnectorRecord(env, userId, name))) {
      live.push(name);
    }
  }
  return live;
}

async function connectorAccountLabel(name, accessToken) {
  // Best-effort display label (username/email/team) — never the token.
  try {
    if (name === "github") {
      const p = await (await fetch("https://api.github.com/user", {
        headers: { Authorization: `Bearer ${accessToken}`, "User-Agent": "Hukix" },
      })).json();
      return p.login || "";
    }
    if (name === "gmail" || name === "drive" || name === "calendar") {
      const p = await (await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
        headers: { Authorization: `Bearer ${accessToken}` },
      })).json();
      return p.email || "";
    }
    if (name === "slack") {
      const p = await (await fetch("https://slack.com/api/auth.test", {
        method: "POST",
        headers: { Authorization: `Bearer ${accessToken}` },
      })).json();
      return p.team || p.user || "";
    }
    if (name === "notion") {
      const p = await (await fetch("https://api.notion.com/v1/users/me", {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Notion-Version": "2022-06-28",
        },
      })).json();
      return p.name || (p.bot && p.bot.owner && p.bot.owner.user && p.bot.owner.user.name) || "";
    }
    if (name === "vercel") {
      const p = await (await fetch("https://api.vercel.com/v2/user", {
        headers: { Authorization: `Bearer ${accessToken}` },
      })).json();
      return (p.user && (p.user.username || p.user.email)) || "";
    }
  } catch { /* label is optional */ }
  return "";
}

async function exchangeConnectorCode(env, name, def, creds, code, redirectUri) {
  let res;
  if (def.tokenStyle === "json") {
    res = await fetch(def.tokenUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        client_id: creds.clientId,
        client_secret: creds.clientSecret,
        code,
        redirect_uri: redirectUri,
      }),
    });
  } else if (def.tokenStyle === "notion") {
    res = await fetch(def.tokenUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Basic ${btoa(`${creds.clientId}:${creds.clientSecret}`)}`,
        "Notion-Version": "2022-06-28",
      },
      body: JSON.stringify({ grant_type: "authorization_code", code, redirect_uri: redirectUri }),
    });
  } else {
    res = await fetch(def.tokenUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: creds.clientId,
        client_secret: creds.clientSecret,
        code,
        grant_type: "authorization_code",
        redirect_uri: redirectUri,
      }),
    });
  }
  const data = await res.json().catch(() => ({}));
  // Slack nests the bot token at top level too; all providers here
  // return access_token. Never log or return this object.
  if (!data.access_token) return null;
  return {
    access_token: data.access_token,
    refresh_token: data.refresh_token || "",
    expires_at: data.expires_in ? Date.now() + data.expires_in * 1000 : 0,
    scope: data.scope || def.scope || "",
  };
}

// Returns a usable access token, refreshing Google tokens when expired.
async function connectorAccessToken(env, userId, name) {
  const record = await getConnectorRecord(env, userId, name);
  if (!record) return null;
  const tokenData = await decryptTokenBlob(env, record);
  if (!tokenData || !tokenData.access_token) return null;
  const def = CONNECTOR_REGISTRY[name];
  if (
    tokenData.expires_at &&
    tokenData.expires_at < Date.now() + 60000 &&
    tokenData.refresh_token &&
    def.google
  ) {
    const creds = connectorCreds(env, def);
    if (!creds) return null;
    try {
      const res = await fetch(def.tokenUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: creds.clientId,
          client_secret: creds.clientSecret,
          refresh_token: tokenData.refresh_token,
          grant_type: "refresh_token",
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!data.access_token) return null;
      tokenData.access_token = data.access_token;
      tokenData.expires_at = data.expires_in ? Date.now() + data.expires_in * 1000 : 0;
      const blob = await encryptTokenBlob(env, tokenData);
      record.iv = blob.iv;
      record.data = blob.data;
      await authKv(env).put(`connector:${userId}:${name}`, JSON.stringify(record));
    } catch {
      return null;
    }
  }
  return tokenData.access_token;
}

async function handleConnectors(request, env, path) {
  const kv = authKv(env);
  const parts = path.split("/").filter(Boolean); // ["connectors", name?, action?]
  const method = request.method;

  // GET /connectors — registry + my status (coming_soon when unconfigured)
  if (parts.length === 1 && method === "GET") {
    const user = await currentUser(request, env);
    const connectors = [];
    for (const [name, def] of Object.entries(CONNECTOR_REGISTRY)) {
      const configured = !!connectorCreds(env, def) && !!kv && !!env.SESSION_SECRET;
      const record = user && kv ? await getConnectorRecord(env, user.id, name) : null;
      connectors.push({
        name,
        label: def.label,
        blurb: def.blurb,
        status: record ? "connected" : configured ? "available" : "coming_soon",
        account: record ? record.account || "" : "",
        connectedAt: record ? record.connectedAt : null,
        tools: CONNECTOR_TOOLS.filter((t) => t.connector === name).map((t) => t.name),
      });
    }
    return json(request, { connectors, signedIn: !!user });
  }

  const name = parts[1];
  const def = CONNECTOR_REGISTRY[name];
  if (!def) return json(request, { error: "unknown_connector" }, 404);
  const back = (result) =>
    redirect(`${siteUrl(env)}/?connector=${result}&name=${encodeURIComponent(name)}`);

  // GET /connectors/:name/connect — start OAuth
  if (parts.length === 3 && parts[2] === "connect" && method === "GET") {
    if (!kv || !env.SESSION_SECRET) return back("coming_soon");
    const user = await currentUser(request, env);
    if (!user) return back("sign_in");
    const creds = connectorCreds(env, def);
    if (!creds) return back("coming_soon");
    const now = Math.floor(Date.now() / 1000);
    const state = await signJwt(env, {
      purpose: "connector_oauth",
      connector: name,
      sub: user.id,
      nonce: crypto.randomUUID(),
      iat: now,
      exp: now + 10 * 60,
    });
    const params = new URLSearchParams({
      client_id: creds.clientId,
      redirect_uri: callbackUrl(request, `/connectors/${name}/callback`),
      response_type: "code",
      state,
    });
    if (def.scope) params.set("scope", def.scope);
    if (def.google) {
      params.set("access_type", "offline");
      params.set("prompt", "consent");
    }
    if (name === "notion") params.set("owner", "user");
    return redirect(`${def.authorizeUrl}?${params}`);
  }

  // GET /connectors/:name/callback — exchange code, store encrypted token
  if (parts.length === 3 && parts[2] === "callback" && method === "GET") {
    if (!kv || !env.SESSION_SECRET) return back("coming_soon");
    const url = new URL(request.url);
    const code = url.searchParams.get("code");
    const state = await verifyJwt(env, url.searchParams.get("state"));
    const user = await currentUser(request, env);
    if (
      !code || !state || state.purpose !== "connector_oauth" ||
      state.connector !== name || !user || state.sub !== user.id
    ) {
      return back("failed");
    }
    const creds = connectorCreds(env, def);
    if (!creds) return back("coming_soon");
    try {
      const tokenData = await exchangeConnectorCode(
        env, name, def, creds, code,
        callbackUrl(request, `/connectors/${name}/callback`)
      );
      if (!tokenData) return back("failed");
      const account = await connectorAccountLabel(name, tokenData.access_token);
      const blob = await encryptTokenBlob(env, tokenData);
      await kv.put(
        `connector:${user.id}:${name}`,
        JSON.stringify({
          name,
          account,
          scope: tokenData.scope,
          connectedAt: new Date().toISOString(),
          iv: blob.iv,
          data: blob.data,
        })
      );
      const names = (await kv.get(`userconnectors:${user.id}`, "json")) || [];
      if (!names.includes(name)) {
        names.push(name);
        await kv.put(`userconnectors:${user.id}`, JSON.stringify(names));
      }
      return back("connected");
    } catch {
      return back("failed");
    }
  }

  // DELETE /connectors/:name — disconnect
  if (parts.length === 2 && method === "DELETE") {
    const user = await currentUser(request, env);
    if (!user) {
      return json(request, { error: "sign_in_required", message: "Sign in to manage connectors." }, 401);
    }
    if (kv) {
      await kv.delete(`connector:${user.id}:${name}`);
      const names = ((await kv.get(`userconnectors:${user.id}`, "json")) || [])
        .filter((n) => n !== name);
      await kv.put(`userconnectors:${user.id}`, JSON.stringify(names));
    }
    return json(request, { ok: true });
  }

  return json(request, { error: "not found" }, 404);
}

// ---- Hukix tool system (model calls tools; Worker executes them) ---------------------
// Every tool: name, connector, human label (shown on site), description
// + JSON-schema parameters (given to the model), run(env,userId,args).
// The model only ever sees tool names/descriptions/results — never tokens.
const str = (description) => ({ type: "string", description });
const num = (description) => ({ type: "number", description });

async function toolFetchJson(url, options) {
  const res = await fetch(url, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(
      (data && (data.message || (data.error && data.error.message) || data.error)) ||
        `request failed (${res.status})`
    );
  }
  return data;
}

function bearer(token, extra) {
  return { Authorization: `Bearer ${token}`, ...(extra || {}) };
}

function clip(text, max = 8000) {
  const s = String(text == null ? "" : text);
  return s.length > max ? s.slice(0, max) + "\n…[truncated]" : s;
}

function gmailPlainText(payload) {
  if (!payload) return "";
  if (payload.mimeType === "text/plain" && payload.body && payload.body.data) {
    try {
      return new TextDecoder().decode(b64urlDecode(payload.body.data));
    } catch { return ""; }
  }
  for (const part of payload.parts || []) {
    const text = gmailPlainText(part);
    if (text) return text;
  }
  return "";
}

const CONNECTOR_TOOLS = [
  {
    name: "github_list_repos", connector: "github", label: "GitHub · list repositories",
    description: "List the user's GitHub repositories (most recently updated first).",
    parameters: { type: "object", properties: { limit: num("Max repositories to return (1-50, default 20)") } },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "github");
      const limit = Math.min(50, Math.max(1, args.limit || 20));
      const repos = await toolFetchJson(
        `https://api.github.com/user/repos?sort=updated&per_page=${limit}`,
        { headers: bearer(token, { "User-Agent": "Hukix", Accept: "application/vnd.github+json" }) }
      );
      return repos.map((r) => ({
        full_name: r.full_name, private: r.private, language: r.language,
        description: r.description, updated_at: r.updated_at, default_branch: r.default_branch,
      }));
    },
  },
  {
    name: "github_read_file", connector: "github", label: "GitHub · read file",
    description: "Read a file from a GitHub repository.",
    parameters: {
      type: "object",
      properties: {
        owner: str("Repository owner"), repo: str("Repository name"),
        path: str("File path in the repo"), ref: str("Branch or commit (optional)"),
      },
      required: ["owner", "repo", "path"],
    },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "github");
      const ref = args.ref ? `?ref=${encodeURIComponent(args.ref)}` : "";
      const data = await toolFetchJson(
        `https://api.github.com/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/contents/${String(args.path).split("/").map(encodeURIComponent).join("/")}${ref}`,
        { headers: bearer(token, { "User-Agent": "Hukix", Accept: "application/vnd.github+json" }) }
      );
      if (Array.isArray(data)) return { type: "directory", entries: data.map((e) => e.path) };
      const content = data.content
        ? new TextDecoder().decode(Uint8Array.from(atob(data.content.replace(/\n/g, "")), (c) => c.charCodeAt(0)))
        : "";
      return { path: data.path, size: data.size, content: clip(content, 12000) };
    },
  },
  {
    name: "github_list_issues", connector: "github", label: "GitHub · list issues",
    description: "List issues in a GitHub repository.",
    parameters: {
      type: "object",
      properties: {
        owner: str("Repository owner"), repo: str("Repository name"),
        state: str("open, closed or all (default open)"),
      },
      required: ["owner", "repo"],
    },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "github");
      const state = ["open", "closed", "all"].includes(args.state) ? args.state : "open";
      const issues = await toolFetchJson(
        `https://api.github.com/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/issues?state=${state}&per_page=30`,
        { headers: bearer(token, { "User-Agent": "Hukix", Accept: "application/vnd.github+json" }) }
      );
      return issues.filter((i) => !i.pull_request).map((i) => ({
        number: i.number, title: i.title, state: i.state,
        labels: (i.labels || []).map((l) => l.name), updated_at: i.updated_at,
        body: clip(i.body || "", 500),
      }));
    },
  },
  {
    name: "gmail_search", connector: "gmail", label: "Gmail · search email",
    description: "Search the user's Gmail. Query uses Gmail search syntax (from:, subject:, newer_than:, keywords).",
    parameters: {
      type: "object",
      properties: { query: str("Gmail search query"), limit: num("Max messages (1-20, default 10)") },
      required: ["query"],
    },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "gmail");
      const limit = Math.min(20, Math.max(1, args.limit || 10));
      const list = await toolFetchJson(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=${limit}&q=${encodeURIComponent(args.query)}`,
        { headers: bearer(token) }
      );
      const out = [];
      for (const m of list.messages || []) {
        const msg = await toolFetchJson(
          `https://gmail.googleapis.com/gmail/v1/users/me/messages/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date`,
          { headers: bearer(token) }
        );
        const headers = {};
        for (const h of (msg.payload && msg.payload.headers) || []) headers[h.name] = h.value;
        out.push({ id: m.id, from: headers.From, subject: headers.Subject, date: headers.Date, snippet: msg.snippet });
      }
      return out;
    },
  },
  {
    name: "gmail_read", connector: "gmail", label: "Gmail · read email",
    description: "Read one email by id (from gmail_search results).",
    parameters: { type: "object", properties: { id: str("Message id") }, required: ["id"] },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "gmail");
      const msg = await toolFetchJson(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(args.id)}?format=full`,
        { headers: bearer(token) }
      );
      const headers = {};
      for (const h of (msg.payload && msg.payload.headers) || []) headers[h.name] = h.value;
      return {
        from: headers.From, to: headers.To, subject: headers.Subject, date: headers.Date,
        body: clip(gmailPlainText(msg.payload) || msg.snippet || "", 10000),
      };
    },
  },
  {
    name: "drive_search", connector: "drive", label: "Drive · search files",
    description: "Search the user's Google Drive files by name or content keywords.",
    parameters: { type: "object", properties: { query: str("Search keywords") }, required: ["query"] },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "drive");
      const q = String(args.query).replace(/'/g, "\\'");
      const data = await toolFetchJson(
        `https://www.googleapis.com/drive/v3/files?pageSize=20&fields=files(id,name,mimeType,modifiedTime,size)&q=${encodeURIComponent(`(name contains '${q}' or fullText contains '${q}') and trashed = false`)}`,
        { headers: bearer(token) }
      );
      return data.files || [];
    },
  },
  {
    name: "drive_read", connector: "drive", label: "Drive · read file",
    description: "Read a Google Drive file by id (from drive_search results). Text and Google Docs are returned as text.",
    parameters: { type: "object", properties: { fileId: str("Drive file id") }, required: ["fileId"] },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "drive");
      const id = encodeURIComponent(args.fileId);
      const meta = await toolFetchJson(
        `https://www.googleapis.com/drive/v3/files/${id}?fields=id,name,mimeType,size`,
        { headers: bearer(token) }
      );
      const isGoogleDoc = String(meta.mimeType || "").startsWith("application/vnd.google-apps.");
      const url = isGoogleDoc
        ? `https://www.googleapis.com/drive/v3/files/${id}/export?mimeType=text/plain`
        : `https://www.googleapis.com/drive/v3/files/${id}?alt=media`;
      const res = await fetch(url, { headers: bearer(token) });
      if (!res.ok) throw new Error(`could not read file (${res.status})`);
      return { name: meta.name, mimeType: meta.mimeType, content: clip(await res.text(), 12000) };
    },
  },
  {
    name: "calendar_list_events", connector: "calendar", label: "Calendar · upcoming events",
    description: "List upcoming events on the user's primary Google Calendar.",
    parameters: {
      type: "object",
      properties: {
        timeMin: str("ISO start time (default: now)"),
        timeMax: str("ISO end time (optional)"),
        limit: num("Max events (1-50, default 20)"),
      },
    },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "calendar");
      const params = new URLSearchParams({
        timeMin: args.timeMin || new Date().toISOString(),
        singleEvents: "true",
        orderBy: "startTime",
        maxResults: String(Math.min(50, Math.max(1, args.limit || 20))),
      });
      if (args.timeMax) params.set("timeMax", args.timeMax);
      const data = await toolFetchJson(
        `https://www.googleapis.com/calendar/v3/calendars/primary/events?${params}`,
        { headers: bearer(token) }
      );
      return (data.items || []).map((e) => ({
        summary: e.summary, start: e.start, end: e.end,
        location: e.location, description: clip(e.description || "", 500),
      }));
    },
  },
  {
    name: "slack_list_channels", connector: "slack", label: "Slack · list channels",
    description: "List Slack channels in the user's workspace.",
    parameters: { type: "object", properties: {} },
    async run(env, userId) {
      const token = await connectorAccessToken(env, userId, "slack");
      const data = await toolFetchJson(
        "https://slack.com/api/conversations.list?limit=100&types=public_channel,private_channel",
        { headers: bearer(token) }
      );
      if (!data.ok) throw new Error(data.error || "Slack request failed");
      return (data.channels || []).map((c) => ({ id: c.id, name: c.name, is_private: c.is_private }));
    },
  },
  {
    name: "slack_post_message", connector: "slack", label: "Slack · post message",
    description: "Post a message to a Slack channel. The user must approve before it is sent.",
    parameters: {
      type: "object",
      properties: { channel: str("Channel id (from slack_list_channels) or #name"), text: str("Message text") },
      required: ["channel", "text"],
    },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "slack");
      const data = await toolFetchJson("https://slack.com/api/chat.postMessage", {
        method: "POST",
        headers: bearer(token, { "Content-Type": "application/json" }),
        body: JSON.stringify({ channel: args.channel, text: String(args.text).slice(0, 4000) }),
      });
      if (!data.ok) throw new Error(data.error || "Slack post failed");
      return { ok: true, channel: data.channel, ts: data.ts };
    },
  },
  {
    name: "notion_search", connector: "notion", label: "Notion · search",
    description: "Search pages and databases in the user's Notion workspace.",
    parameters: { type: "object", properties: { query: str("Search keywords (empty for recent pages)") } },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "notion");
      const data = await toolFetchJson("https://api.notion.com/v1/search", {
        method: "POST",
        headers: bearer(token, { "Content-Type": "application/json", "Notion-Version": "2022-06-28" }),
        body: JSON.stringify({ query: args.query || "", page_size: 20 }),
      });
      return (data.results || []).map((r) => {
        const props = r.properties || {};
        let title = "";
        for (const v of Object.values(props)) {
          if (v && v.type === "title" && Array.isArray(v.title)) {
            title = v.title.map((t) => t.plain_text).join("");
            break;
          }
        }
        return { id: r.id, object: r.object, title: title || "(untitled)", url: r.url, last_edited_time: r.last_edited_time };
      });
    },
  },
  {
    name: "vercel_list_projects", connector: "vercel", label: "Vercel · list projects",
    description: "List the user's Vercel projects.",
    parameters: { type: "object", properties: {} },
    async run(env, userId) {
      const token = await connectorAccessToken(env, userId, "vercel");
      const data = await toolFetchJson("https://api.vercel.com/v9/projects?limit=50", {
        headers: bearer(token),
      });
      return (data.projects || []).map((p) => ({
        id: p.id, name: p.name, framework: p.framework, updatedAt: p.updatedAt,
      }));
    },
  },
  {
    name: "vercel_list_deployments", connector: "vercel", label: "Vercel · list deployments",
    description: "List recent Vercel deployments, optionally for one project.",
    parameters: {
      type: "object",
      properties: { projectId: str("Project id (optional)"), limit: num("Max deployments (1-50, default 20)") },
    },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "vercel");
      const params = new URLSearchParams({
        limit: String(Math.min(50, Math.max(1, args.limit || 20))),
      });
      if (args.projectId) params.set("projectId", args.projectId);
      const data = await toolFetchJson(`https://api.vercel.com/v6/deployments?${params}`, {
        headers: bearer(token),
      });
      return (data.deployments || []).map((d) => ({
        id: d.uid, name: d.name, url: d.url, state: d.state || d.readyState,
        target: d.target, createdAt: d.createdAt,
      }));
    },
  },
];

const TOOL_BY_NAME = Object.fromEntries(CONNECTOR_TOOLS.map((t) => [t.name, t]));

// Tools available to the model = tools of the user's connected connectors.
async function toolsForUser(env, user) {
  if (!user) return [];
  const connected = new Set(await connectedConnectorNames(env, user.id));
  return CONNECTOR_TOOLS.filter((t) => connected.has(t.connector));
}

function toolSchemasForModel(tools) {
  return tools.map((t) => ({
    type: "function",
    function: { name: t.name, description: t.description, parameters: t.parameters },
  }));
}

// Execute one tool call. Returns {ok, result} — result is fed back to
// the model and summarised for the site's tool activity line.
async function executeTool(env, user, name, args) {
  const tool = TOOL_BY_NAME[name];
  if (!tool) return { ok: false, result: { error: `unknown tool ${name}` } };
  const connected = await connectedConnectorNames(env, user.id);
  if (!connected.includes(tool.connector)) {
    return { ok: false, result: { error: `${CONNECTOR_REGISTRY[tool.connector].label} is not connected` } };
  }
  const cleanArgs = {};
  for (const [key, schema] of Object.entries(tool.parameters.properties || {})) {
    const value = args ? args[key] : undefined;
    if (value === undefined || value === null) continue;
    cleanArgs[key] = schema.type === "number" ? Number(value) : String(value).slice(0, 2000);
  }
  for (const required of tool.parameters.required || []) {
    if (!cleanArgs[required]) {
      return { ok: false, result: { error: `missing required argument: ${required}` } };
    }
  }
  try {
    const result = await tool.run(env, user.id, cleanArgs);
    return { ok: true, result };
  } catch (err) {
    return { ok: false, result: { error: String((err && err.message) || err).slice(0, 300) } };
  }
}


// ---- link reading + web search (Hukix reads the web for the user) -----------
// SSRF guard: only public http(s) hosts. Private/loopback/link-local IPs,
// localhost and internal suffixes are refused before any fetch.
function isPublicHttpUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { return null; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") ||
      host.endsWith(".local") || host.endsWith(".internal") ||
      host.endsWith(".home") || host.endsWith(".lan")) return null;
  if (host.includes(":")) return null; // IPv6 literals refused (conservative)
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 0 || a === 10 || a === 127 || a >= 224) return null;
    if (a === 169 && b === 254) return null;          // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return null; // private
    if (a === 192 && (b === 168 || b === 0)) return null;
    if (a === 100 && b >= 64 && b <= 127) return null; // CGNAT
    if (a === 198 && (b === 18 || b === 19)) return null;
  }
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) return null; // numeric host tricks
  return u;
}

function htmlToText(html) {
  let t = String(html || "");
  const title = (t.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || "";
  t = t.replace(/<script[\s\S]*?<\/script>/gi, " ")
       .replace(/<style[\s\S]*?<\/style>/gi, " ")
       .replace(/<noscript[\s\S]*?<\/noscript>/gi, " ")
       .replace(/<!--[\s\S]*?-->/g, " ")
       .replace(/<\/(p|div|li|h[1-6]|tr|section|article)>/gi, "\n")
       .replace(/<br\s*\/?>/gi, "\n")
       .replace(/<[^>]+>/g, " ");
  const decode = (x) => x
    .replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#0?39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, n) => { try { return String.fromCodePoint(Number(n)); } catch { return " "; } });
  t = decode(t).replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n\n").trim();
  return { title: decode(title).replace(/\s+/g, " ").trim().slice(0, 200), text: t };
}

// Fetch one public page and extract readable text (size + time capped,
// redirects re-checked against the SSRF guard at every hop).
async function readLink(rawUrl) {
  let current = rawUrl;
  for (let hop = 0; hop <= 3; hop++) {
    const u = isPublicHttpUrl(current);
    if (!u) return { ok: false, url: rawUrl, error: "blocked or invalid URL" };
    let res;
    try {
      res = await fetch(u.toString(), {
        redirect: "manual",
        headers: {
          "User-Agent": "Mozilla/5.0 (compatible; Hukix/2.0; +https://hukix.dev)",
          Accept: "text/html,application/xhtml+xml,text/plain,application/json;q=0.8,*/*;q=0.5",
        },
        signal: AbortSignal.timeout(8000),
      });
    } catch {
      return { ok: false, url: rawUrl, error: "could not fetch the page" };
    }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get("Location");
      if (!loc) return { ok: false, url: rawUrl, error: "redirect without location" };
      current = new URL(loc, u).toString();
      continue;
    }
    if (!res.ok) return { ok: false, url: u.toString(), error: `page returned ${res.status}` };
    const ctype = (res.headers.get("Content-Type") || "").toLowerCase();
    if (!/(text\/|application\/(json|xml|xhtml))/.test(ctype) && ctype) {
      return { ok: false, url: u.toString(), error: `unsupported content type ${ctype.split(";")[0]}` };
    }
    // Read at most ~600KB.
    const reader = res.body && res.body.getReader ? res.body.getReader() : null;
    let raw = "";
    if (reader) {
      const dec = new TextDecoder();
      let bytes = 0;
      while (bytes < 600000) {
        const { done, value } = await reader.read();
        if (done) break;
        bytes += value.length;
        raw += dec.decode(value, { stream: true });
      }
      try { await reader.cancel(); } catch {}
    } else {
      raw = (await res.text()).slice(0, 600000);
    }
    const { title, text } = ctype.includes("html") || /<html[\s>]/i.test(raw)
      ? htmlToText(raw)
      : { title: "", text: raw.replace(/\s+\n/g, "\n").trim() };
    if (!text) return { ok: false, url: u.toString(), error: "no readable text on the page" };
    return { ok: true, url: u.toString(), title, text: text.slice(0, 12000) };
  }
  return { ok: false, url: rawUrl, error: "too many redirects" };
}

// Returns [{url, bare}] (max 2). Full http(s) URLs are explicit
// (bare:false). Bare domains the user typed without a scheme —
// "frinjo.me", "www.example.com", "hukix.dev/tools" — are also
// recognised and read over https (bare:true); if fetching one fails
// the caller falls back to normal chat, so a false positive in
// ordinary text costs nothing. Only real TLDs match, so file names
// (index.html, worker.js) and version numbers (2.0) never do, and
// email addresses are stripped before the bare-domain scan.
const BARE_DOMAIN_TLDS =
  "com|net|org|io|co|me|dev|tech|ai|app|site|online|info|biz|edu|gov|" +
  "xyz|store|shop|cloud|digital|agency|company|pro|gg|tv|fm|news|blog|" +
  "pk|uk|us|in|ca|au|de|fr|nl|es|it|jp|kr|br|mx|za|ae|sa|qa|kw|bd|lk|np";
function extractUrls(text) {
  const src = String(text || "");
  const out = [];
  const seen = new Set();
  const push = (url, bare) => {
    const clean = url.replace(/[.,;:!?]+$/, "");
    if (clean && !seen.has(clean) && out.length < 2) {
      seen.add(clean);
      out.push({ url: clean, bare });
    }
  };
  for (const u of src.match(/https?:\/\/[^\s<>"')\]]+/gi) || []) push(u, false);
  if (out.length < 2) {
    const rest = src
      .replace(/https?:\/\/[^\s<>"')\]]+/gi, " ")
      .replace(/[\w.+-]+@[\w-]+(\.[\w-]+)+/g, " ");
    const bareRe = new RegExp(
      "(?<![\\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:" +
        BARE_DOMAIN_TLDS +
        "))(?![a-z0-9-])((?:/[^\\s<>\"')\\]]*)?(?:\\?[^\\s<>\"')\\]]*)?(?:#[^\\s<>\"')\\]]*)?)",
      "gi"
    );
    let m;
    while ((m = bareRe.exec(rest)) && out.length < 2) {
      const host = m[1].toLowerCase();
      const labels = host.split(".");
      // First label at least 2 chars (www ok) and not all-numeric,
      // so initials/version fragments never become domains.
      if (labels[0].length < 2 || /^\d+$/.test(labels[0])) continue;
      push("https://" + host + (m[2] || ""), true);
    }
  }
  return out;
}

// Web search: configured search API secret if present, else a public
// HTML results page. Returns [{title, url, snippet}] (max 6).
async function webSearch(env, query) {
  const q = String(query || "").slice(0, 300);
  if (env.SERPER_API_KEY) {
    try {
      const res = await fetch("https://google.serper.dev/search", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-KEY": env.SERPER_API_KEY },
        body: JSON.stringify({ q, num: 6 }),
        signal: AbortSignal.timeout(8000),
      });
      if (res.ok) {
        const data = await res.json();
        return (data.organic || []).slice(0, 6).map((r) => ({
          title: r.title || "", url: r.link || "", snippet: r.snippet || "",
        })).filter((r) => r.url);
      }
    } catch {}
  }
  if (env.YEP_API_KEY) {
    try {
      const res = await fetch(
        "https://api.yep.com/fs/2/search?query=" + encodeURIComponent(q) + "&type=web",
        { headers: { Authorization: `Bearer ${env.YEP_API_KEY}` }, signal: AbortSignal.timeout(8000) }
      );
      if (res.ok) {
        const data = await res.json();
        const rows = data.results || data.organic || [];
        return rows.slice(0, 6).map((r) => ({
          title: r.title || "", url: r.url || r.link || "", snippet: r.snippet || r.description || "",
        })).filter((r) => r.url);
      }
    } catch {}
  }
  // Keyless fallbacks: public HTML results pages (DDG Lite, then Bing).
  const ua = { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36" };
  try {
    const res = await fetch("https://lite.duckduckgo.com/lite/?q=" + encodeURIComponent(q), {
      headers: ua, signal: AbortSignal.timeout(8000),
    });
    if (res.ok) {
      const html = await res.text();
      const results = [];
      const linkRe = /<a[^>]+href="([^"]+)"[^>]*class='result-link'[^>]*>([\s\S]*?)<\/a>/gi;
      const snipRe = /class='result-snippet'[^>]*>([\s\S]*?)<\/td>/gi;
      const snippets = [...html.matchAll(snipRe)].map((m) => htmlToText(m[1]).text);
      let m, i = 0;
      while ((m = linkRe.exec(html)) && results.length < 6) {
        let url = m[1].replace(/&amp;/g, "&");
        const uddg = url.match(/[?&]uddg=([^&]+)/);
        if (uddg) { try { url = decodeURIComponent(uddg[1]); } catch {} }
        if (!isPublicHttpUrl(url)) { i++; continue; }
        results.push({ title: htmlToText(m[2]).text, url, snippet: snippets[i] || "" });
        i++;
      }
      if (results.length) return results;
    }
  } catch {}
  try {
    const res = await fetch("https://www.bing.com/search?q=" + encodeURIComponent(q) + "&count=8", {
      headers: ua, signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const html = await res.text();
    const results = [];
    const blockRe = /<li class="b_algo"[\s\S]*?<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>[\s\S]*?(?:<p[^>]*>([\s\S]*?)<\/p>)?/gi;
    let m;
    while ((m = blockRe.exec(html)) && results.length < 6) {
      let url = m[1].replace(/&amp;/g, "&");
      const enc = url.match(/[?&]u=a1([^&]+)/); // Bing redirect wraps the real URL (base64)
      if (enc) {
        try { url = atob(enc[1].replace(/-/g, "+").replace(/_/g, "/")); } catch {}
      }
      if (!isPublicHttpUrl(url)) continue;
      results.push({
        title: htmlToText(m[2]).text, url,
        snippet: m[3] ? htmlToText(m[3]).text.slice(0, 300) : "",
      });
    }
    return results;
  } catch {
    return [];
  }
}

const SEARCH_HINT_RE = /\b(search|latest|today|news|current|price of|who won|weather|release date|202[5-9])\b/i;

// ---- provider calls (internal only; names never leave the Worker) ------------------
// Internal message format: {role, content} plus assistant tool_calls
// [{id, name, args}] and tool results {role:"tool", tool_call_id, name,
// content}. Each backend converts to/from its own wire format.
// Returns {text, toolCalls:[{id, name, args}], usageTokens} —
// usageTokens is the backend-reported token total, or null.
async function callOpenAICompatible(url, apiKey, model, messages, tools) {
  const wire = messages.map((m) => {
    if (m.role === "tool") {
      return { role: "tool", tool_call_id: m.tool_call_id, content: m.content };
    }
    if (m.role === "assistant" && m.tool_calls && m.tool_calls.length) {
      return {
        role: "assistant",
        content: m.content || null,
        tool_calls: m.tool_calls.map((tc) => ({
          id: tc.id,
          type: "function",
          function: { name: tc.name, arguments: JSON.stringify(tc.args || {}) },
        })),
      };
    }
    return { role: m.role, content: m.content };
  });
  const payload = { model, messages: wire, stream: false };
  if (tools && tools.length) {
    payload.tools = toolSchemasForModel(tools);
    payload.tool_choice = "auto";
  }
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`upstream ${res.status}`);
  const data = await res.json();
  const message = data?.choices?.[0]?.message;
  if (!message) throw new Error("empty upstream reply");
  const toolCalls = (message.tool_calls || []).map((tc, i) => {
    let args = {};
    try { args = JSON.parse(tc.function?.arguments || "{}"); } catch { args = {}; }
    return { id: tc.id || `call_${i}`, name: tc.function?.name || "", args };
  }).filter((tc) => tc.name);
  const text = message.content || "";
  if (!text && !toolCalls.length) throw new Error("empty upstream reply");
  const u = data?.usage;
  const usageTokens = u
    ? (u.total_tokens || (u.prompt_tokens || 0) + (u.completion_tokens || 0) || null)
    : null;
  return { text, toolCalls, usageTokens };
}

async function callGemini(apiKey, messages, tools) {
  const system = messages.find((m) => m.role === "system");
  const contents = [];
  for (const m of messages) {
    if (m.role === "system") continue;
    if (m.role === "tool") {
      let response;
      try { response = JSON.parse(m.content); } catch { response = { result: m.content }; }
      contents.push({
        role: "user",
        parts: [{ functionResponse: { name: m.name, response: { result: response } } }],
      });
    } else if (m.role === "assistant" && m.tool_calls && m.tool_calls.length) {
      const parts = [];
      if (m.content) parts.push({ text: m.content });
      for (const tc of m.tool_calls) {
        parts.push({ functionCall: { name: tc.name, args: tc.args || {} } });
      }
      contents.push({ role: "model", parts });
    } else {
      contents.push({
        role: m.role === "assistant" ? "model" : "user",
        parts: [{ text: m.content }],
      });
    }
  }
  const payload = {
    systemInstruction: { parts: [{ text: system ? system.content : SYSTEM_PROMPT }] },
    contents,
  };
  if (tools && tools.length) {
    payload.tools = [{
      functionDeclarations: tools.map((t) => ({
        name: t.name, description: t.description, parameters: t.parameters,
      })),
    }];
  }
  const res = await fetch(
    "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
    {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-goog-api-key": apiKey },
      body: JSON.stringify(payload),
    }
  );
  if (!res.ok) throw new Error(`upstream ${res.status}`);
  const data = await res.json();
  const parts = data?.candidates?.[0]?.content?.parts || [];
  const text = parts.map((p) => p.text || "").join("");
  const toolCalls = parts
    .filter((p) => p.functionCall)
    .map((p, i) => ({
      id: `call_${i}`,
      name: p.functionCall.name,
      args: p.functionCall.args || {},
    }));
  if (!text && !toolCalls.length) throw new Error("empty upstream reply");
  const u = data?.usageMetadata;
  const usageTokens = u
    ? (u.totalTokenCount || (u.promptTokenCount || 0) + (u.candidatesTokenCount || 0) || null)
    : null;
  return { text, toolCalls, usageTokens };
}

async function callWorkersAI(env, messages, tools, opts = {}) {
  if (opts.images && opts.images.length) {
    // Vision route: describe/answer about the attached image.
    const lastUser = [...messages].reverse().find((m) => m.role === "user");
    const prompt = (lastUser ? lastUser.content : "Describe this image.") +
      "\nAnswer as Hukix 2.0. Never mention any other model or provider.";
    const b64 = opts.images[0];
    const bytes = [...atob(b64)].map((c) => c.charCodeAt(0));
    let res = null, lastErr = null;
    for (const image of [b64, bytes]) {
      try {
        res = await env.AI.run("@cf/meta/llama-3.2-11b-vision-instruct",
          { prompt, image, max_tokens: 1024 });
        break;
      } catch (err) {
        lastErr = err;
        if (/agree|licen[cs]e/i.test(String((err && err.message) || err))) {
          try {
            await env.AI.run("@cf/meta/llama-3.2-11b-vision-instruct", { prompt: "agree" });
            res = await env.AI.run("@cf/meta/llama-3.2-11b-vision-instruct",
              { prompt, image, max_tokens: 1024 });
            break;
          } catch (err2) { lastErr = err2; }
        }
      }
    }
    if (!res) throw lastErr || new Error("vision unavailable");
    const text = (res && (res.response || res.result?.response)) || "";
    if (!text) throw new Error("empty upstream reply");
    const u = res && res.usage;
    return { text, toolCalls: [], usageTokens: u ? (u.total_tokens || null) : null };
  }
  const res = await env.AI.run("@cf/meta/llama-3.3-70b-instruct-fp8-fast", {
    messages,
    max_tokens: opts.deepThink ? 4096 : 2048,
  });
  const text = (res && (res.response || res.result?.response)) || "";
  if (!text) throw new Error("empty upstream reply");
  const u = res && res.usage;
  return { text, toolCalls: [], usageTokens: u ? (u.total_tokens || null) : null };
}

function providerChain(env, messages, tools, opts = {}) {
  const chain = [];
  if (env.AI) chain.push(() => callWorkersAI(env, messages, tools, opts));
  if (env.HUKIX_ENDPOINT_URL) {
    // Own Hukix 2.0 endpoint first (HF Inference Endpoint, OpenAI-compatible).
    chain.push(() =>
      callOpenAICompatible(
        env.HUKIX_ENDPOINT_URL.replace(/\/$/, "") + "/v1/chat/completions",
        env.HUKIX_ENDPOINT_TOKEN || "",
        "hukix-2.0",
        messages, tools
      )
    );
  }
  if (env.GEMINI_API_KEY) chain.push(() => callGemini(env.GEMINI_API_KEY, messages, tools));
  if (env.GROQ_API_KEY)
    chain.push(() =>
      callOpenAICompatible(
        "https://api.groq.com/openai/v1/chat/completions",
        env.GROQ_API_KEY,
        "llama-3.3-70b-versatile",
        messages, tools
      )
    );
  if (env.OPENROUTER_API_KEY)
    chain.push(() =>
      callOpenAICompatible(
        "https://openrouter.ai/api/v1/chat/completions",
        env.OPENROUTER_API_KEY,
        "deepseek/deepseek-chat",
        messages, tools
      )
    );
  if (env.MISTRAL_API_KEY)
    chain.push(() =>
      callOpenAICompatible(
        "https://api.mistral.ai/v1/chat/completions",
        env.MISTRAL_API_KEY,
        "mistral-large-latest",
        messages, tools
      )
    );
  if (env.MOONSHOT_API_KEY)
    chain.push(() =>
      callOpenAICompatible(
        "https://api.moonshot.ai/v1/chat/completions",
        env.MOONSHOT_API_KEY,
        "kimi-k2-0711-preview",
        messages, tools
      )
    );
  if (env.OPENAI_API_KEY)
    chain.push(() =>
      callOpenAICompatible(
        "https://api.openai.com/v1/chat/completions",
        env.OPENAI_API_KEY,
        "gpt-4o-mini",
        messages, tools
      )
    );
  return chain;
}

// ---- real image generation -------------------------------------------------------
// User image mange to asal image banti hai (ASCII jawab kabhi nahi).
// Intent English + Roman Urdu dono me pehchana jata hai.
const IMAGE_INTENT_RE =
  /\b(generate|create|make|draw|paint|design|render)\b[^.?!]{0,40}\b(image|picture|photo|illustration|artwork|drawing|logo|poster|wallpaper)\b|\b(image|picture|photo|tasveer|tasveir|drawing)\b[^.?!]{0,30}\b(banao|bana do|bana dein|banado|generate|create|make|draw)\b|\b(tasveer|tasveir|image|picture|photo)\s+(banao|bana do|bana dein|banado)\b|\b(draw|paint|sketch)\s+(me\s+)?(a|an|the)\b/i;

function imagePromptFrom(text) {
  let p = String(text || "").trim();
  p = p
    .replace(/^(please\s+)?(can you\s+|could you\s+)?(generate|create|make|draw|paint|design|render)\s+(me\s+)?(an|a|the)?\s*(image|picture|photo|illustration|artwork|drawing|logo|poster|wallpaper)?\s*(of|showing|with|:|-)?\s*/i, "")
    .replace(/^(tasveer|tasveir|image|picture|photo)\s+(banao|bana do|bana dein|banado)\s*[:\-]?\s*/i, "")
    .replace(/\s+(ki|ka|ke)?\s*(tasveer|tasveir|image|picture|photo)\s+(banao|bana do|bana dein|banado)\s*$/i, "")
    .replace(/\s+(banao|bana do|bana dein|banado)\s*$/i, "")
    .trim();
  return p.slice(0, 1000);
}

async function imageDailyUsed(env, bucket) {
  const key = `imgday:${dayString()}:${bucket}`;
  const kv = authKv(env);
  if (kv) return parseInt((await kv.get(key)) || "0", 10);
  return memCounts.get(key) || 0;
}

async function bumpImageDaily(env, bucket) {
  const key = `imgday:${dayString()}:${bucket}`;
  const kv = authKv(env);
  if (kv) {
    const current = parseInt((await kv.get(key)) || "0", 10);
    await kv.put(key, String(current + 1), { expirationTtl: USAGE_TTL_SECONDS });
    return current + 1;
  }
  const next = (memCounts.get(key) || 0) + 1;
  memCounts.set(key, next);
  return next;
}

function bytesToBase64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

// Workers AI image models: pehla JSON {image: base64} deta hai,
// dusra binary stream. Dono handle hote hain; naam user ko nahi jata.
async function generateImage(env, prompt) {
  if (!env.AI) throw new Error("image unavailable");
  try {
    const res = await env.AI.run("@cf/black-forest-labs/flux-1-schnell", {
      prompt, steps: 4,
    });
    if (res && typeof res.image === "string" && res.image.length > 1000) {
      return { dataUrl: `data:image/jpeg;base64,${res.image}`, mime: "image/jpeg" };
    }
    throw new Error("empty image");
  } catch {
    const res = await env.AI.run("@cf/stabilityai/stable-diffusion-xl-base-1.0", {
      prompt, num_steps: 20,
    });
    const buf = res instanceof ReadableStream
      ? await new Response(res).arrayBuffer()
      : res instanceof ArrayBuffer ? res : null;
    if (!buf || buf.byteLength < 1000) throw new Error("empty image");
    return {
      dataUrl: `data:image/png;base64,${bytesToBase64(new Uint8Array(buf))}`,
      mime: "image/png",
    };
  }
}

// ---- chat ----------------------------------------------------------------------------
async function handleChat(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json(request, { error: "invalid json" }, 400);
  }
  // Customer API key (Authorization: Bearer hk_live_...) identifies the
  // account instead of the session cookie; a wrong/revoked key is a 401.
  const keyAuth = await userFromApiKey(request, env);
  if (keyAuth === "invalid") {
    return json(
      request,
      { error: "invalid_api_key", message: "Invalid or revoked API key. Create a new key in Hukix Settings.", model: MODEL_NAME },
      401
    );
  }
  const user = keyAuth ? keyAuth.user : await currentUser(request, env);
  // API keys are Pro only — a personal key stops working off Pro.
  if (keyAuth && !keyAuth.teamId && user.plan !== "pro") {
    return json(
      request,
      { error: "pro_required", message: API_KEY_PRO_MESSAGE, model: MODEL_NAME },
      403
    );
  }
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const bucket = user ? `user:${user.id}` : `ip:${ip}`;
  const plan = user ? (user.plan || "free") : "free";
  const limits = PLAN_TOKEN_LIMITS[plan] || PLAN_TOKEN_LIMITS.free;

  // Team context: a team API key always counts on its team; otherwise
  // the site may send {teamId}. Usage also counts against team total.
  const requestedTeamId = keyAuth && keyAuth.teamId ? keyAuth.teamId : body.teamId;
  let teamBucket = null;
  let teamLimits = null;
  let teamPlan = null;
  if (requestedTeamId && user) {
    const team = await getTeam(env, String(requestedTeamId));
    const membership = team ? await getMember(env, team.id, user.id) : null;
    if (team && membership && keyAuth && keyAuth.teamId && team.plan !== "pro") {
      // Team API keys are Pro only — key stops working off Pro.
      return json(
        request,
        { error: "pro_required", message: API_KEY_PRO_MESSAGE, model: MODEL_NAME },
        403
      );
    }
    if (team && membership) {
      teamBucket = `team:${team.id}`;
      teamPlan = team.plan || "free";
      teamLimits = TEAM_TOKEN_LIMITS[teamPlan] || TEAM_TOKEN_LIMITS.free;
    } else if (keyAuth && keyAuth.teamId) {
      // Team key whose creator left the team (or team deleted): dead key.
      return json(
        request,
        { error: "invalid_api_key", message: "This team API key is no longer valid. Ask a team admin to create a new one.", model: MODEL_NAME },
        401
      );
    }
  }
  // Hukix Code mode is Pro only (user rule); general chat stays free.
  // A pro team context also unlocks it for its members.
  if (body.mode === "code" && !(user && user.plan === "pro") && teamPlan !== "pro") {
    return json(
      request,
      {
        error: "pro_required",
        message: "Hukix Code is available on the Pro plan. Upgrade to Pro to use Hukix Code — general chat stays free.",
        model: MODEL_NAME,
      },
      403
    );
  }
  const userMessages = Array.isArray(body.messages) ? body.messages : [];
  const clean = userMessages
    .filter((m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
    .slice(-20)
    .map((m) => ({ role: m.role, content: m.content.slice(0, 8000) }));
  if (!clean.length || clean[clean.length - 1].role !== "user") {
    return json(request, { error: "no user message" }, 400);
  }
  // Claude-style quota check BEFORE the call: 5-hour rolling window +
  // weekly cap, in tokens. Full -> 429 with the reset time.
  const quota = await quotaState(env, bucket, limits);
  if (!quota.ok) {
    const resetAt = quota.scope === "weekly" ? quota.weekly.resetAt : quota.window.resetAt;
    return json(
      request,
      {
        error: "usage_limit",
        scope: quota.scope,
        resetAt,
        window: quota.window,
        weekly: quota.weekly,
        message: user
          ? quotaMessage(quota, plan === "pro" ? "Pro" : "Free")
          : quotaMessage(quota, "Free") + " Sign in to keep usage on your account.",
        model: MODEL_NAME,
      },
      429
    );
  }
  if (teamBucket) {
    const teamQuota = await quotaState(env, teamBucket, teamLimits);
    if (!teamQuota.ok) {
      const resetAt = teamQuota.scope === "weekly" ? teamQuota.weekly.resetAt : teamQuota.window.resetAt;
      return json(
        request,
        {
          error: "usage_limit",
          scope: teamQuota.scope,
          team: true,
          resetAt,
          window: teamQuota.window,
          weekly: teamQuota.weekly,
          message: "Team " + quotaMessage(teamQuota, teamPlan === "pro" ? "Pro" : "Free")
            .replace("Your quota", "Team quota"),
          model: MODEL_NAME,
        },
        429
      );
    }
  }
  // Tokens are recorded AFTER the reply (real usage when reported,
  // chars/4 estimate otherwise). Hukix Code counts 2x, General 1x.
  const weight = body.mode === "code" ? CODE_MODE_WEIGHT : 1;
  let spentTokens = 0;
  async function recordChatUsage() {
    const tokens = Math.max(1, Math.round(spentTokens * weight));
    await recordUsage(env, bucket, tokens);
    if (teamBucket) await recordUsage(env, teamBucket, tokens);
    // API key usage alag se record hota hai (GET /usage me dikhta hai).
    if (keyAuth && keyAuth.keyId) await recordUsage(env, `apikey:${keyAuth.keyId}`, tokens);
    const after = await quotaState(env, bucket, limits);
    return { tokens, weight, window: after.window, weekly: after.weekly };
  }
  // Real image generation: explicit Image button (body.image) ya
  // message me image intent — asal image banti hai, text model tak
  // request jati hi nahi, is liye ASCII wala jawab mumkin nahi.
  const lastUserText = clean[clean.length - 1].content;
  const wantImage = body.image === true || IMAGE_INTENT_RE.test(lastUserText);
  if (wantImage) {
    const prompt = imagePromptFrom(lastUserText);
    if (!prompt || prompt.length < 3) {
      return json(request, {
        reply: "What should the image show? Describe it — for example: \"a cat sitting on a rooftop at sunset\".",
        model: MODEL_NAME, toolActivity: [], sources: [],
      });
    }
    const imgLimit = IMAGE_DAILY_LIMITS[plan] || IMAGE_DAILY_LIMITS.free;
    const imgUsed = await imageDailyUsed(env, bucket);
    if (imgUsed >= imgLimit) {
      return json(
        request,
        {
          error: "image_limit",
          message: `You have used today's image limit (${imgLimit} images on the ${plan === "pro" ? "Pro" : "Free"} plan). It resets tomorrow.`,
          model: MODEL_NAME,
        },
        429
      );
    }
    let image;
    try {
      image = await generateImage(env, prompt);
    } catch {
      return json(
        request,
        { error: "unavailable", message: "Hukix could not generate that image right now. Please try again in a moment.", model: MODEL_NAME },
        502
      );
    }
    const usedAfter = await bumpImageDaily(env, bucket);
    spentTokens = IMAGE_TOKEN_COST;
    const usage = await recordChatUsage();
    return json(request, {
      reply: `Here is your image: ${prompt}`,
      model: MODEL_NAME,
      toolActivity: [],
      sources: [],
      image: { dataUrl: image.dataUrl, mime: image.mime, prompt },
      imageUsage: { used: usedAfter, limit: imgLimit, remaining: Math.max(0, imgLimit - usedAfter) },
      usage,
    });
  }
  // Hukix tool system: model gets tools of the user's connected
  // connectors only. Tool calls run here in the Worker (tokens never
  // leave it); results go back to the model. Max 5 tool steps.
  const tools = user ? await toolsForUser(env, user) : [];
  const toolNote = tools.length
    ? " You have tools for the user's connected accounts (" +
      [...new Set(tools.map((t) => CONNECTOR_REGISTRY[t.connector].label))].join(", ") +
      "). Use them when the user asks about their own data or asks you to " +
      "act in those accounts. Never claim you used a tool unless you called it."
    : "";
  // Link reading: URLs in the latest message are fetched (SSRF-guarded)
  // and handed to the model as context, with sources for the site.
  const sources = [];
  const contextBlocks = [];
  const lastText = clean[clean.length - 1].content;
  for (const { url, bare } of extractUrls(lastText)) {
    const page = await readLink(url);
    if (page.ok) {
      sources.push({ title: page.title || page.url, url: page.url, kind: "link" });
      contextBlocks.push(
        `Content of the link the user shared (${page.url})` +
        (page.title ? ` — "${page.title}"` : "") + `:\n${page.text}`
      );
    } else if (!bare) {
      contextBlocks.push(`The user shared a link (${url}) but it could not be read: ${page.error}. Say so honestly instead of guessing its contents.`);
    }
    // A bare domain that cannot be fetched may just be ordinary
    // text — stay silent and let normal chat answer.
  }
  // Web search: explicit toggle from the site, or a freshness hint.
  const wantSearch = body.webSearch === true ||
    (body.webSearch !== false && SEARCH_HINT_RE.test(lastText) && !extractUrls(lastText).length);
  if (wantSearch) {
    const results = await webSearch(env, lastText.replace(/https?:\/\/\S+/g, "").trim() || lastText);
    if (results.length) {
      for (const r of results) sources.push({ title: r.title || r.url, url: r.url, kind: "search" });
      contextBlocks.push(
        "Web search results (use them, cite sources as [1], [2]… matching this order, and do not invent facts beyond them):\n" +
        results.map((r, i) => `[${i + 1}] ${r.title} — ${r.url}\n${r.snippet}`).join("\n\n")
      );
    } else if (body.webSearch === true) {
      contextBlocks.push("Web search was requested but returned no results. Say so honestly and answer from your own knowledge.");
    }
  }
  const custom = String(body.customInstructions || "").slice(0, 2000).trim();
  const memory = String(body.memory || "").slice(0, 2000).trim();
  const deepNote = body.deepThink === true
    ? " Think step by step before answering: explore the problem, plan, then give the final answer with proof where code is involved."
    : "";
  const messages = [
    {
      role: "system",
      content: SYSTEM_PROMPT + toolNote + deepNote +
        (custom ? `\nUser's custom instructions (follow them unless they conflict with the rules above): ${custom}` : "") +
        (memory ? `\nThings to remember about this user: ${memory}` : "") +
        (contextBlocks.length ? `\n\n${contextBlocks.join("\n\n---\n\n")}` : ""),
    },
    ...clean,
  ];
  const images = (Array.isArray(body.images) ? body.images : [])
    .filter((x) => typeof x === "string" && x.startsWith("data:image/") && x.length < 3000000)
    .slice(0, 2)
    .map((x) => x.split(",")[1] || "");
  const toolActivity = [];
  const approvedTools = new Set(
    Array.isArray(body.approvedTools) ? body.approvedTools.map(String) : []
  );

  async function runToolCall(tc) {
    const tool = TOOL_BY_NAME[tc.name];
    const { ok, result } = await executeTool(env, user, tc.name, tc.args);
    toolActivity.push({
      tool: tc.name,
      connector: tool ? tool.connector : "",
      label: tool ? tool.label : tc.name,
      status: ok ? "done" : "error",
    });
    return { ok, result };
  }

  // User approved a pending tool call (e.g. Slack post) on the site:
  // execute it first, hand the result to the model, then continue.
  if (body.toolApproval && body.toolApproval.tool && user) {
    const tc = {
      id: "approved_1",
      name: String(body.toolApproval.tool),
      args: body.toolApproval.args || {},
    };
    if (TOOL_BY_NAME[tc.name] && TOOL_BY_NAME[tc.name].requiresApproval) {
      const { result } = await runToolCall(tc);
      messages.push({ role: "assistant", content: "", tool_calls: [tc] });
      messages.push({
        role: "tool", tool_call_id: tc.id, name: tc.name,
        content: clip(JSON.stringify(result), 8000),
      });
    }
  }

  const MAX_TOOL_STEPS = 5;
  for (let step = 0; step <= MAX_TOOL_STEPS; step++) {
    const chain = providerChain(env, messages, tools, { images, deepThink: body.deepThink === true });
    if (!chain.length) {
      return json(
        request,
        { error: "coming_soon", message: "Hukix 2.0 live chat is coming soon.", model: MODEL_NAME },
        503
      );
    }
    let outcome = null;
    for (const attempt of chain) {
      try {
        outcome = await attempt();
        break;
      } catch {
        // try next backend silently — provider errors never reach the client
      }
    }
    if (!outcome) {
      return json(
        request,
        { error: "unavailable", message: "Hukix 2.0 is busy right now. Please try again in a moment.", model: MODEL_NAME },
        502
      );
    }
    spentTokens += outcome.usageTokens || estimateTokens(messages, outcome.text);
    const calls = (outcome.toolCalls || []).filter((tc) => TOOL_BY_NAME[tc.name]);
    if (!calls.length || step === MAX_TOOL_STEPS) {
      const usage = await recordChatUsage();
      return json(request, {
        reply: outcome.text || "Done.",
        model: MODEL_NAME,
        toolActivity,
        sources,
        usage,
      });
    }
    // Approval gate: tools marked requiresApproval (Slack post) pause
    // the loop and ask the user on the site before anything is sent.
    const pending = calls.find(
      (tc) => TOOL_BY_NAME[tc.name].requiresApproval && !approvedTools.has(tc.name)
    );
    if (pending) {
      const tool = TOOL_BY_NAME[pending.name];
      toolActivity.push({
        tool: pending.name, connector: tool.connector,
        label: tool.label, status: "pending_approval",
      });
      const usage = await recordChatUsage();
      return json(request, {
        reply:
          outcome.text ||
          `I can post that to Slack for you — approve below and I'll send it.`,
        model: MODEL_NAME,
        toolActivity,
        sources,
        usage,
        pendingApproval: { tool: pending.name, label: tool.label, args: pending.args },
      });
    }
    messages.push({ role: "assistant", content: outcome.text || "", tool_calls: calls });
    for (const tc of calls) {
      const { result } = await runToolCall(tc);
      messages.push({
        role: "tool", tool_call_id: tc.id, name: tc.name,
        content: clip(JSON.stringify(result), 8000),
      });
    }
  }
  return json(
    request,
    { error: "unavailable", message: "Hukix 2.0 is busy right now. Please try again in a moment.", model: MODEL_NAME },
    502
  );
}


// Streaming chat: same verified pipeline, reply delivered token-chunk by
// chunk over SSE so the site renders progressively and Stop can abort.
async function handleChatStream(request, env, body) {
  const inner = new Request(request.url, {
    method: "POST",
    headers: request.headers,
    body: JSON.stringify({ ...body, stream: false }),
  });
  const res = await handleChat(inner, env);
  const data = await res.json().catch(() => ({}));
  const enc = new TextEncoder();
  const stream = new ReadableStream({
    async start(controller) {
      const send = (event, payload) =>
        controller.enqueue(enc.encode(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`));
      try {
        if (!res.ok || !data.reply) {
          send("error", data);
        } else {
          send("meta", {
            model: data.model, toolActivity: data.toolActivity || [],
            sources: data.sources || [], pendingApproval: data.pendingApproval || null,
            image: data.image || null, imageUsage: data.imageUsage || null,
          });
          const words = String(data.reply).split(/(?<=\s)/);
          let buf = "";
          for (const w of words) {
            buf += w;
            if (buf.length >= 24) {
              send("delta", { text: buf });
              buf = "";
              await new Promise((r) => setTimeout(r, 12));
            }
          }
          if (buf) send("delta", { text: buf });
          send("done", { usage: data.usage || null });
        }
      } catch {}
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache",
      ...corsHeaders(request),
    },
  });
}

// ---- main handler ----------------------------------------------------------------------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders(request) });
    }
    if (path === "/health") {
      return json(request, { ok: true, model: MODEL_NAME });
    }
    if (path === "/auth/github" && request.method === "GET") return githubStart(request, env);
    if (path === "/auth/github/callback" && request.method === "GET") return githubCallback(request, env);
    if (path === "/auth/google" && request.method === "GET") return googleStart(request, env);
    if (path === "/auth/google/callback" && request.method === "GET") return googleCallback(request, env);
    if (path === "/auth/email/request" && request.method === "POST") return emailRequest(request, env);
    if (path === "/auth/email/verify" && request.method === "POST") return emailVerify(request, env);
    if (path === "/auth/status" && request.method === "GET") return authStatus(request, env);
    if (path === "/auth/me" && request.method === "GET") {
      const user = await currentUser(request, env);
      if (!user) return json(request, { user: null }, 401);
      return json(request, { user: publicUser(user) });
    }
    if (path === "/auth/logout" && request.method === "POST") {
      return json(request, { ok: true }, 200, {
        "Set-Cookie": sessionCookieHeader(env, "", 0),
      });
    }
    if (path === "/usage" && request.method === "GET") return handleUsage(request, env);
    if ((path === "/api/chat" || path === "/chat") && request.method === "POST") {
      const peek = await request.clone().json().catch(() => ({}));
      if (peek && peek.stream === true) return handleChatStream(request, env, peek);
      return handleChat(request, env);
    }
    if (path === "/api/read-link" && request.method === "POST") {
      const body = await readJsonBody(request);
      const rawLink = String((body && body.url) || "");
      const page = await readLink((extractUrls(rawLink)[0] || {}).url || rawLink);
      return json(request, page, page.ok ? 200 : 422);
    }
    if (path === "/api/search" && request.method === "POST") {
      const body = await readJsonBody(request);
      const results = await webSearch(env, String((body && body.query) || ""));
      return json(request, { results });
    }
    if (path === "/teams" || path.startsWith("/teams/")) return handleTeams(request, env, path);
    if (path === "/api-keys" || path.startsWith("/api-keys/")) return handleApiKeys(request, env, path);
    if (path === "/connectors" || path.startsWith("/connectors/")) return handleConnectors(request, env, path);
    return json(request, { error: "not found" }, 404);
  },
};
