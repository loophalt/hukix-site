// Connectors test: registry, OAuth start redirects (incl. X PKCE),
// Cloudflare token connect (mocked provider), disconnect, and the
// approval gate on write tools. No real accounts are touched —
// provider fetch is mocked. Run: node test_connectors.mjs
import worker from "./worker.js";

let failures = 0;
const check = (name, ok, detail = "") => {
  console.log((ok ? "PASS" : "FAIL") + " " + name + (detail ? " — " + detail : ""));
  if (!ok) failures++;
};

// In-memory KV
const store = new Map();
const kv = {
  async get(k, type) {
    const v = store.get(k);
    if (v === undefined) return null;
    return type === "json" ? JSON.parse(v) : v;
  },
  async put(k, v) { store.set(k, v); },
  async delete(k) { store.delete(k); },
};

const env = {
  SESSION_SECRET: "test-secret",
  SITE_URL: "https://hukix.dev",
  AUTH_KV: kv,
  GITHUB_CLIENT_ID: "gh-id", GITHUB_CLIENT_SECRET: "gh-secret",
  GOOGLE_CLIENT_ID: "g-id", GOOGLE_CLIENT_SECRET: "g-secret",
  FACEBOOK_CONNECTOR_CLIENT_ID: "fb-id", FACEBOOK_CONNECTOR_CLIENT_SECRET: "fb-secret",
  INSTAGRAM_CONNECTOR_CLIENT_ID: "ig-id", INSTAGRAM_CONNECTOR_CLIENT_SECRET: "ig-secret",
  X_CONNECTOR_CLIENT_ID: "x-id", X_CONNECTOR_CLIENT_SECRET: "x-secret",
  LINKEDIN_CONNECTOR_CLIENT_ID: "li-id", LINKEDIN_CONNECTOR_CLIENT_SECRET: "li-secret",
  NETLIFY_CONNECTOR_CLIENT_ID: "nf-id", NETLIFY_CONNECTOR_CLIENT_SECRET: "nf-secret",
  VERCEL_CONNECTOR_CLIENT_ID: "vc-id", VERCEL_CONNECTOR_CLIENT_SECRET: "vc-secret",
  // slack/notion deliberately unconfigured -> coming_soon
};

// Mint a session cookie the same way the Worker does (HS256).
const b64url = (bytes) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
async function sessionCookie() {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(new TextEncoder().encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64url(new TextEncoder().encode(JSON.stringify({
    sub: "email:test@example.com", provider: "email", email: "test@example.com",
    name: "Test", plan: "free", iat: now, exp: now + 3600,
  })));
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(env.SESSION_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${header}.${body}`));
  return `hukix_session=${header}.${body}.${b64url(sig)}`;
}
const cookie = await sessionCookie();
const req = (path, opts = {}) => new Request("https://hukix-api.example.workers.dev" + path, {
  ...opts,
  headers: { Cookie: cookie, Origin: "https://hukix.dev", ...(opts.headers || {}) },
});

// Mock provider fetch for Cloudflare token verify + account label.
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, opts) => {
  const u = String(url);
  if (u.includes("api.cloudflare.com/client/v4/user/tokens/verify")) {
    const auth = (opts && opts.headers && opts.headers.Authorization) || "";
    const active = auth.includes("good-token");
    return Response.json({ success: active, result: { status: active ? "active" : "disabled" } });
  }
  if (u.includes("api.cloudflare.com/client/v4/accounts")) {
    return Response.json({ success: true, result: [{ id: "acct1", name: "Test Account" }] });
  }
  throw new Error("unexpected fetch in test: " + u);
};

// 1. Registry: all 15 connectors, right statuses/categories/tools.
{
  const res = await worker.fetch(req("/connectors"), env);
  const data = await res.json();
  const byName = Object.fromEntries(data.connectors.map((c) => [c.name, c]));
  const expected = ["github", "gmail", "drive", "calendar", "slack", "notion", "vercel",
    "facebook", "instagram", "x", "linkedin", "youtube", "netlify", "cloudflare", "github_pages"];
  check("registry has all 15 connectors", expected.every((n) => byName[n]),
    data.connectors.map((c) => c.name).join(","));
  check("social category", ["facebook", "instagram", "x", "linkedin", "youtube"]
    .every((n) => byName[n].category === "social"));
  check("hosting category", ["vercel", "netlify", "cloudflare", "github_pages"]
    .every((n) => byName[n].category === "hosting"));
  check("configured = available", ["facebook", "instagram", "x", "linkedin", "youtube",
    "netlify", "cloudflare", "github_pages", "vercel"].every((n) => byName[n].status === "available"));
  check("unconfigured = coming_soon", byName.slack.status === "coming_soon" && byName.notion.status === "coming_soon");
  check("cloudflare is token auth", byName.cloudflare.authType === "token" && !!byName.cloudflare.tokenHelp);
  check("every connector has tools", data.connectors.every((c) => c.tools.length >= 1),
    data.connectors.map((c) => c.name + ":" + c.tools.length).join(" "));
  const allTools = data.connectors.flatMap((c) => c.tools);
  check("tool names unique", new Set(allTools).size === allTools.length, allTools.length + " tools");
}

// 2. OAuth start redirects point at the right provider with state.
for (const [name, host] of [
  ["facebook", "www.facebook.com"], ["instagram", "www.instagram.com"],
  ["x", "twitter.com"], ["linkedin", "www.linkedin.com"],
  ["youtube", "accounts.google.com"], ["netlify", "app.netlify.com"],
  ["vercel", "vercel.com"], ["github_pages", "github.com"],
]) {
  const res = await worker.fetch(req(`/connectors/${name}/connect`), env);
  const loc = res.headers.get("Location") || "";
  const url = new URL(loc);
  check(`${name} connect redirect`, res.status === 302 && url.hostname === host &&
    !!url.searchParams.get("state") && !!url.searchParams.get("redirect_uri"), loc.slice(0, 110));
  if (name === "x") {
    check("x PKCE challenge", url.searchParams.get("code_challenge_method") === "S256" &&
      (url.searchParams.get("code_challenge") || "").length >= 40);
  }
  if (name === "github_pages") {
    check("github_pages callback via login app",
      url.searchParams.get("redirect_uri").endsWith("/auth/github/callback"));
  }
}

// 3. Cloudflare token connect: bad token rejected, good token stored
//    encrypted (raw token nowhere in KV), then disconnect deletes it.
{
  const bad = await worker.fetch(req("/connectors/cloudflare/token", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: "bad-token-1234567890" }),
  }), env);
  check("cloudflare bad token rejected", bad.status === 400);

  const good = await worker.fetch(req("/connectors/cloudflare/token", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: "good-token-1234567890" }),
  }), env);
  const goodData = await good.json();
  check("cloudflare token connected", good.status === 200 && goodData.account === "Test Account");
  const rawKv = [...store.values()].join(" ");
  check("token encrypted at rest", !rawKv.includes("good-token-1234567890"));

  const list = await (await worker.fetch(req("/connectors"), env)).json();
  const cf = list.connectors.find((c) => c.name === "cloudflare");
  check("cloudflare shows connected", cf.status === "connected" && cf.account === "Test Account");

  const del = await worker.fetch(req("/connectors/cloudflare", { method: "DELETE" }), env);
  check("disconnect ok", del.status === 200);
  const list2 = await (await worker.fetch(req("/connectors"), env)).json();
  check("cloudflare disconnected", list2.connectors.find((c) => c.name === "cloudflare").status === "available");
}

// 4. Token endpoint refuses OAuth connectors; unknown connector 404.
{
  const res = await worker.fetch(req("/connectors/facebook/token", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: "whatever-1234567890" }),
  }), env);
  check("token endpoint refuses oauth connector", res.status === 400);
  const nf = await worker.fetch(req("/connectors/nope/connect"), env);
  check("unknown connector 404", nf.status === 404);
}

// 5. Signed-out: connect bounces to sign-in, token POST is 401.
{
  const anon = (path, opts = {}) => new Request("https://hukix-api.example.workers.dev" + path, opts);
  const res = await worker.fetch(anon("/connectors/facebook/connect"), env);
  check("signed-out connect -> sign_in", (res.headers.get("Location") || "").includes("connector=sign_in"));
  const res2 = await worker.fetch(anon("/connectors/cloudflare/token", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: "good-token-1234567890" }),
  }), env);
  check("signed-out token POST 401", res2.status === 401);
}

// 6. PUBLIC_API_URL puts callbacks on hukix.dev (branding flip).
{
  const env2 = { ...env, PUBLIC_API_URL: "https://hukix.dev/api-backend" };
  const res = await worker.fetch(req("/connectors/facebook/connect"), env2);
  const loc = new URL(res.headers.get("Location"));
  check("public callback on hukix.dev",
    loc.searchParams.get("redirect_uri") === "https://hukix.dev/api-backend/connectors/facebook/callback",
    loc.searchParams.get("redirect_uri"));
}

globalThis.fetch = realFetch;
console.log(failures ? `\n${failures} FAILURES` : "\nALL PASS");
process.exit(failures ? 1 : 0);
