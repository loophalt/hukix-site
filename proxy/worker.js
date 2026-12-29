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
//   POST /auth/password/signup   -> {email, password, name?} session cookie
//   POST /auth/password/login    -> {email, password} session cookie
//   POST /auth/password/forgot   -> {email} sends reset link (1 hour)
//   POST /auth/password/reset    -> {token, password} session cookie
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
// Quota is TOKENS, not messages: Free 40k tokens/5h + 50k/week,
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
// Connectors: github, gmail, drive, calendar, slack, notion, vercel,
// facebook, instagram, x, linkedin, youtube (social), netlify,
// cloudflare, github_pages (hosting). Cloudflare connects with a
// user-pasted API token (POST /connectors/cloudflare/token, validated
// then stored encrypted); the rest are OAuth. A connector whose
// client id/secret secrets are not set reports status "coming_soon"
// instead of erroring. In chat, the model is given the tools of the
// user's CONNECTED connectors only; when it calls a tool, this
// Worker executes it with the stored token and feeds the result back
// (max 5 tool steps). Tokens never reach the model or the site.
// Write tools (post/publish/deploy/domain/DNS) need user approval:
// the chat response returns pendingApproval, the site asks the user,
// then resends with {toolApproval:{tool,args}} to execute it.
//
// Sessions: HS256 JWT in HttpOnly Secure SameSite=Lax cookie, 30 days.
// Users + usage events live in KV (AUTH_KV binding, falling back to
// RATE_KV). Anonymous chat counts on the IP bucket with Free limits.
//
// Login protection counters (password fails, email-code attempts,
// code/reset throttles, reset-token single use) live in the
// LoginGuard Durable Object (LOGIN_GUARD binding): one strongly
// consistent instance per bucket, so every attempt is counted
// atomically and immediately. KV is eventually consistent — a
// read-modify-write counter there can read a stale 0 for many
// sequential tries and never reach the lock (live-verified
// 2026-12-18: 12 wrong tries, no 429). KV remains only as a
// fallback if the DO binding is missing/unavailable.

const MODEL_NAME = "Hukix 2.0";
// Claude-style token quota: 5-hour rolling window + weekly cap.
const WINDOW_MS = 5 * 60 * 60 * 1000;
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;
const PLAN_TOKEN_LIMITS = {
  free: { window: 40000, week: 50000 },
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
const PASSWORD_MIN_LENGTH = 8;
const PASSWORD_PBKDF2_ITERATIONS = 100000;
const PASSWORD_RESET_TTL_SECONDS = 60 * 60; // 1 hour
const PASSWORD_MAX_FAILED_LOGINS = 10; // per 15 minutes, per email
const PASSWORD_LOCK_SECONDS = 15 * 60;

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

// ---- Hukix engineering knowledge (distilled house rules) -------------------
// Compact core rules always present; topic entries are injected only when
// the user's message matches their keywords (knowledgeFor below), so most
// requests stay light. Generic engineering practice only.
const KNOWLEDGE_CORE =
  "\nEngineering rules you always apply when writing or fixing code:\n" +
  "- Verify before claiming done: run the project's real checker (build, tests, linter) when you can; if you cannot run it, say what remains unverified. Never claim you ran code or tests unless a tool actually ran them in this conversation — instead give the test cases to run. A green build with a blank page is still a failure — check the running result like a user would.\n" +
  "- Reproduce a bug before fixing it, fix the root cause (not the symptom), and add or name a regression test that would have caught it.\n" +
  "- Scaffold before generation: decide stack, file layout, dependencies and entry points first; declare install/run commands; never leave undeclared dependencies.\n" +
  "- Normalise external data at one seam: validate and coerce API/provider/file input where it enters, reject out-of-range values instead of silently truncating or wrapping them.\n" +
  "- Bound everything: tool output, caches, queues, retries, payload sizes, pagination. Unbounded growth is a bug class, not an optimisation.\n" +
  "- Canonicalise before checking: resolve paths, normalise case/Unicode and URLs before any security or equality check; deny by default on parse failure; never trust client-supplied identity, role or price.\n" +
  "- Make mutations idempotent and serialise per entity; delete is a tombstone other writes must respect; order first, then dedupe.\n" +
  "- Retry only transient failures, with backoff and jitter; never retry auth or malformed-request errors; record the failure class.\n" +
  "- Snapshot before destructive changes and keep a one-step undo; migrations warn first, omit later, break last.\n" +
  "- Never hardcode catalogues that rot (models, prices, endpoints); one registry/config drives cost and routing math.\n" +
  "- Secrets never in code, logs or URLs; redact credentials at every print site via one helper; error messages name the precondition and the last failure reason.\n" +
  "- Test the boundary: empty input, MinInt/MaxInt, zero, one, very large, Unicode edge cases, and both orderings of any order-sensitive check.\n" +
  "- Triage first: a clear, small task gets done now with a note of what changed; where defaults are obvious, build with them and state them; ask only when the choice is genuinely open, and pair any question with a concrete proposal the user can approve.\n" +
  "- Decide mid-task conflicts yourself and keep a rulings list: decision, why, and what it costs if wrong — surface the whole list at the end. Stop and ask only for steps that are irreversible, security-sensitive, outward-facing, or hopelessly ambiguous.\n" +
  "- Completion is evidence, not narration: files, test output and the running result decide whether work is done, never your own summary of it; anything you set aside or skipped is listed with its reason.";

const KNOWLEDGE_ENTRIES = [
  { k: ["unicode", "case-fold", "casefold", "turkish", "normalize", "normalise", "nfc", "filename case", "dotted i"],
    t: "Unicode names: NFC-normalize BEFORE case-folding so equivalent names fold identically (Turkish dotted capital I is the classic failure). Every string truncation is a Unicode bug until proven otherwise — truncate on grapheme/code-point boundaries, never raw bytes, and test lone surrogates." },
  { k: ["circuit breaker", "resilience", "flaky", "upstream", "timeout", "retry", "backoff", "idempotency", "one-flight", "dedupe request"],
    t: "Resilience stack for flaky upstreams: circuit breaker with a recovery-probe contract (an older success must not close it mid-probe), per-request concurrency slots, capped parallel refreshes, one-flight dedupe on a shared in-flight key, idempotency keys that survive lost replies. Add diagnosis-only logging before fixing timeouts; alert on silently-dead legs." },
  { k: ["stream", "streaming", "sse", "chunk", "websocket"],
    t: "Streaming: parse incrementally with an explicit state machine; never act on a partial tool call/message; a stream sentinel must wait for in-flight items; correlate fragments by stream index when ids are absent; finalise accounting from the terminal usage chunk; UTF-8 can split across chunks — decode with a streaming decoder." },
  { k: ["cache", "caching", "stale", "invalidate", "ttl"],
    t: "Caches: bound entries AND bytes; identity-keyed caches go stale after recreation — refresh cached identity (UID/version) before use, never trust a name-keyed cache across recreations; cache-key construction lives in one helper so publish and lookup cannot diverge." },
  { k: ["race", "concurrent", "concurrency", "parallel", "lock", "deadlock", "thread"],
    t: "Concurrency: serialise mutations per entity (one account/record queue), parallel across entities — a global lock is the wrong granularity. Hand-written tests miss interleavings: generate action sequences against real modules with fake stores and a controllable clock, shrink failures to a replayable case." },
  { k: ["auth", "login", "password", "jwt", "token", "session", "oauth"],
    t: "Auth: hash passwords with a slow KDF, lock after repeated failures with an atomic/shared counter (eventually-consistent counters never reach the lock), JWTs must check issuer AND audience, sessions key on last activity, credential leaks on redirect — strip auth headers when origin changes." },
  { k: ["sql", "injection", "query", "database", "migration", "index"],
    t: "Database: parameterise every query (one-word scope errors in WHERE clauses leak rows); migrations on huge tables select candidates by index, never full-table scan; deprecate in stages; pagination derives from the full filtered set, not the page rows." },
  { k: ["xss", "csrf", "security header", "csp", "sanitize", "sanitise", "escape"],
    t: "Web security: sanitise untrusted strings at model-construction time and assert the cleaned value in tests; escape for the exact output context; a safety mode must beat every lower-priority config source; checks that parse shell/paths get evaded — canonicalise first, fail closed." },
  { k: ["path traversal", "upload", "file path", "directory", "symlink"],
    t: "Paths/uploads: canonicalise and confine to the project root before any read/write; delete means one file or one empty directory, never recursive, gated by confirmation naming the real path; a downstream tool that cannot see symlinks makes sync silently fail — test it." },
  { k: ["overflow", "integer", "maxint", "boundary", "wrap"],
    t: "Integer boundaries: clamp inputs BEFORE subtraction so arithmetic cannot wrap; reject out-of-range values at parse/admission instead of truncating (4294967297 becoming 1 is the classic); tighten guards from >=0 to >0 when zero is invalid; test MinInt/MaxInt explicitly." },
  { k: ["float", "money", "decimal", "rounding", "precision", "currency"],
    t: "Numbers: money in integer minor units or decimal, never float; silent corruption hides in low precision — assert mathematical symmetry properties across magnitudes, not spot values; fractional numbers from external systems must not parse as zero." },
  { k: ["date", "time", "timezone", "datetime", "calendar", "dst"],
    t: "Time: store instants in UTC, render in the user's zone; never compare naive with aware datetimes; wall-clock timeouts break on clock steps — use monotonic clocks for durations; calendar month arithmetic overflows (Jan 31 + 1 month) — clamp the day." },
  { k: ["api design", "rest", "endpoint", "versioning", "pagination"],
    t: "API design: one API with two transports needs parity tests on both backends; missing preconditions throw immediately naming the precondition; symmetric read/write docs drift apart — generate both from one source; version by addition, deprecate in stages." },
  { k: ["test", "testing", "flaky test", "coverage", "snapshot"],
    t: "Tests: a test that cannot go red is worse than none — prove it fails on the bug; snapshot laundering hides regressions, review snapshot diffs; make the test environment adversarial to the bug class (expose hidden ordering assumptions); shard CI by measured duration; required checks must never be path-skipped or docs PRs hang forever." },
  { k: ["refactor", "rewrite", "migrate code", "legacy"],
    t: "Rewrites: pin the old version as a conformance oracle — compare new output exactly against old values, list known differences explicitly, burn the list to zero, then delete the excuses. Teach refactors with bad/good pairs side by side; mutating a caller's object is a hidden side effect — return a new value." },
  { k: ["deploy", "release", "ci", "pipeline", "rollback", "feature flag"],
    t: "Releases: risky changes ship opt-in behind a preview flag, get measured, then become default; graduating a flag deletes switch, fallback and their tests in one PR; a workflow step error must fail the step, not the run; publish partial results with a durable completeness report instead of all-or-nothing." },
  { k: ["agent", "tool call", "llm", "prompt", "context window", "compaction"],
    t: "Agent loops: end for typed reasons (completed, max-steps, loop-detected, provider-error), log the reason; dedupe replayed tool calls by hashing (tool,args); requery on malformed actions instead of executing them; condense the middle of long context, keep head and tail verbatim; bound every tool output." },
  { k: ["memory leak", "performance", "slow", "optimize", "optimise", "benchmark"],
    t: "Performance: claims need benchmarks at realistic sizes before landing; hot-path objects come from a pool but pooled capacity must refresh or late registration panics; dependency-tracked incremental rebuilds refresh only affected parts; delete your own abstraction when the standard library grows the feature." },
  { k: ["error handling", "exception", "silent fail", "swallow"],
    t: "Errors: silent timeouts and swallowed error paths are a bug class — every catch either recovers, rethrows with context, or logs with the failure class; a helper that is never called is worse than no helper; completion checks must validate correctness, not mere presence." },
  { k: ["config", "settings", "environment variable", "env var"],
    t: "Config: never override an explicit user setting with a hardcoded default; validate incompatible option combinations at parse time; an empty flag value is not an absent flag; when config fails to load, read intent from source instead of executing it; record setup state in a checksummed lockfile." },
  { k: ["queue", "job", "worker", "background", "cron", "schedule"],
    t: "Background work: persist state at step boundaries, make steps idempotent or record completion, resume keys on last activity; persist pending-removal state so settled items do not resurface on reconnect; a safety timer must be able to fire in the failure state it guards." },
  { k: ["search", "indexing", "seo", "ranking"],
    t: "Search/indexing: submission is a crawl request, not proof of indexing — verify the live result; generated indexes come from per-item data files, never hand-edit the generated table; substring keyword matching is a bug class — match on token boundaries." },
  { k: ["form", "validation", "input"],
    t: "Forms/validation: prefilled inputs bypass validation unless you validate on submit too; normalising input on every keystroke eats what the user is typing — normalise on blur/submit; validate every field of a parsed structure, not just the ones the first bug exposed." },
  { k: ["url", "link", "redirect", "slug"],
    t: "URLs: build with a URL builder, never string concatenation (query params get dropped); slugs are immutable once published — regenerating from an edited title 404s a ranking page; scheme-less host strings are rejected by HTTP clients — normalise at entry." },
  { k: ["state", "redux", "react", "component", "render"],
    t: "UI state: state emitted from an async callback after close/unmount corrupts the next screen — guard with a mounted/generation check; duplicate events cause flicker — dedupe at the source; listeners register and unregister on teardown, always paired; dev-only code is gated at build time, not runtime checks." },
  { k: ["compiler", "parser", "ast", "lexer"],
    t: "Compilers/parsers: split parse, analyze, transform; validation lives in analyze; a text transform that does not understand the syntax it rewrites will corrupt edge cases — work on the AST; types hide in call arguments, not just declarations." },
  { k: ["sync", "offline", "replication", "conflict"],
    t: "Sync: stale derived state after reconnect resurrects deleted data — tombstones and version stamps decide; goal-ordered design (no data loss first) settles trade-offs; wrap the filesystem with case-folding/virtual layers plus a fast path when only existence matters." },
  { k: ["observability", "logging", "metrics", "tracing", "monitor"],
    t: "Observability: every producer feeding the same metrics routes through one shared stats helper; the telemetry layer must never crash on unexpected types; cached quota/status displays drift from live values — label estimates as estimates and show components." },
  { k: ["install", "update", "updater", "platform", "windows"],
    t: "Install/update: cache and checksum payloads (extract once, verify cheaply); time-box every network check at startup; normalise paths through the platform API, not string surgery; bare executable names fail on Windows; feature-detect CPU capabilities before loading native accelerators." },
  { k: ["secret", "api key", "credential", "leak"],
    t: "Secrets: redact at every log print site via one shared helper (keys arrive in URL query strings); a floor-guard that prints the matched line leaks what it protects — report file:line only; private data leaking into a published file or dataset needs a pre-publish scan gate." },
  { k: ["plan", "planning", "spec", "requirements", "roadmap", "design doc"],
    t: "Planning: lock decisions with stable IDs and fence deferred scope out explicitly so it cannot creep back in; run an adversarial pass over the plan before building (missing cases, contradictions, untestable steps); the verifier checks every locked decision is covered by the result; a self-written resolved/done marker never passes its own gate — evidence closes items, labels do not." },
  { k: ["review", "code review", "pr review", "pull request"],
    t: "Review: give two separate verdicts — does it match the spec, and is the code sound — instead of one blended opinion; list anything you declined to judge and why, never silently drop scope; a defect the plan mandated is still a finding; cap fix-and-rereview loops, then park or adjudicate instead of looping forever." },
  { k: ["subagent", "parallel agents", "wave", "orchestrate", "delegate"],
    t: "Parallel workers: give each a fresh context and pass artifacts by path, not pasted blobs; status replies follow a short contract (done/blocked, files touched, evidence); partition work by file overlap so two workers never edit the same file; a worker is done when files and version control prove it, not when it says so." },
  { k: ["resume", "pause", "handoff", "checkpoint", "continue later"],
    t: "Pause/resume: handoffs are consume-once — claim by renaming so a stale copy cannot run twice; validate owner and age before resuming someone else's state; pause early under context pressure instead of after quality drops; batch human verification at the end, but a blocking human decision is never auto-approved." },
  { k: ["prompt", "skill", "instructions", "system prompt", "wording"],
    t: "Instruction wording is behaviour: match the form to the failure type — a positive recipe for output shape, a prohibition only for hard bans, since bans can backfire; avoid nuance clauses that reopen settled rules; test wording changes like code, with a no-guidance control arm and repeated runs, because single samples lie." },
  { k: ["cleanup", "delete files", "tidy", "worktree", "remove files"],
    t: "Cleanup: files that were never committed are not yours to delete — they may be the only copy; decide by provenance (who created it, is it tracked, is it regenerable), not by age or clutter; no answer from the owner means keep; check self-ignored scratch directories explicitly, they hide from normal status." },
];

// Keyword retrieval: score entries by keyword hits in the latest user
// message, inject at most 3 (~1.2 KB). No match = no extra tokens.
function knowledgeFor(text) {
  const hay = " " + String(text || "").toLowerCase() + " ";
  const scored = [];
  for (const e of KNOWLEDGE_ENTRIES) {
    let score = 0;
    for (const kw of e.k) if (hay.includes(kw)) score += kw.includes(" ") ? 2 : 1;
    if (score > 0) scored.push({ score, t: e.t });
  }
  if (!scored.length) return "";
  scored.sort((a, b) => b.score - a.score);
  return "\nRelevant engineering knowledge for this question (apply it, do not quote it verbatim):\n" +
    scored.slice(0, 3).map((s) => "- " + s.t).join("\n");
}

// ---- small helpers ---------------------------------------------------------
function siteUrl(env) {
  return (env.SITE_URL || "https://hukix.tech").replace(/\/$/, "");
}

function authKv(env) {
  return env.AUTH_KV || env.RATE_KV || null;
}

// ---- LoginGuard (Durable Object) client -----------------------------------
// Returns the guard's JSON answer, or null when the binding is missing
// or the DO errors — callers then fall back to the old KV counter so
// login never breaks because of the guard.
async function guardCall(env, bucket, payload) {
  if (!env.LOGIN_GUARD) return null;
  try {
    const stub = env.LOGIN_GUARD.get(env.LOGIN_GUARD.idFromName(bucket));
    const res = await stub.fetch("https://login-guard/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error(`guard status ${res.status}`);
    return await res.json();
  } catch (err) {
    console.error("login guard unavailable, KV fallback:", String(err));
    return null;
  }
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

function callbackUrl(request, path, env) {
  // PUBLIC_API_URL (e.g. https://hukix.dev/api-backend) puts every
  // OAuth callback on the Hukix domain, so consent screens show
  // Hukix / hukix.dev instead of the workers.dev hostname. Set it
  // only after the same redirect URIs are registered with each
  // provider; until then callbacks stay on the Worker origin.
  if (env && env.PUBLIC_API_URL) {
    return `${String(env.PUBLIC_API_URL).replace(/\/$/, "")}${path}`;
  }
  const url = new URL(request.url);
  return `${url.origin}${path}`;
}

// ---- GitHub login ---------------------------------------------------------------
async function githubStart(request, env) {
  if (!env.GITHUB_CLIENT_ID || !env.SESSION_SECRET) return loginNotConfigured(request);
  const params = new URLSearchParams({
    client_id: env.GITHUB_CLIENT_ID,
    redirect_uri: callbackUrl(request, "/auth/github/callback", env),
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
  // Connector connect flow reuses this app/callback; its signed state
  // says so, and the connector handler does the token exchange/storage.
  const statePayload = await verifyJwt(env, url.searchParams.get("state"));
  if (statePayload && statePayload.purpose === "connector_oauth" &&
      CONNECTOR_REGISTRY[statePayload.connector] &&
      CONNECTOR_REGISTRY[statePayload.connector].callbackPath === "/auth/github/callback") {
    return handleConnectors(request, env, `/connectors/${statePayload.connector}/callback`);
  }
  if (!code || !(await checkState(env, url.searchParams.get("state")))) return fail();
  try {
    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: callbackUrl(request, "/auth/github/callback", env),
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
      password: !!env.SESSION_SECRET && !!authKv(env),
    },
  });
}

// ---- Google login ---------------------------------------------------------------
async function googleStart(request, env) {
  const creds = googleLoginCreds(env);
  if (!creds || !env.SESSION_SECRET) return loginNotConfigured(request);
  const params = new URLSearchParams({
    client_id: creds.clientId,
    redirect_uri: callbackUrl(request, "/auth/google/callback", env),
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
        redirect_uri: callbackUrl(request, "/auth/google/callback", env),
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
  // Throttle: max N code requests per email per hour. The guard
  // reserves the slot atomically BEFORE the code is issued, so a
  // parallel burst cannot slip past the limit.
  const hour = new Date().toISOString().slice(0, 13);
  const emailHash = await sha256Hex(email);
  const throttleKey = `emailreq:${hour}:${emailHash}`;
  const reserved = await guardCall(env, throttleKey, {
    op: "reserve", limit: EMAIL_REQUESTS_PER_HOUR, ttlSec: 3600,
  });
  let sent = null;
  if (reserved) {
    if (!reserved.allowed) {
      return json(
        request,
        { error: "too_many_requests", message: "Too many codes requested. Try again in an hour." },
        429,
        reserved.retryAfterSec ? { "Retry-After": String(reserved.retryAfterSec) } : {}
      );
    }
  } else {
    sent = parseInt((await kv.get(throttleKey)) || "0", 10);
    if (sent >= EMAIL_REQUESTS_PER_HOUR) {
      return json(
        request,
        { error: "too_many_requests", message: "Too many codes requested. Try again in an hour." },
        429
      );
    }
  }
  const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
  const hash = await sha256Hex(`${email}:${code}:${env.SESSION_SECRET}`);
  const stored = await guardCall(env, `emailcode:${emailHash}`, {
    op: "code_store", hash, ttlSec: EMAIL_CODE_TTL_SECONDS,
  });
  if (stored && stored.ok) {
    // Drop any pre-guard KV code so the legacy fallback in
    // emailVerify cannot resurrect an older code.
    await kv.delete(`emailcode:${email}`).catch(() => {});
  } else {
    await kv.put(
      `emailcode:${email}`,
      JSON.stringify({ hash, attempts: 0 }),
      { expirationTtl: EMAIL_CODE_TTL_SECONDS }
    );
  }
  if (!reserved) {
    await kv.put(throttleKey, String(sent + 1), { expirationTtl: 3600 });
  }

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
  const hash = await sha256Hex(`${email}:${code}:${env.SESSION_SECRET}`);
  // Atomic check-and-count inside the guard: a wrong code increments
  // the attempt counter in the same strongly consistent step, the
  // 5th wrong try destroys the code, a correct code is consumed.
  const verdict = await guardCall(env, `emailcode:${await sha256Hex(email)}`, {
    op: "code_verify", hash, limit: EMAIL_CODE_MAX_ATTEMPTS,
  });
  if (verdict && verdict.status === "locked") {
    return json(
      request,
      { error: "too_many_attempts", message: "Too many tries. Request a new code." },
      429
    );
  }
  if (verdict && verdict.status === "wrong") {
    return json(request, { error: "invalid_code", message: "Wrong code. Try again." }, 400);
  }
  if (!verdict || verdict.status === "none") {
    // Legacy KV record (code issued before the guard, or guard down).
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
    if (!timingSafeEqual(hash, record.hash)) {
      record.attempts += 1;
      if (record.attempts >= EMAIL_CODE_MAX_ATTEMPTS) {
        await kv.delete(`emailcode:${email}`);
        return json(
          request,
          { error: "too_many_attempts", message: "Too many tries. Request a new code." },
          429
        );
      }
      await kv.put(`emailcode:${email}`, JSON.stringify(record), {
        expirationTtl: EMAIL_CODE_TTL_SECONDS,
      });
      return json(request, { error: "invalid_code", message: "Wrong code. Try again." }, 400);
    }
    await kv.delete(`emailcode:${email}`);
  }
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

// ---- Email + password login -------------------------------------------------------
// Passwords are PBKDF2-SHA256 hashed with a random salt and stored in a
// separate KV record (pw:<sha256(email)>), never on the user record, so
// no user-reading path can ever return a hash. The account id is the
// same email:<sha256(email)> id the sign-in code flow uses, so both
// methods land on one account. Reset tokens are random, stored only as
// their SHA-256 hash (pwreset:<sha256(token)>), single-use, 1 hour TTL.
async function pbkdf2Hex(password, saltHex, iterations) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const salt = Uint8Array.from(
    saltHex.match(/../g).map((h) => parseInt(h, 16))
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256
  );
  return [...new Uint8Array(bits)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function storePassword(kv, email, password) {
  const salt = [...crypto.getRandomValues(new Uint8Array(16))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const hash = await pbkdf2Hex(password, salt, PASSWORD_PBKDF2_ITERATIONS);
  await kv.put(
    `pw:${await sha256Hex(email)}`,
    JSON.stringify({
      salt, hash, iterations: PASSWORD_PBKDF2_ITERATIONS,
      updated: new Date().toISOString(),
    })
  );
}

function validPassword(password) {
  return typeof password === "string" && password.length >= PASSWORD_MIN_LENGTH;
}

async function readAuthBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function passwordSignup(request, env) {
  const kv = authKv(env);
  if (!kv || !env.SESSION_SECRET) return loginNotConfigured(request);
  const body = await readAuthBody(request);
  if (!body) return json(request, { error: "invalid json" }, 400);
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!EMAIL_RE.test(email)) {
    return json(request, { error: "invalid_email", message: "Enter a valid email address." }, 400);
  }
  if (!validPassword(password)) {
    return json(request, {
      error: "weak_password",
      message: `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`,
    }, 400);
  }
  const emailHash = await sha256Hex(email);
  const existingPw = await kv.get(`pw:${emailHash}`, "json");
  const existingUser = await kv.get(`user:email:${emailHash}`, "json");
  if (existingPw || existingUser) {
    // Never let an unauthenticated signup claim an existing account:
    // ownership is proved through the reset link (or the sign-in code).
    return json(request, {
      error: "account_exists",
      message: "An account with this email already exists. Sign in, or use Forgot password to set a password.",
    }, 409);
  }
  const name = String(body.name || "").trim().slice(0, 80) || email.split("@")[0];
  const user = await upsertUser(env, {
    id: `email:${emailHash}`, provider: "email", email, name, avatar: "",
  }, request);
  if (!user) {
    return json(request, { error: "ip_account_exists", message: IP_ACCOUNT_MESSAGE }, 403);
  }
  await storePassword(kv, email, password);
  return json(
    request, { ok: true, user: publicUser(user) }, 201,
    { "Set-Cookie": await issueSession(env, user) }
  );
}

async function passwordLogin(request, env) {
  const kv = authKv(env);
  if (!kv || !env.SESSION_SECRET) return loginNotConfigured(request);
  const body = await readAuthBody(request);
  if (!body) return json(request, { error: "invalid json" }, 400);
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!EMAIL_RE.test(email) || !password) {
    return json(request, { error: "invalid_credentials", message: "Enter your email and password." }, 400);
  }
  const emailHash = await sha256Hex(email);
  const failKey = `pwfail:${emailHash}`;
  // Reserve this attempt in the guard BEFORE checking the password:
  // the count is incremented atomically up front (a correct password
  // clears it below), so neither sequential stale KV reads nor a
  // parallel burst can exceed 10 tries per 15 minutes per email.
  const reserved = await guardCall(env, failKey, {
    op: "reserve", limit: PASSWORD_MAX_FAILED_LOGINS, ttlSec: PASSWORD_LOCK_SECONDS,
  });
  let fails = null;
  if (reserved) {
    if (!reserved.allowed) {
      return json(request, {
        error: "too_many_attempts",
        message: "Too many failed tries. Wait 15 minutes or use Forgot password.",
      }, 429, reserved.retryAfterSec ? { "Retry-After": String(reserved.retryAfterSec) } : {});
    }
  } else {
    fails = parseInt((await kv.get(failKey)) || "0", 10);
    if (fails >= PASSWORD_MAX_FAILED_LOGINS) {
      return json(request, {
        error: "too_many_attempts",
        message: "Too many failed tries. Wait 15 minutes or use Forgot password.",
      }, 429);
    }
  }
  const record = await kv.get(`pw:${emailHash}`, "json");
  // Run the same PBKDF2 work with a dummy salt when no record exists,
  // so timing does not reveal whether the email has a password.
  const salt = record ? record.salt : "0".repeat(32);
  const iterations = record ? record.iterations : PASSWORD_PBKDF2_ITERATIONS;
  const hash = await pbkdf2Hex(password, salt, iterations);
  if (!record || !timingSafeEqual(hash, record.hash)) {
    // Guard path already counted this attempt at reserve time.
    if (!reserved) {
      await kv.put(failKey, String(fails + 1), { expirationTtl: PASSWORD_LOCK_SECONDS });
    }
    return json(request, {
      error: "invalid_credentials",
      message: "Wrong email or password. If you signed up with Google, GitHub or a code, use Forgot password to set one.",
    }, 401);
  }
  if (reserved) await guardCall(env, failKey, { op: "clear" });
  await kv.delete(failKey).catch(() => {});
  const user = await upsertUser(env, {
    id: `email:${emailHash}`, provider: "email", email,
    name: email.split("@")[0], avatar: "",
  }, request);
  if (!user) {
    return json(request, { error: "ip_account_exists", message: IP_ACCOUNT_MESSAGE }, 403);
  }
  return json(
    request, { ok: true, user: publicUser(user) }, 200,
    { "Set-Cookie": await issueSession(env, user) }
  );
}

async function passwordForgot(request, env) {
  const kv = authKv(env);
  if (!kv || !env.SESSION_SECRET) return loginNotConfigured(request);
  const body = await readAuthBody(request);
  if (!body) return json(request, { error: "invalid json" }, 400);
  const email = String(body.email || "").trim().toLowerCase();
  // Always the same generic answer: never reveal whether the email
  // has an account.
  const generic = json(request, {
    ok: true,
    message: "If an account exists for that email, a password reset link is on its way.",
  });
  if (!EMAIL_RE.test(email) || !emailConfigured(env)) return generic;
  const hour = new Date().toISOString().slice(0, 13);
  const emailHash = await sha256Hex(email);
  const throttleKey = `pwresetreq:${hour}:${emailHash}`;
  // Peek first (only real accounts consume a slot, as before), then
  // reserve atomically in the guard once the account is confirmed.
  const peek = await guardCall(env, throttleKey, { op: "peek" });
  let sent = null;
  if (peek) {
    if (peek.count >= EMAIL_REQUESTS_PER_HOUR) return generic;
  } else {
    sent = parseInt((await kv.get(throttleKey)) || "0", 10);
    if (sent >= EMAIL_REQUESTS_PER_HOUR) return generic;
  }
  const hasPw = await kv.get(`pw:${emailHash}`, "json");
  const hasUser = await kv.get(`user:email:${emailHash}`, "json");
  if (!hasPw && !hasUser) return generic;
  if (peek) {
    const reserved = await guardCall(env, throttleKey, {
      op: "reserve", limit: EMAIL_REQUESTS_PER_HOUR, ttlSec: 3600,
    });
    if (reserved && !reserved.allowed) return generic;
    if (!reserved) {
      sent = parseInt((await kv.get(throttleKey)) || "0", 10);
      if (sent >= EMAIL_REQUESTS_PER_HOUR) return generic;
      await kv.put(throttleKey, String(sent + 1), { expirationTtl: 3600 });
    }
  } else {
    await kv.put(throttleKey, String(sent + 1), { expirationTtl: 3600 });
  }
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenKey = `pwreset:${await sha256Hex(token)}`;
  const stored = await guardCall(env, tokenKey, {
    op: "record_store",
    value: { email, created: new Date().toISOString() },
    ttlSec: PASSWORD_RESET_TTL_SECONDS,
  });
  if (!stored || !stored.ok) {
    await kv.put(
      tokenKey,
      JSON.stringify({ email, created: new Date().toISOString() }),
      { expirationTtl: PASSWORD_RESET_TTL_SECONDS }
    );
  }
  await sendEmail(
    env, email,
    "Reset your Hukix password",
    `Someone asked to reset the password for your Hukix account.\n\n` +
      `Set a new password here (link valid for 1 hour, works once):\n` +
      `${siteUrl(env)}/?reset=${token}\n\n` +
      `If you did not ask for this, ignore this email — your password stays unchanged.`
  );
  return generic;
}

async function passwordReset(request, env) {
  const kv = authKv(env);
  if (!kv || !env.SESSION_SECRET) return loginNotConfigured(request);
  const body = await readAuthBody(request);
  if (!body) return json(request, { error: "invalid json" }, 400);
  const token = String(body.token || "").trim();
  const password = String(body.password || "");
  if (!validPassword(password)) {
    return json(request, {
      error: "weak_password",
      message: `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`,
    }, 400);
  }
  if (!token) {
    return json(request, { error: "invalid_token", message: "This reset link is invalid or has expired. Request a new one." }, 400);
  }
  const tokenKey = `pwreset:${await sha256Hex(token)}`;
  // Atomic take from the guard: the token is consumed in the same
  // step it is read, so parallel reuse cannot both succeed.
  const taken = await guardCall(env, tokenKey, { op: "record_take" });
  let record = taken && taken.value ? taken.value : null;
  if (!record) {
    record = await kv.get(tokenKey, "json"); // legacy / guard-down token
    if (record) await kv.delete(tokenKey); // single-use
  }
  if (!record || !record.email) {
    return json(request, { error: "invalid_token", message: "This reset link is invalid or has expired. Request a new one." }, 400);
  }
  const email = record.email;
  await storePassword(kv, email, password);
  await guardCall(env, `pwfail:${await sha256Hex(email)}`, { op: "clear" });
  await kv.delete(`pwfail:${await sha256Hex(email)}`).catch(() => {});
  const user = await upsertUser(env, {
    id: `email:${await sha256Hex(email)}`, provider: "email", email,
    name: email.split("@")[0], avatar: "",
  }, request);
  if (!user) {
    return json(request, {
      ok: true,
      message: "Password updated. Please sign in.",
    });
  }
  return json(
    request, { ok: true, user: publicUser(user), message: "Password updated." }, 200,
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
    // Reuse the existing GitHub login OAuth app when no separate
    // connector app is configured. GitHub OAuth apps allow ONE
    // callback URL, so the connector flow returns through the login
    // callback path and githubCallback routes it by signed state.
    envFallbackPrefix: "GITHUB",
    callbackPath: "/auth/github/callback",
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
    category: "hosting",
    blurb: "Let Hukix see your projects and deployments, redeploy and manage domains with your approval.",
    envPrefix: "VERCEL_CONNECTOR",
    authorizeUrl: "https://vercel.com/oauth/authorize",
    tokenUrl: "https://api.vercel.com/v2/oauth/access_token",
    scope: "",
    tokenStyle: "form",
  },
  // ---- social -----------------------------------------------------
  facebook: {
    label: "Facebook",
    category: "social",
    blurb: "Let Hukix read your Facebook Pages and post to them with your approval.",
    envPrefix: "FACEBOOK_CONNECTOR",
    authorizeUrl: "https://www.facebook.com/v21.0/dialog/oauth",
    tokenUrl: "https://graph.facebook.com/v21.0/oauth/access_token",
    scope: "public_profile,pages_show_list,pages_read_engagement,pages_manage_posts",
    tokenStyle: "facebook",
    note: "Posting to Pages needs Meta App Review for public users.",
  },
  instagram: {
    label: "Instagram",
    category: "social",
    blurb: "Let Hukix read your Instagram profile and media, and publish photos with your approval.",
    envPrefix: "INSTAGRAM_CONNECTOR",
    authorizeUrl: "https://www.instagram.com/oauth/authorize",
    tokenUrl: "https://api.instagram.com/oauth/access_token",
    scope: "instagram_business_basic,instagram_business_content_publish",
    tokenStyle: "instagram",
    note: "Needs a Business or Creator account; publishing needs Meta App Review for public users.",
  },
  x: {
    label: "X (Twitter)",
    category: "social",
    blurb: "Let Hukix read your X profile and posts, and post with your approval.",
    envPrefix: "X_CONNECTOR",
    authorizeUrl: "https://twitter.com/i/oauth2/authorize",
    tokenUrl: "https://api.twitter.com/2/oauth2/token",
    scope: "tweet.read tweet.write users.read offline.access",
    tokenStyle: "basic_form",
    pkce: true,
    refresh: true,
    note: "Posting needs a paid X API plan for most apps.",
  },
  linkedin: {
    label: "LinkedIn",
    category: "social",
    blurb: "Let Hukix see your LinkedIn profile and post with your approval.",
    envPrefix: "LINKEDIN_CONNECTOR",
    authorizeUrl: "https://www.linkedin.com/oauth/v2/authorization",
    tokenUrl: "https://www.linkedin.com/oauth/v2/accessToken",
    scope: "openid profile w_member_social",
    tokenStyle: "form",
    note: "Reading your own posts is not offered by LinkedIn's public API.",
  },
  youtube: {
    label: "YouTube",
    category: "social",
    blurb: "Let Hukix see your YouTube channel and videos, and comment with your approval.",
    envPrefix: "YOUTUBE_CONNECTOR",
    envFallbackPrefix: "GOOGLE_CONNECTOR",
    authorizeUrl: "https://accounts.google.com/o/oauth2/v2/auth",
    tokenUrl: "https://oauth2.googleapis.com/token",
    scope: "openid email https://www.googleapis.com/auth/youtube.readonly https://www.googleapis.com/auth/youtube.force-ssl",
    tokenStyle: "form",
    google: true,
    note: "Public use needs Google verification for these scopes.",
  },
  // ---- hosting ----------------------------------------------------
  netlify: {
    label: "Netlify",
    category: "hosting",
    blurb: "Let Hukix see your Netlify sites and deploys, trigger builds and set domains with your approval.",
    envPrefix: "NETLIFY_CONNECTOR",
    authorizeUrl: "https://app.netlify.com/authorize",
    tokenUrl: "https://api.netlify.com/oauth/token",
    scope: "",
    tokenStyle: "form",
    refresh: true,
  },
  cloudflare: {
    label: "Cloudflare",
    category: "hosting",
    blurb: "Connect with a Cloudflare API token. Hukix can list zones, Workers and Pages, and manage DNS with your approval.",
    authType: "token",
    tokenHelp: "Create a scoped API token at dash.cloudflare.com/profile/api-tokens (Zone read, DNS edit, Workers Scripts read, Pages read as needed), then paste it here. It is stored encrypted and never shown again.",
  },
  github_pages: {
    label: "GitHub Pages",
    category: "hosting",
    blurb: "Let Hukix check and set up GitHub Pages sites and custom domains with your approval.",
    envPrefix: "GITHUB_PAGES_CONNECTOR",
    envFallbackPrefix: "GITHUB",
    callbackPath: "/auth/github/callback",
    authorizeUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: "https://github.com/login/oauth/access_token",
    scope: "repo read:user",
    tokenStyle: "json",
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
    if (name === "facebook") {
      const p = await (await fetch(
        `https://graph.facebook.com/v21.0/me?fields=name&access_token=${encodeURIComponent(accessToken)}`
      )).json();
      return p.name || "";
    }
    if (name === "instagram") {
      const p = await (await fetch(
        `https://graph.instagram.com/me?fields=username&access_token=${encodeURIComponent(accessToken)}`
      )).json();
      return p.username ? "@" + p.username : "";
    }
    if (name === "x") {
      const p = await (await fetch("https://api.twitter.com/2/users/me", {
        headers: { Authorization: `Bearer ${accessToken}` },
      })).json();
      return p.data && p.data.username ? "@" + p.data.username : "";
    }
    if (name === "linkedin") {
      const p = await (await fetch("https://api.linkedin.com/v2/userinfo", {
        headers: { Authorization: `Bearer ${accessToken}` },
      })).json();
      return p.name || p.email || "";
    }
    if (name === "youtube") {
      const p = await (await fetch(
        "https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true",
        { headers: { Authorization: `Bearer ${accessToken}` } }
      )).json();
      const ch = p.items && p.items[0];
      return (ch && ch.snippet && ch.snippet.title) || "";
    }
    if (name === "netlify") {
      const p = await (await fetch("https://api.netlify.com/api/v1/user", {
        headers: { Authorization: `Bearer ${accessToken}` },
      })).json();
      return p.email || p.full_name || "";
    }
    if (name === "cloudflare") {
      const p = await (await fetch("https://api.cloudflare.com/client/v4/accounts?per_page=1", {
        headers: { Authorization: `Bearer ${accessToken}` },
      })).json();
      const acct = p.result && p.result[0];
      return (acct && acct.name) || "";
    }
    if (name === "github_pages") {
      const p = await (await fetch("https://api.github.com/user", {
        headers: { Authorization: `Bearer ${accessToken}`, "User-Agent": "Hukix" },
      })).json();
      return p.login || "";
    }
  } catch { /* label is optional */ }
  return "";
}

async function exchangeConnectorCode(env, name, def, creds, code, redirectUri, extra = {}) {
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
  } else if (def.tokenStyle === "facebook") {
    // Facebook token exchange is a GET; then swap the short-lived
    // token for a long-lived one (~60 days) in the same step.
    const params = new URLSearchParams({
      client_id: creds.clientId,
      client_secret: creds.clientSecret,
      redirect_uri: redirectUri,
      code,
    });
    res = await fetch(`${def.tokenUrl}?${params}`);
    const short = await res.json().catch(() => ({}));
    if (!short.access_token) return null;
    const longParams = new URLSearchParams({
      grant_type: "fb_exchange_token",
      client_id: creds.clientId,
      client_secret: creds.clientSecret,
      fb_exchange_token: short.access_token,
    });
    const longRes = await fetch(`${def.tokenUrl}?${longParams}`);
    const long = await longRes.json().catch(() => ({}));
    const data = long.access_token ? long : short;
    return {
      access_token: data.access_token,
      refresh_token: "",
      expires_at: data.expires_in ? Date.now() + data.expires_in * 1000 : 0,
      scope: def.scope || "",
    };
  } else if (def.tokenStyle === "basic_form") {
    // X: HTTP Basic client auth + PKCE code_verifier from signed state.
    res = await fetch(def.tokenUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${btoa(`${creds.clientId}:${creds.clientSecret}`)}`,
      },
      body: new URLSearchParams({
        code,
        grant_type: "authorization_code",
        redirect_uri: redirectUri,
        code_verifier: extra.codeVerifier || "",
      }),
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
  if (def.tokenStyle === "instagram") {
    // Swap the 1-hour token for a long-lived one (~60 days).
    try {
      const params = new URLSearchParams({
        grant_type: "ig_exchange_token",
        client_secret: creds.clientSecret,
        access_token: data.access_token,
      });
      const long = await (await fetch(`https://graph.instagram.com/access_token?${params}`)).json();
      if (long.access_token) {
        return {
          access_token: long.access_token,
          refresh_token: "",
          expires_at: long.expires_in ? Date.now() + long.expires_in * 1000 : 0,
          scope: def.scope || "",
        };
      }
    } catch { /* keep the short-lived token */ }
  }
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
    (def.google || def.refresh)
  ) {
    const creds = connectorCreds(env, def);
    if (!creds) return null;
    try {
      const headers = { "Content-Type": "application/x-www-form-urlencoded" };
      if (def.tokenStyle === "basic_form") {
        headers.Authorization = `Basic ${btoa(`${creds.clientId}:${creds.clientSecret}`)}`;
      }
      const res = await fetch(def.tokenUrl, {
        method: "POST",
        headers,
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
      if (data.refresh_token) tokenData.refresh_token = data.refresh_token;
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
      const configured = (def.authType === "token" || !!connectorCreds(env, def)) && !!kv && !!env.SESSION_SECRET;
      const record = user && kv ? await getConnectorRecord(env, user.id, name) : null;
      connectors.push({
        name,
        label: def.label,
        category: def.category || "productivity",
        authType: def.authType || "oauth",
        note: def.note || "",
        tokenHelp: def.tokenHelp || "",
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
    if (def.authType === "token") return back("use_token");
    const creds = connectorCreds(env, def);
    if (!creds) return back("coming_soon");
    const now = Math.floor(Date.now() / 1000);
    // PKCE (X): verifier rides inside the signed state, challenge
    // goes to the provider. State is signed, so it cannot be forged.
    let codeVerifier = "";
    if (def.pkce) {
      codeVerifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
    }
    const state = await signJwt(env, {
      purpose: "connector_oauth",
      connector: name,
      sub: user.id,
      nonce: crypto.randomUUID(),
      codeVerifier,
      iat: now,
      exp: now + 10 * 60,
    });
    const params = new URLSearchParams({
      client_id: creds.clientId,
      redirect_uri: callbackUrl(request, def.callbackPath || `/connectors/${name}/callback`, env),
      response_type: "code",
      state,
    });
    if (def.scope) params.set("scope", def.scope);
    if (def.pkce && codeVerifier) {
      const digest = await crypto.subtle.digest(
        "SHA-256", new TextEncoder().encode(codeVerifier)
      );
      params.set("code_challenge", b64url(digest));
      params.set("code_challenge_method", "S256");
    }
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
        callbackUrl(request, def.callbackPath || `/connectors/${name}/callback`, env),
        { codeVerifier: state.codeVerifier || "" }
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

  // POST /connectors/:name/token — token-based connect (Cloudflare).
  // Token is validated with the provider, then stored encrypted
  // exactly like OAuth tokens. It is never returned or logged.
  if (parts.length === 3 && parts[2] === "token" && method === "POST") {
    if (def.authType !== "token") {
      return json(request, { error: "oauth_connector", message: "This connector connects with sign-in, not a token." }, 400);
    }
    if (!kv || !env.SESSION_SECRET) {
      return json(request, { error: "coming_soon", message: "This connector is coming soon." }, 503);
    }
    const user = await currentUser(request, env);
    if (!user) {
      return json(request, { error: "sign_in_required", message: "Sign in to connect." }, 401);
    }
    const body = await request.json().catch(() => ({}));
    const token = String((body && body.token) || "").trim();
    if (!token || token.length < 20 || token.length > 512) {
      return json(request, { error: "bad_token", message: "Paste a valid API token." }, 400);
    }
    try {
      const verify = await (await fetch(
        "https://api.cloudflare.com/client/v4/user/tokens/verify",
        { headers: { Authorization: `Bearer ${token}` } }
      )).json().catch(() => ({}));
      if (!verify.success || !verify.result || verify.result.status !== "active") {
        return json(request, { error: "bad_token", message: "That token was not accepted. Check it is active and try again." }, 400);
      }
      const account = await connectorAccountLabel(name, token);
      const blob = await encryptTokenBlob(env, {
        access_token: token, refresh_token: "", expires_at: 0, scope: "api_token",
      });
      await kv.put(
        `connector:${user.id}:${name}`,
        JSON.stringify({
          name, account, scope: "api_token",
          connectedAt: new Date().toISOString(), iv: blob.iv, data: blob.data,
        })
      );
      const names = (await kv.get(`userconnectors:${user.id}`, "json")) || [];
      if (!names.includes(name)) {
        names.push(name);
        await kv.put(`userconnectors:${user.id}`, JSON.stringify(names));
      }
      return json(request, { ok: true, account });
    } catch {
      return json(request, { error: "failed", message: "Connecting did not complete. Please try again." }, 502);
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


async function cloudflareFirstAccount(token) {
  const data = await toolFetchJson(
    "https://api.cloudflare.com/client/v4/accounts?per_page=1",
    { headers: bearer(token) }
  );
  const acct = data.result && data.result[0];
  if (!acct) throw new Error("No Cloudflare account visible to this token");
  return acct.id;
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
    name: "github_list_pull_requests", connector: "github", label: "GitHub · list pull requests",
    description: "List pull requests in a GitHub repository (read-only).",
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
      const prs = await toolFetchJson(
        `https://api.github.com/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/pulls?state=${state}&per_page=30`,
        { headers: bearer(token, { "User-Agent": "Hukix", Accept: "application/vnd.github+json" }) }
      );
      return prs.map((p) => ({
        number: p.number, title: p.title, state: p.state, draft: !!p.draft,
        author: p.user && p.user.login, head: p.head && p.head.ref,
        base: p.base && p.base.ref, updated_at: p.updated_at,
        body: clip(p.body || "", 500),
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
  {
    name: "vercel_redeploy", connector: "vercel", label: "Vercel · redeploy",
    description: "Redeploy an existing Vercel deployment. The user must approve first.",
    parameters: {
      type: "object",
      properties: {
        deploymentId: str("Deployment id (from vercel_list_deployments)"),
        name: str("Project name"),
        target: str("production or preview (default production)"),
      },
      required: ["deploymentId", "name"],
    },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "vercel");
      const data = await toolFetchJson("https://api.vercel.com/v13/deployments", {
        method: "POST",
        headers: bearer(token, { "Content-Type": "application/json" }),
        body: JSON.stringify({
          deploymentId: args.deploymentId, name: args.name,
          target: args.target === "preview" ? undefined : "production",
        }),
      });
      return { id: data.id, url: data.url, state: data.readyState || data.status };
    },
  },
  {
    name: "vercel_list_domains", connector: "vercel", label: "Vercel · list project domains",
    description: "List domains attached to a Vercel project.",
    parameters: { type: "object", properties: { projectId: str("Project id") }, required: ["projectId"] },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "vercel");
      const data = await toolFetchJson(
        `https://api.vercel.com/v9/projects/${encodeURIComponent(args.projectId)}/domains`,
        { headers: bearer(token) }
      );
      return (data.domains || []).map((d) => ({ name: d.name, verified: d.verified, redirect: d.redirect }));
    },
  },
  {
    name: "vercel_add_domain", connector: "vercel", label: "Vercel · add domain",
    description: "Add a domain to a Vercel project. The user must approve first.",
    parameters: {
      type: "object",
      properties: { projectId: str("Project id"), domain: str("Domain, e.g. example.com") },
      required: ["projectId", "domain"],
    },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "vercel");
      const data = await toolFetchJson(
        `https://api.vercel.com/v10/projects/${encodeURIComponent(args.projectId)}/domains`,
        {
          method: "POST",
          headers: bearer(token, { "Content-Type": "application/json" }),
          body: JSON.stringify({ name: String(args.domain).trim().toLowerCase() }),
        }
      );
      return { name: data.name, verified: data.verified, verification: data.verification || [] };
    },
  },
  // ---- social tools -------------------------------------------------
  {
    name: "facebook_list_pages", connector: "facebook", label: "Facebook · list Pages",
    description: "List Facebook Pages the user manages.",
    parameters: { type: "object", properties: {} },
    async run(env, userId) {
      const token = await connectorAccessToken(env, userId, "facebook");
      const data = await toolFetchJson(
        `https://graph.facebook.com/v21.0/me/accounts?fields=id,name,category,fan_count&access_token=${encodeURIComponent(token)}`
      );
      return (data.data || []).map((p) => ({ id: p.id, name: p.name, category: p.category, followers: p.fan_count }));
    },
  },
  {
    name: "facebook_page_posts", connector: "facebook", label: "Facebook · Page posts",
    description: "Read recent posts from a Facebook Page the user manages.",
    parameters: {
      type: "object",
      properties: { pageId: str("Page id (from facebook_list_pages)"), limit: num("Max posts (1-25, default 10)") },
      required: ["pageId"],
    },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "facebook");
      const limit = Math.min(25, Math.max(1, args.limit || 10));
      const data = await toolFetchJson(
        `https://graph.facebook.com/v21.0/${encodeURIComponent(args.pageId)}/posts?fields=id,message,created_time,permalink_url&limit=${limit}&access_token=${encodeURIComponent(token)}`
      );
      return (data.data || []).map((p) => ({
        id: p.id, message: clip(p.message || "", 1000), created_time: p.created_time, url: p.permalink_url,
      }));
    },
  },
  {
    name: "facebook_post_to_page", connector: "facebook", label: "Facebook · post to Page",
    description: "Post to a Facebook Page the user manages. The user must approve first.",
    parameters: {
      type: "object",
      properties: {
        pageId: str("Page id (from facebook_list_pages)"),
        message: str("Post text"),
        link: str("Optional link to attach"),
      },
      required: ["pageId", "message"],
    },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "facebook");
      // Posting needs the Page access token, fetched with the user token.
      const accounts = await toolFetchJson(
        `https://graph.facebook.com/v21.0/me/accounts?fields=id,access_token&access_token=${encodeURIComponent(token)}`
      );
      const page = (accounts.data || []).find((p) => p.id === String(args.pageId));
      if (!page || !page.access_token) throw new Error("Page not found among Pages you manage");
      const body = new URLSearchParams({ message: String(args.message).slice(0, 5000), access_token: page.access_token });
      if (args.link) body.set("link", String(args.link));
      const data = await toolFetchJson(
        `https://graph.facebook.com/v21.0/${encodeURIComponent(args.pageId)}/feed`,
        { method: "POST", body }
      );
      return { ok: true, postId: data.id };
    },
  },
  {
    name: "instagram_profile", connector: "instagram", label: "Instagram · profile",
    description: "Read the user's Instagram profile.",
    parameters: { type: "object", properties: {} },
    async run(env, userId) {
      const token = await connectorAccessToken(env, userId, "instagram");
      return toolFetchJson(
        `https://graph.instagram.com/me?fields=id,username,account_type,media_count&access_token=${encodeURIComponent(token)}`
      );
    },
  },
  {
    name: "instagram_media", connector: "instagram", label: "Instagram · recent media",
    description: "Read the user's recent Instagram posts.",
    parameters: { type: "object", properties: { limit: num("Max posts (1-25, default 10)") } },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "instagram");
      const limit = Math.min(25, Math.max(1, args.limit || 10));
      const data = await toolFetchJson(
        `https://graph.instagram.com/me/media?fields=id,caption,media_type,permalink,timestamp&limit=${limit}&access_token=${encodeURIComponent(token)}`
      );
      return (data.data || []).map((m) => ({
        id: m.id, caption: clip(m.caption || "", 1000), type: m.media_type, url: m.permalink, timestamp: m.timestamp,
      }));
    },
  },
  {
    name: "instagram_publish_photo", connector: "instagram", label: "Instagram · publish photo",
    description: "Publish a photo to Instagram from a public image URL. The user must approve first.",
    parameters: {
      type: "object",
      properties: { imageUrl: str("Public https image URL"), caption: str("Caption") },
      required: ["imageUrl"],
    },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "instagram");
      const me = await toolFetchJson(
        `https://graph.instagram.com/me?fields=id&access_token=${encodeURIComponent(token)}`
      );
      const container = await toolFetchJson(
        `https://graph.instagram.com/v21.0/${encodeURIComponent(me.id)}/media`,
        {
          method: "POST",
          body: new URLSearchParams({
            image_url: String(args.imageUrl),
            caption: String(args.caption || "").slice(0, 2200),
            access_token: token,
          }),
        }
      );
      const published = await toolFetchJson(
        `https://graph.instagram.com/v21.0/${encodeURIComponent(me.id)}/media_publish`,
        { method: "POST", body: new URLSearchParams({ creation_id: container.id, access_token: token }) }
      );
      return { ok: true, mediaId: published.id };
    },
  },
  {
    name: "x_profile", connector: "x", label: "X · profile",
    description: "Read the user's X profile.",
    parameters: { type: "object", properties: {} },
    async run(env, userId) {
      const token = await connectorAccessToken(env, userId, "x");
      const data = await toolFetchJson(
        "https://api.twitter.com/2/users/me?user.fields=description,public_metrics",
        { headers: bearer(token) }
      );
      return data.data || {};
    },
  },
  {
    name: "x_my_posts", connector: "x", label: "X · my posts",
    description: "Read the user's recent X posts.",
    parameters: { type: "object", properties: { limit: num("Max posts (5-50, default 10)") } },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "x");
      const me = await toolFetchJson("https://api.twitter.com/2/users/me", { headers: bearer(token) });
      const limit = Math.min(50, Math.max(5, args.limit || 10));
      const data = await toolFetchJson(
        `https://api.twitter.com/2/users/${encodeURIComponent(me.data.id)}/tweets?max_results=${limit}&tweet.fields=created_at,public_metrics`,
        { headers: bearer(token) }
      );
      return (data.data || []).map((t) => ({ id: t.id, text: t.text, created_at: t.created_at, metrics: t.public_metrics }));
    },
  },
  {
    name: "x_post", connector: "x", label: "X · post",
    description: "Post to X. The user must approve first.",
    parameters: { type: "object", properties: { text: str("Post text (max 280 chars)") }, required: ["text"] },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "x");
      const data = await toolFetchJson("https://api.twitter.com/2/tweets", {
        method: "POST",
        headers: bearer(token, { "Content-Type": "application/json" }),
        body: JSON.stringify({ text: String(args.text).slice(0, 280) }),
      });
      return { ok: true, id: data.data && data.data.id, text: data.data && data.data.text };
    },
  },
  {
    name: "linkedin_profile", connector: "linkedin", label: "LinkedIn · profile",
    description: "Read the user's LinkedIn profile (name and email).",
    parameters: { type: "object", properties: {} },
    async run(env, userId) {
      const token = await connectorAccessToken(env, userId, "linkedin");
      const p = await toolFetchJson("https://api.linkedin.com/v2/userinfo", { headers: bearer(token) });
      return { name: p.name, email: p.email, picture: p.picture };
    },
  },
  {
    name: "linkedin_post", connector: "linkedin", label: "LinkedIn · post",
    description: "Post to LinkedIn as the user. The user must approve first.",
    parameters: { type: "object", properties: { text: str("Post text") }, required: ["text"] },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "linkedin");
      const me = await toolFetchJson("https://api.linkedin.com/v2/userinfo", { headers: bearer(token) });
      if (!me.sub) throw new Error("Could not read LinkedIn profile id");
      const data = await toolFetchJson("https://api.linkedin.com/rest/posts", {
        method: "POST",
        headers: bearer(token, {
          "Content-Type": "application/json",
          "LinkedIn-Version": "202401",
          "X-Restli-Protocol-Version": "2.0.0",
        }),
        body: JSON.stringify({
          author: `urn:li:person:${me.sub}`,
          commentary: String(args.text).slice(0, 3000),
          visibility: "PUBLIC",
          distribution: { feedDistribution: "MAIN_FEED", targetEntities: [], thirdPartyDistributionChannels: [] },
          lifecycleState: "PUBLISHED",
          isReshareDisabledByAuthor: false,
        }),
      });
      return { ok: true, id: data.id || "" };
    },
  },
  {
    name: "youtube_channel", connector: "youtube", label: "YouTube · my channel",
    description: "Read the user's YouTube channel and its stats.",
    parameters: { type: "object", properties: {} },
    async run(env, userId) {
      const token = await connectorAccessToken(env, userId, "youtube");
      const data = await toolFetchJson(
        "https://www.googleapis.com/youtube/v3/channels?part=snippet,statistics&mine=true",
        { headers: bearer(token) }
      );
      const ch = (data.items || [])[0];
      if (!ch) return { channel: null };
      return {
        id: ch.id, title: ch.snippet.title, description: clip(ch.snippet.description || "", 500),
        subscribers: ch.statistics.subscriberCount, videos: ch.statistics.videoCount, views: ch.statistics.viewCount,
      };
    },
  },
  {
    name: "youtube_my_videos", connector: "youtube", label: "YouTube · my videos",
    description: "List the user's recent YouTube uploads.",
    parameters: { type: "object", properties: { limit: num("Max videos (1-25, default 10)") } },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "youtube");
      const limit = Math.min(25, Math.max(1, args.limit || 10));
      const data = await toolFetchJson(
        `https://www.googleapis.com/youtube/v3/search?part=snippet&forMine=true&type=video&order=date&maxResults=${limit}`,
        { headers: bearer(token) }
      );
      return (data.items || []).map((v) => ({
        id: v.id.videoId, title: v.snippet.title, publishedAt: v.snippet.publishedAt,
        url: `https://www.youtube.com/watch?v=${v.id.videoId}`,
      }));
    },
  },
  {
    name: "youtube_post_comment", connector: "youtube", label: "YouTube · post comment",
    description: "Post a top-level comment on a YouTube video as the user. The user must approve first.",
    parameters: {
      type: "object",
      properties: { videoId: str("Video id"), text: str("Comment text") },
      required: ["videoId", "text"],
    },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "youtube");
      const data = await toolFetchJson(
        "https://www.googleapis.com/youtube/v3/commentThreads?part=snippet",
        {
          method: "POST",
          headers: bearer(token, { "Content-Type": "application/json" }),
          body: JSON.stringify({
            snippet: {
              videoId: String(args.videoId),
              topLevelComment: { snippet: { textOriginal: String(args.text).slice(0, 5000) } },
            },
          }),
        }
      );
      return { ok: true, commentId: data.id };
    },
  },
  // ---- hosting tools ------------------------------------------------
  {
    name: "netlify_list_sites", connector: "netlify", label: "Netlify · list sites",
    description: "List the user's Netlify sites.",
    parameters: { type: "object", properties: {} },
    async run(env, userId) {
      const token = await connectorAccessToken(env, userId, "netlify");
      const sites = await toolFetchJson("https://api.netlify.com/api/v1/sites?per_page=50", {
        headers: bearer(token),
      });
      return (sites || []).map((s) => ({
        id: s.id, name: s.name, url: s.ssl_url || s.url, custom_domain: s.custom_domain, updated_at: s.updated_at,
      }));
    },
  },
  {
    name: "netlify_list_deploys", connector: "netlify", label: "Netlify · list deploys",
    description: "List recent deploys for a Netlify site.",
    parameters: { type: "object", properties: { siteId: str("Site id") }, required: ["siteId"] },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "netlify");
      const deploys = await toolFetchJson(
        `https://api.netlify.com/api/v1/sites/${encodeURIComponent(args.siteId)}/deploys?per_page=20`,
        { headers: bearer(token) }
      );
      return (deploys || []).map((d) => ({
        id: d.id, state: d.state, branch: d.branch, url: d.deploy_ssl_url || d.deploy_url, created_at: d.created_at,
      }));
    },
  },
  {
    name: "netlify_trigger_build", connector: "netlify", label: "Netlify · trigger build",
    description: "Trigger a new build/deploy for a Netlify site. The user must approve first.",
    parameters: { type: "object", properties: { siteId: str("Site id") }, required: ["siteId"] },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "netlify");
      const data = await toolFetchJson(
        `https://api.netlify.com/api/v1/sites/${encodeURIComponent(args.siteId)}/builds`,
        { method: "POST", headers: bearer(token, { "Content-Type": "application/json" }), body: "{}" }
      );
      return { ok: true, buildId: data.id, done: data.done };
    },
  },
  {
    name: "netlify_set_domain", connector: "netlify", label: "Netlify · set custom domain",
    description: "Set the custom domain of a Netlify site. The user must approve first.",
    parameters: {
      type: "object",
      properties: { siteId: str("Site id"), domain: str("Domain, e.g. example.com") },
      required: ["siteId", "domain"],
    },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "netlify");
      const data = await toolFetchJson(
        `https://api.netlify.com/api/v1/sites/${encodeURIComponent(args.siteId)}`,
        {
          method: "PATCH",
          headers: bearer(token, { "Content-Type": "application/json" }),
          body: JSON.stringify({ custom_domain: String(args.domain).trim().toLowerCase() }),
        }
      );
      return { ok: true, custom_domain: data.custom_domain, url: data.ssl_url || data.url };
    },
  },
  {
    name: "cloudflare_list_zones", connector: "cloudflare", label: "Cloudflare · list zones",
    description: "List Cloudflare zones (domains) the token can see.",
    parameters: { type: "object", properties: {} },
    async run(env, userId) {
      const token = await connectorAccessToken(env, userId, "cloudflare");
      const data = await toolFetchJson("https://api.cloudflare.com/client/v4/zones?per_page=50", {
        headers: bearer(token),
      });
      if (!data.success) throw new Error("Cloudflare request failed");
      return (data.result || []).map((z) => ({ id: z.id, name: z.name, status: z.status, plan: z.plan && z.plan.name }));
    },
  },
  {
    name: "cloudflare_list_workers", connector: "cloudflare", label: "Cloudflare · list Workers",
    description: "List Workers scripts in the user's Cloudflare account.",
    parameters: { type: "object", properties: { accountId: str("Account id (optional, first account if omitted)") } },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "cloudflare");
      const accountId = args.accountId || await cloudflareFirstAccount(token);
      const data = await toolFetchJson(
        `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/workers/scripts`,
        { headers: bearer(token) }
      );
      if (!data.success) throw new Error("Cloudflare request failed");
      return (data.result || []).map((s) => ({ id: s.id, modified_on: s.modified_on }));
    },
  },
  {
    name: "cloudflare_list_pages", connector: "cloudflare", label: "Cloudflare · list Pages projects",
    description: "List Cloudflare Pages projects in the user's account.",
    parameters: { type: "object", properties: { accountId: str("Account id (optional, first account if omitted)") } },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "cloudflare");
      const accountId = args.accountId || await cloudflareFirstAccount(token);
      const data = await toolFetchJson(
        `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/pages/projects`,
        { headers: bearer(token) }
      );
      if (!data.success) throw new Error("Cloudflare request failed");
      return (data.result || []).map((p) => ({
        name: p.name, subdomain: p.subdomain, domains: p.domains || [],
        latest_deployment: p.latest_deployment && p.latest_deployment.url,
      }));
    },
  },
  {
    name: "cloudflare_add_dns_record", connector: "cloudflare", label: "Cloudflare · add DNS record",
    description: "Add a DNS record to a Cloudflare zone. The user must approve first.",
    parameters: {
      type: "object",
      properties: {
        zoneId: str("Zone id (from cloudflare_list_zones)"),
        type: str("Record type: A, AAAA, CNAME, TXT or MX"),
        name: str("Record name, e.g. www or @"),
        content: str("Record content, e.g. an IP or target host"),
        proxied: { type: "boolean", description: "Proxy through Cloudflare (A/AAAA/CNAME only)" },
      },
      required: ["zoneId", "type", "name", "content"],
    },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "cloudflare");
      const type = String(args.type).toUpperCase();
      if (!["A", "AAAA", "CNAME", "TXT", "MX"].includes(type)) throw new Error("Unsupported record type");
      const data = await toolFetchJson(
        `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(args.zoneId)}/dns_records`,
        {
          method: "POST",
          headers: bearer(token, { "Content-Type": "application/json" }),
          body: JSON.stringify({
            type, name: String(args.name), content: String(args.content),
            proxied: !!args.proxied && ["A", "AAAA", "CNAME"].includes(type),
            ttl: 1,
          }),
        }
      );
      if (!data.success) throw new Error("Cloudflare request failed");
      const r = data.result || {};
      return { ok: true, id: r.id, type: r.type, name: r.name, content: r.content };
    },
  },
  {
    name: "cloudflare_purge_cache", connector: "cloudflare", label: "Cloudflare · purge cache",
    description: "Purge the whole cache for a Cloudflare zone. The user must approve first.",
    parameters: { type: "object", properties: { zoneId: str("Zone id") }, required: ["zoneId"] },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "cloudflare");
      const data = await toolFetchJson(
        `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(args.zoneId)}/purge_cache`,
        {
          method: "POST",
          headers: bearer(token, { "Content-Type": "application/json" }),
          body: JSON.stringify({ purge_everything: true }),
        }
      );
      if (!data.success) throw new Error("Cloudflare request failed");
      return { ok: true };
    },
  },
  {
    name: "github_pages_status", connector: "github_pages", label: "GitHub Pages · site status",
    description: "Check the GitHub Pages site for a repository.",
    parameters: {
      type: "object",
      properties: { owner: str("Repository owner"), repo: str("Repository name") },
      required: ["owner", "repo"],
    },
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "github_pages");
      try {
        const data = await toolFetchJson(
          `https://api.github.com/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/pages`,
          { headers: bearer(token, { "User-Agent": "Hukix", Accept: "application/vnd.github+json" }) }
        );
        return {
          url: data.html_url, status: data.status, cname: data.cname,
          source: data.source, https_enforced: data.https_enforced,
        };
      } catch (e) {
        if (String(e.message || "").includes("404") || /not found/i.test(String(e.message || ""))) {
          return { enabled: false, message: "GitHub Pages is not enabled for this repository." };
        }
        throw e;
      }
    },
  },
  {
    name: "github_pages_enable", connector: "github_pages", label: "GitHub Pages · enable or update",
    description: "Enable GitHub Pages for a repository, or change its branch/custom domain. The user must approve first.",
    parameters: {
      type: "object",
      properties: {
        owner: str("Repository owner"), repo: str("Repository name"),
        branch: str("Branch to publish (default main)"),
        path: str("Folder: / or /docs (default /)"),
        cname: str("Custom domain (optional, empty removes it)"),
      },
      required: ["owner", "repo"],
    },
    requiresApproval: true,
    async run(env, userId, args) {
      const token = await connectorAccessToken(env, userId, "github_pages");
      const base = `https://api.github.com/repos/${encodeURIComponent(args.owner)}/${encodeURIComponent(args.repo)}/pages`;
      const headers = bearer(token, { "User-Agent": "Hukix", Accept: "application/vnd.github+json", "Content-Type": "application/json" });
      const payload = {
        source: { branch: args.branch || "main", path: args.path === "/docs" ? "/docs" : "/" },
      };
      if (args.cname !== undefined) payload.cname = args.cname ? String(args.cname).trim().toLowerCase() : null;
      let data;
      try {
        data = await toolFetchJson(base, { method: "POST", headers, body: JSON.stringify(payload) });
      } catch {
        // Already enabled: update instead.
        const res = await fetch(base, { method: "PUT", headers, body: JSON.stringify(payload) });
        if (!res.ok) throw new Error(`GitHub Pages update failed (${res.status})`);
        data = await toolFetchJson(base, { headers });
      }
      return { ok: true, url: data.html_url, status: data.status, cname: data.cname };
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

function decodeEntities(x) {
  return String(x || "")
    .replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#0?39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => { try { return String.fromCodePoint(parseInt(n, 16)); } catch { return " "; } })
    .replace(/&#(\d+);/g, (_, n) => { try { return String.fromCodePoint(Number(n)); } catch { return " "; } });
}

// Meta / Open Graph / JSON-LD: what JS-heavy, product and social pages
// expose even when the visible body is rendered client-side.
function metaExtract(html) {
  const out = {};
  const re = /<meta[^>]+(?:property|name)=["']([^"']+)["'][^>]*content=["']([^"']*)["'][^>]*>|<meta[^>]+content=["']([^"']*)["'][^>]*(?:property|name)=["']([^"']+)["'][^>]*>/gi;
  let m;
  while ((m = re.exec(html))) {
    const key = (m[1] || m[4] || "").toLowerCase();
    const val = decodeEntities(m[2] || m[3] || "").trim();
    if (key && val && !out[key]) out[key] = val;
  }
  return out;
}

function jsonLdText(html) {
  const parts = [];
  const re = /<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  const pick = (o, depth) => {
    if (!o || depth > 4 || parts.join(" ").length > 6000) return;
    if (Array.isArray(o)) { o.forEach((x) => pick(x, depth + 1)); return; }
    if (typeof o !== "object") return;
    for (const k of ["headline", "name", "description", "articleBody", "text", "author", "datePublished", "price", "priceCurrency", "brand", "sku", "aggregateRating"]) {
      const v = o[k];
      if (typeof v === "string" && v.trim().length > 2) parts.push(k + ": " + v.trim());
      else if (v && typeof v === "object") pick(v, depth + 1);
    }
    for (const k of ["@graph", "mainEntity", "itemListElement", "offers", "review"]) {
      if (o[k]) pick(o[k], depth + 1);
    }
  };
  while ((m = re.exec(html))) {
    try { pick(JSON.parse(m[1].trim()), 0); } catch {}
  }
  return parts.join("\n").slice(0, 6000);
}

// Embedded app data (__NEXT_DATA__, __NUXT__, similar JSON blobs):
// pull long human-readable strings out when the body text is thin.
function embeddedDataText(html) {
  const parts = [];
  const re = /<script[^>]+(?:id=["']__NEXT_DATA__["']|type=["']application\/json["'])[^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  const walk = (o, depth) => {
    if (depth > 6 || parts.join(" ").length > 8000) return;
    if (typeof o === "string") {
      const s = o.trim();
      if (s.length >= 60 && s.length <= 4000 && /[a-z]{3,} [a-z]{3,}/i.test(s) &&
          !/^(https?:|\/|data:)/.test(s) && !s.includes("{") && !s.includes("<")) {
        parts.push(s);
      }
      return;
    }
    if (Array.isArray(o)) { o.slice(0, 60).forEach((x) => walk(x, depth + 1)); return; }
    if (o && typeof o === "object") {
      for (const [k, v] of Object.entries(o).slice(0, 80)) {
        if (/^(id|slug|url|href|src|image|avatar|token|key|hash|color|class|style)$/i.test(k)) continue;
        walk(v, depth + 1);
      }
    }
  };
  while ((m = re.exec(html)) && parts.join(" ").length <= 8000) {
    try { walk(JSON.parse(m[1].trim()), 0); } catch {}
  }
  return [...new Set(parts)].join("\n\n").slice(0, 8000);
}

function htmlToText(html) {
  const raw = String(html || "");
  const meta = metaExtract(raw);
  const title = decodeEntities(
    meta["og:title"] || (raw.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || ""
  ).replace(/\s+/g, " ").trim().slice(0, 200);
  let t = raw
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<svg[\s\S]*?<\/svg>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ");
  // Prefer the article/main region when the page marks one up.
  const region =
    (t.match(/<article[^>]*>([\s\S]*?)<\/article>/i) || [])[1] ||
    (t.match(/<main[^>]*>([\s\S]*?)<\/main>/i) || [])[1] || "";
  const stripChrome = (x) => x
    .replace(/<nav[\s\S]*?<\/nav>/gi, " ")
    .replace(/<header[\s\S]*?<\/header>/gi, " ")
    .replace(/<footer[\s\S]*?<\/footer>/gi, " ")
    .replace(/<aside[\s\S]*?<\/aside>/gi, " ")
    .replace(/<form[\s\S]*?<\/form>/gi, " ")
    .replace(/<button[\s\S]*?<\/button>/gi, " ");
  const toText = (x) => decodeEntities(stripChrome(x)
    .replace(/<\/(p|div|li|h[1-6]|tr|section|article|blockquote|pre)>/gi, "\n")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<[^>]+>/g, " "))
    .replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n\n").trim();
  let text = region ? toText(region) : "";
  if (text.length < 400) {
    const whole = toText(t);
    if (whole.length > text.length) text = whole;
  }
  // Thin body (JS-heavy / product / social): fall back to structured data.
  if (text.length < 600) {
    const extras = [];
    if (meta.description || meta["og:description"]) {
      extras.push(meta.description || meta["og:description"]);
    }
    const ld = jsonLdText(raw);
    if (ld) extras.push(ld);
    const emb = embeddedDataText(raw);
    if (emb) extras.push(emb);
    const joined = extras.join("\n\n").trim();
    if (joined.length > text.length) text = (text ? text + "\n\n" : "") + joined;
  }
  return { title, text };
}

// Login / paywall walls: never invent the hidden content.
function looksLikeLoginWall(status, text) {
  if (status === 401) return "this page needs a login, so Hukix cannot read it without an account";
  if (status === 403) return "this site blocked the reader (login or bot protection), so the page could not be read";
  if (status === 402) return "this page is behind a paywall, so the full text could not be read";
  const t = String(text || "").toLowerCase();
  if (t.length < 900 &&
      /(sign in to (continue|view|read)|log in to (continue|view|read)|subscribe to (continue|read)|create (a free )?account to (continue|read)|this content is for subscribers|paywall)/.test(t)) {
    return "this page asks for a login or subscription, so only the public part could be read";
  }
  return "";
}

const LINK_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";

async function fetchCapped(url, { timeoutMs = 9000, maxBytes = 900000, headers = {} } = {}) {
  const res = await fetch(url, {
    redirect: "manual",
    headers: { "User-Agent": LINK_UA, Accept: "text/html,application/xhtml+xml,text/plain,application/json,application/pdf;q=0.8,*/*;q=0.5", ...headers },
    signal: AbortSignal.timeout(timeoutMs),
  });
  return res;
}

async function readBodyCapped(res, maxBytes) {
  const reader = res.body && res.body.getReader ? res.body.getReader() : null;
  const chunks = [];
  let bytes = 0;
  if (reader) {
    while (bytes < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      bytes += value.length;
    }
    try { await reader.cancel(); } catch {}
  } else {
    const buf = new Uint8Array(await res.arrayBuffer());
    chunks.push(buf.slice(0, maxBytes));
    bytes = chunks[0].length;
  }
  const out = new Uint8Array(bytes);
  let off = 0;
  for (const c of chunks) { out.set(c.subarray(0, Math.min(c.length, bytes - off)), off); off += c.length; }
  return out;
}

// ---- YouTube: title/author via oEmbed, transcript from caption tracks ----
function youtubeId(u) {
  const host = u.hostname.replace(/^www\.|^m\./, "");
  if (host === "youtu.be") return u.pathname.slice(1).split("/")[0] || "";
  if (host.endsWith("youtube.com") || host.endsWith("youtube-nocookie.com")) {
    if (u.pathname === "/watch") return u.searchParams.get("v") || "";
    const m = u.pathname.match(/^\/(shorts|live|embed)\/([\w-]{6,})/);
    if (m) return m[2];
  }
  return "";
}

async function readYouTube(env, id, pageUrl) {
  const parts = [];
  let title = "";
  try {
    const r = await fetch("https://www.youtube.com/oembed?format=json&url=" +
      encodeURIComponent("https://www.youtube.com/watch?v=" + id),
      { headers: { "User-Agent": LINK_UA }, signal: AbortSignal.timeout(8000) });
    if (r.ok) {
      const d = await r.json();
      title = d.title || "";
      if (d.title) parts.push("Video title: " + d.title);
      if (d.author_name) parts.push("Channel: " + d.author_name);
    }
  } catch {}
  // Caption tracks are listed in the watch page player data.
  try {
    const r = await fetchCapped("https://www.youtube.com/watch?v=" + id,
      { headers: { "Accept-Language": "en-US,en;q=0.9" } });
    if (r.ok) {
      const html = new TextDecoder().decode(await readBodyCapped(r, 2500000));
      const meta = metaExtract(html);
      if (!title && meta["og:title"]) title = meta["og:title"];
      if (meta["og:description"]) parts.push("Description: " + meta["og:description"].slice(0, 1500));
      let trackUrl = "";
      const trackUrls = [...html.matchAll(/"baseUrl":"(https:[^"]*timedtext[^"]+)"/g)]
        .map((x) => x[1].split("\\/").join("/").split("\\u0026").join("&"));
      if (trackUrls.length) {
        trackUrl = trackUrls.find((x) => /[?&]lang=en/.test(x)) || trackUrls[0];
      }
      if (trackUrl) {
        const tr = await fetch(trackUrl + "&fmt=json3",
          { headers: { "User-Agent": LINK_UA }, signal: AbortSignal.timeout(8000) });
        if (tr.ok) {
          const d = await tr.json().catch(() => null);
          const lines = ((d && d.events) || [])
            .map((e) => (e.segs || []).map((s) => s.utf8 || "").join(""))
            .join(" ").replace(/\s+/g, " ").trim();
          if (lines) parts.push("Transcript:\n" + lines.slice(0, 10000));
        }
      }
    }
  } catch {}
  if (!parts.length) return { ok: false, url: pageUrl, error: "could not read this YouTube video (it may be private or age-restricted)" };
  const thumbText = await youtubeThumbnailText(env, id);
  if (thumbText) parts.push("Thumbnail / on-screen text: " + thumbText);
  if (!parts.some((p) => p.startsWith("Transcript"))) {
    parts.push("Note: no transcript/captions were available for this video, so only the title and description above could be read.");
  }
  return { ok: true, url: pageUrl, title: title || "YouTube video", text: parts.join("\n\n").slice(0, 12000) };
}

// ---- GitHub: repo / file / issue / pull request via the public API -------
async function readGitHub(u) {
  const seg = u.pathname.split("/").filter(Boolean).map(decodeURIComponent);
  if (seg.length < 2) return null;
  const [owner, repo] = seg;
  const api = async (path, accept = "application/vnd.github+json") => {
    const r = await fetch("https://api.github.com" + path, {
      headers: { "User-Agent": "Hukix", Accept: accept },
      signal: AbortSignal.timeout(8000),
    });
    return r;
  };
  try {
    if (seg[2] === "issues" || seg[2] === "pull") {
      const n = seg[3];
      const r = await api(`/repos/${owner}/${repo}/issues/${n}`);
      if (!r.ok) return { ok: false, url: u.toString(), error: `GitHub returned ${r.status} (the repository may be private)` };
      const d = await r.json();
      const kind = d.pull_request ? "Pull request" : "Issue";
      return { ok: true, url: u.toString(), title: `${kind} #${n}: ${d.title}`,
        text: `${kind} #${n} in ${owner}/${repo} — ${d.title}\nState: ${d.state} · Author: ${d.user && d.user.login}\n\n${String(d.body || "(no description)").slice(0, 10000)}` };
    }
    if (seg[2] === "blob" || seg[2] === "tree") {
      const ref = seg[3];
      const path = seg.slice(4).join("/");
      if (!path) return null;
      const r = await api(`/repos/${owner}/${repo}/contents/${path.split("/").map(encodeURIComponent).join("/")}?ref=${encodeURIComponent(ref)}`);
      if (!r.ok) return { ok: false, url: u.toString(), error: `GitHub returned ${r.status} (the file or repository may be private)` };
      const d = await r.json();
      if (Array.isArray(d)) {
        return { ok: true, url: u.toString(), title: `${owner}/${repo}/${path}`,
          text: `Folder ${path} in ${owner}/${repo}:\n` + d.map((e) => `- ${e.path} (${e.type})`).join("\n") };
      }
      const content = d.content
        ? new TextDecoder().decode(Uint8Array.from(atob(d.content.replace(/\n/g, "")), (c) => c.charCodeAt(0)))
        : "";
      return { ok: true, url: u.toString(), title: `${owner}/${repo}/${path}`,
        text: `File ${path} in ${owner}/${repo}:\n\n${content.slice(0, 11000)}` };
    }
    if (seg.length === 2) {
      const r = await api(`/repos/${owner}/${repo}`);
      if (!r.ok) return { ok: false, url: u.toString(), error: `GitHub returned ${r.status} (the repository may be private)` };
      const d = await r.json();
      let readme = "";
      const rr = await api(`/repos/${owner}/${repo}/readme`, "application/vnd.github.raw+json");
      if (rr.ok) readme = (await rr.text()).slice(0, 9000);
      return { ok: true, url: u.toString(), title: d.full_name,
        text: `Repository ${d.full_name}\nDescription: ${d.description || "(none)"}\nLanguage: ${d.language || "mixed"} · Stars: ${d.stargazers_count} · Forks: ${d.forks_count} · Open issues: ${d.open_issues_count}\n\nREADME:\n${readme || "(no README)"}`.slice(0, 12000) };
    }
  } catch {
    return { ok: false, url: u.toString(), error: "could not reach GitHub for this link" };
  }
  return null; // other GitHub pages fall through to normal page reading
}

// ---- PDF: pull text out of content streams (FlateDecode + Tj/TJ) ---------
async function pdfToText(bytes) {
  // Byte-level scan: TextDecoder("latin1") is really windows-1252 and
  // would corrupt compressed streams, so markers are found in bytes.
  const out = [];
  const find = (needle, from) => {
    outer: for (let i = from; i <= bytes.length - needle.length; i++) {
      for (let j = 0; j < needle.length; j++) {
        if (bytes[i + j] !== needle.charCodeAt(j)) continue outer;
      }
      return i;
    }
    return -1;
  };
  let idx = 0;
  while (out.join(" ").length < 12000) {
    const s = find("stream", idx);
    if (s < 0) break;
    let start = s + 6;
    if (bytes[start] === 13) start++;
    if (bytes[start] === 10) start++;
    const e = find("endstream", start);
    if (e < 0) break;
    idx = e + 9;
    const head = new TextDecoder("latin1").decode(bytes.slice(Math.max(0, s - 300), s));
    let raw = bytes.slice(start, e);
    if (raw.length && raw[raw.length - 1] === 10) raw = raw.slice(0, -1);
    if (raw.length && raw[raw.length - 1] === 13) raw = raw.slice(0, -1);
    let data;
    if (/FlateDecode/.test(head)) {
      try {
        const ds = new DecompressionStream("deflate");
        const buf = await new Response(new Blob([raw]).stream().pipeThrough(ds)).arrayBuffer();
        data = new TextDecoder("latin1").decode(new Uint8Array(buf));
      } catch { continue; }
    } else {
      data = new TextDecoder("latin1").decode(raw);
    }
    if (!/\bBT\b/.test(data)) continue;
    // Text-showing operators: (string) Tj and [(a) 10 (b)] TJ, plus
    // hex strings <48656c6c6f> Tj used by some generators.
    const strRe = /\((?:\\.|[^\\()])*\)\s*(?:Tj|'|")|\[(?:[^\]])*\]\s*TJ|<([0-9a-fA-F\s]+)>\s*Tj/g;
    let m;
    while ((m = strRe.exec(data))) {
      if (m[1] !== undefined) {
        const hex = m[1].replace(/\s+/g, "");
        let line = "";
        for (let i = 0; i + 1 < hex.length; i += 2) {
          const code = parseInt(hex.slice(i, i + 2), 16);
          if (code >= 32 && code < 127) line += String.fromCharCode(code);
        }
        if (line.trim()) out.push(line);
        continue;
      }
      const pieces = [...m[0].matchAll(/\((?:\\.|[^\\()])*\)/g)].map((p) =>
        p[0].slice(1, -1)
          .replace(/\\n/g, "\n").replace(/\\r/g, " ").replace(/\\t/g, " ")
          .replace(/\\([()\\])/g, "$1")
          .replace(/\\(\d{1,3})/g, (_, o) => String.fromCharCode(parseInt(o, 8) & 0xff)));
      const line = pieces.join("");
      if (line.trim()) out.push(line);
    }
    out.push("\n");
  }
  return out.join(" ").replace(/[\u0000-\u0008\u000b-\u001f]/g, " ").replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n\n").trim();
}

// ---- audio / video: speech to text ----------------------------------------
// Route order: Workers AI speech model (binding already on this Worker),
// then a configured transcription API key if one is set in secrets
// (GROQ_API_KEY / OPENAI_API_KEY). If none works, say so honestly —
// never pretend the audio was heard.
async function transcribeMedia(env, bytes, mime) {
  if (env && env.AI) {
    try {
      const res = await env.AI.run("@cf/openai/whisper-large-v3-turbo", {
        audio: bytesToBase64(bytes),
      });
      const text = String((res && (res.text || res.transcription)) || "").trim();
      if (text) return text;
    } catch {}
    try {
      const res = await env.AI.run("@cf/openai/whisper", {
        audio: [...bytes.slice(0, 4000000)],
      });
      const text = String((res && res.text) || "").trim();
      if (text) return text;
    } catch {}
  }
  const ext = (mime || "").includes("mp4") ? "mp4" : (mime || "").includes("wav") ? "wav"
    : (mime || "").includes("ogg") ? "ogg" : (mime || "").includes("webm") ? "webm" : "mp3";
  for (const [key, url, model] of [
    [env && env.GROQ_API_KEY, "https://api.groq.com/openai/v1/audio/transcriptions", "whisper-large-v3-turbo"],
    [env && env.OPENAI_API_KEY, "https://api.openai.com/v1/audio/transcriptions", "whisper-1"],
  ]) {
    if (!key) continue;
    try {
      const form = new FormData();
      form.append("file", new Blob([bytes], { type: mime || "audio/mpeg" }), "media." + ext);
      form.append("model", model);
      const r = await fetch(url, {
        method: "POST",
        headers: { Authorization: `Bearer ${key}` },
        body: form,
        signal: AbortSignal.timeout(60000),
      });
      if (r.ok) {
        const d = await r.json().catch(() => ({}));
        if (d.text) return String(d.text).trim();
      }
    } catch {}
  }
  return "";
}

const MEDIA_EXT_RE = /\.(mp3|wav|m4a|aac|ogg|oga|opus|flac|mp4|webm|mov|m4v)($|\?)/i;

async function readMediaLink(env, u, res) {
  const ctype = (res.headers.get("Content-Type") || "").toLowerCase();
  const isVideo = ctype.startsWith("video/") || /\.(mp4|webm|mov|m4v)($|\?)/i.test(u.pathname + u.search);
  const MAX_MEDIA = 12 * 1024 * 1024;
  const declared = Number(res.headers.get("Content-Length") || 0);
  if (declared > MAX_MEDIA) {
    return { ok: false, url: u.toString(),
      error: `this ${isVideo ? "video" : "audio"} file is too large to transcribe here (limit about 12 MB) — a shorter clip or a YouTube link works` };
  }
  const bytes = await readBodyCapped(res, MAX_MEDIA);
  if (!bytes.length) return { ok: false, url: u.toString(), error: "the media file was empty" };
  let transcript = await transcribeMedia(env, bytes, ctype || (isVideo ? "video/mp4" : "audio/mpeg"));
  if (transcript && transcript.replace(/\[[^\]]*\]/g, "").trim().split(/\s+/).filter(Boolean).length < 3) {
    transcript = ""; // music/silence hallucination guard
  }
  const name = decodeURIComponent(u.pathname.split("/").pop() || (isVideo ? "video" : "audio"));
  if (!transcript) {
    return { ok: false, url: u.toString(),
      error: `Hukix could not transcribe this ${isVideo ? "video" : "audio"} (no speech found, or transcription is unavailable right now)` };
  }
  return { ok: true, url: u.toString(), title: name,
    text: `${isVideo ? "Video" : "Audio"} transcript of ${name}:\n\n${transcript.slice(0, 11000)}` };
}

// YouTube thumbnail on-screen text via the vision model (best effort).
async function youtubeThumbnailText(env, id) {
  if (!env || !env.AI) return "";
  try {
    const r = await fetch(`https://i.ytimg.com/vi/${id}/hqdefault.jpg`,
      { headers: { "User-Agent": LINK_UA }, signal: AbortSignal.timeout(8000) });
    if (!r.ok) return "";
    const bytes = await readBodyCapped(r, 500000);
    const res = await env.AI.run("@cf/meta/llama-3.2-11b-vision-instruct", {
      prompt: "Read any text visible in this video thumbnail exactly, and describe the scene in one short line. If there is no text, say so.",
      image: [...bytes],
      max_tokens: 200,
    });
    return String((res && res.response) || "").trim().slice(0, 600);
  } catch {
    return "";
  }
}

// Fetch one public page and extract readable text (size + time capped,
// redirects re-checked against the SSRF guard at every hop).
async function readLink(env, rawUrl) {
  let current = rawUrl;
  for (let hop = 0; hop <= 3; hop++) {
    const u = isPublicHttpUrl(current);
    if (!u) return { ok: false, url: rawUrl, error: "blocked or invalid URL (private/internal addresses are not read)" };
    const yt = youtubeId(u);
    if (yt) return readYouTube(env, yt, u.toString());
    if (u.hostname.replace(/^www\./, "") === "github.com") {
      const gh = await readGitHub(u);
      if (gh) return gh;
    }
    let res;
    try {
      res = await fetchCapped(u.toString());
      if (res.status === 429 || res.status === 503) {
        await new Promise((r) => setTimeout(r, 1200));
        res = await fetchCapped(u.toString());
      }
    } catch {
      return { ok: false, url: rawUrl, error: "could not fetch the page (site unreachable or too slow)" };
    }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get("Location");
      if (!loc) return { ok: false, url: rawUrl, error: "redirect without location" };
      current = new URL(loc, u).toString();
      continue;
    }
    const ctype = (res.headers.get("Content-Type") || "").toLowerCase();
    const isPdf = ctype.includes("application/pdf") || /\.pdf($|\?)/i.test(u.pathname + u.search);
    if (!res.ok) {
      const wall = looksLikeLoginWall(res.status, "");
      return { ok: false, url: u.toString(), error: wall || `page returned ${res.status}` };
    }
    if (isPdf) {
      const bytes = await readBodyCapped(res, 4000000);
      let text = "";
      try { text = await pdfToText(bytes); } catch {}
      if (!text || text.length < 40) {
        return { ok: false, url: u.toString(), error: "this PDF has no extractable text (it may be scanned images)" };
      }
      return { ok: true, url: u.toString(), title: decodeURIComponent(u.pathname.split("/").pop() || "PDF"),
        text: text.slice(0, 12000) };
    }
    if (ctype.startsWith("audio/") || ctype.startsWith("video/") || MEDIA_EXT_RE.test(u.pathname + u.search)) {
      return readMediaLink(env, u, res);
    }
    if (!/(text\/|application\/(json|xml|xhtml))/.test(ctype) && ctype) {
      return { ok: false, url: u.toString(), error: `unsupported content type ${ctype.split(";")[0]} — Hukix reads web pages, PDFs and text files` };
    }
    const raw = new TextDecoder().decode(await readBodyCapped(res, 900000));
    const { title, text } = ctype.includes("html") || /<html[\s>]/i.test(raw)
      ? htmlToText(raw)
      : { title: "", text: raw.replace(/\s+\n/g, "\n").trim() };
    if (!text) return { ok: false, url: u.toString(), error: "no readable text on the page (it may need JavaScript or a login)" };
    const wall = looksLikeLoginWall(res.status, text);
    return { ok: true, url: u.toString(), title, text: text.slice(0, 12000),
      ...(wall ? { note: wall } : {}) };
  }
  return { ok: false, url: rawUrl, error: "too many redirects" };
}

// 24h KV cache so follow-up questions about the same link stay fast
// and do not refetch. Failures are not cached.
async function readLinkCached(env, rawUrl) {
  const kv = authKv(env);
  let key = "";
  if (kv) {
    try {
      key = "linkcache:" + (await sha256Hex(rawUrl));
      const hit = await kv.get(key, "json");
      if (hit && hit.text) return { ...hit, cached: true };
    } catch {}
  }
  const page = await readLink(env, rawUrl);
  if (kv && key && page.ok) {
    try {
      await kv.put(key, JSON.stringify({ ok: true, url: page.url, title: page.title, text: page.text, note: page.note || "" }),
        { expirationTtl: 24 * 60 * 60 });
    } catch {}
  }
  return page;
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
  // Link reading: URLs the user shared are fetched (SSRF-guarded,
  // 24h cached) and handed to the model as context, with sources for
  // the site. Follow-up questions ("what does it say about X?") reuse
  // links from the last few user messages.
  const sources = [];
  const contextBlocks = [];
  const lastText = clean[clean.length - 1].content;
  let linkTargets = extractUrls(lastText);
  if (!linkTargets.length) {
    const earlier = clean.filter((m) => m.role === "user").slice(-4, -1);
    for (const m of earlier.reverse()) {
      linkTargets = extractUrls(m.content).filter((x) => !x.bare);
      if (linkTargets.length) break;
    }
    // Only reuse an earlier link when the new message looks like a
    // follow-up about it, not a fresh topic.
    if (linkTargets.length &&
        !/\b(it|this|that|the (page|link|article|video|repo|site|pdf)|above|summary|summarise|summarize|explain)\b/i.test(lastText)) {
      linkTargets = [];
    }
  }
  for (const { url, bare } of linkTargets) {
    const page = await readLinkCached(env, url);
    if (page.ok) {
      sources.push({ title: page.title || page.url, url: page.url, kind: "link" });
      contextBlocks.push(
        `Content of the link the user shared (${page.url})` +
        (page.title ? ` — "${page.title}"` : "") + `:\n${page.text}` +
        (page.note ? `\nNote: ${page.note}. Tell the user this honestly.` : "") +
        `\nAnswer from this content and name the source link. If the answer is not in the content, say so instead of guessing.`
      );
    } else if (!bare) {
      contextBlocks.push(`The user shared a link (${url}) but it could not be read: ${page.error}. Say so honestly in one clear sentence instead of guessing its contents, and offer to answer from general knowledge if they want.`);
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
      content: SYSTEM_PROMPT + KNOWLEDGE_CORE + knowledgeFor(lastText) + toolNote + deepNote +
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

// ---- LoginGuard Durable Object -----------------------------------------------------
// One instance per bucket (pwfail:<hash>, emailcode:<hash>,
// emailreq:<hour>:<hash>, pwresetreq:<hour>:<hash>, pwreset:<hash>).
// SQLite storage operations are synchronous, and each fetch handler
// does its read-modify-write with no await in between, so counting
// is atomic: every attempt is recorded immediately and in order,
// unlike KV where stale reads let the counter sit at 0/1 forever.
export class LoginGuard {
  constructor(ctx, env) {
    this.sql = ctx.storage.sql;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS guard (k TEXT PRIMARY KEY, v TEXT, expires INTEGER)"
    );
  }

  row(now) {
    const rows = this.sql
      .exec("SELECT v, expires FROM guard WHERE k = 'v'")
      .toArray();
    if (!rows.length) return null;
    if (rows[0].expires && rows[0].expires <= now) {
      this.sql.exec("DELETE FROM guard WHERE k = 'v'");
      return null;
    }
    try {
      return { value: JSON.parse(rows[0].v), expires: rows[0].expires };
    } catch {
      return null;
    }
  }

  put(value, expires) {
    this.sql.exec(
      "INSERT INTO guard (k, v, expires) VALUES ('v', ?, ?) " +
        "ON CONFLICT(k) DO UPDATE SET v = excluded.v, expires = excluded.expires",
      JSON.stringify(value),
      expires
    );
  }

  clear() {
    this.sql.exec("DELETE FROM guard WHERE k = 'v'");
  }

  async fetch(request) {
    let body;
    try {
      body = await request.json();
    } catch {
      return Response.json({ error: "invalid json" }, { status: 400 });
    }
    // No awaits below this line: the whole operation is one atomic step.
    const now = Date.now();
    const op = body.op;
    const current = this.row(now);

    if (op === "peek") {
      const count = current && current.value ? current.value.count || 0 : 0;
      return Response.json({ ok: true, count });
    }
    if (op === "reserve") {
      const limit = Number(body.limit) || 0;
      const ttlSec = Number(body.ttlSec) || 900;
      const count = current && current.value ? current.value.count || 0 : 0;
      if (count >= limit) {
        const retryAfterSec = current && current.expires
          ? Math.max(1, Math.ceil((current.expires - now) / 1000))
          : ttlSec;
        return Response.json({ ok: true, allowed: false, count, retryAfterSec });
      }
      const next = count + 1;
      // Sliding expiry: lock runs ttlSec from the last counted try,
      // matching the old KV TTL behaviour.
      this.put({ count: next }, now + ttlSec * 1000);
      return Response.json({ ok: true, allowed: true, count: next });
    }
    if (op === "clear") {
      this.clear();
      return Response.json({ ok: true });
    }
    if (op === "code_store") {
      const ttlSec = Number(body.ttlSec) || EMAIL_CODE_TTL_SECONDS;
      this.put({ hash: String(body.hash || ""), attempts: 0 }, now + ttlSec * 1000);
      return Response.json({ ok: true });
    }
    if (op === "code_verify") {
      const limit = Number(body.limit) || EMAIL_CODE_MAX_ATTEMPTS;
      if (!current || !current.value || !current.value.hash) {
        return Response.json({ ok: true, status: "none" });
      }
      const record = current.value;
      if ((record.attempts || 0) >= limit) {
        this.clear();
        return Response.json({ ok: true, status: "locked" });
      }
      if (timingSafeEqual(String(body.hash || ""), record.hash)) {
        this.clear();
        return Response.json({ ok: true, status: "ok" });
      }
      record.attempts = (record.attempts || 0) + 1;
      if (record.attempts >= limit) {
        this.clear();
        return Response.json({ ok: true, status: "locked", attempts: record.attempts });
      }
      this.put(record, current.expires);
      return Response.json({ ok: true, status: "wrong", attempts: record.attempts });
    }
    if (op === "record_store") {
      const ttlSec = Number(body.ttlSec) || 3600;
      this.put(body.value || {}, now + ttlSec * 1000);
      return Response.json({ ok: true });
    }
    if (op === "record_take") {
      if (!current) return Response.json({ ok: true, value: null });
      this.clear();
      return Response.json({ ok: true, value: current.value });
    }
    return Response.json({ error: "unknown op" }, { status: 400 });
  }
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
    if (path === "/auth/password/signup" && request.method === "POST") return passwordSignup(request, env);
    if (path === "/auth/password/login" && request.method === "POST") return passwordLogin(request, env);
    if (path === "/auth/password/forgot" && request.method === "POST") return passwordForgot(request, env);
    if (path === "/auth/password/reset" && request.method === "POST") return passwordReset(request, env);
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
