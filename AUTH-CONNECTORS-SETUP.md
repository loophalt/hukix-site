# Hukix login + connectors — owner setup steps

Code for Google login, email code login, and all 7 connectors
(GitHub, Gmail, Drive, Calendar, Slack, Notion, Vercel) is live.
Each one turns on the moment its secrets are set on the Worker
`hukix-api` (Cloudflare dashboard → Workers → hukix-api →
Settings → Variables and Secrets → Add, type Secret).
No redeploy needed after adding secrets.

## 1. Google login + Gmail/Drive/Calendar connectors (one client)

Google Cloud Console (console.cloud.google.com):
1. Create/select a project, e.g. "Hukix".
2. APIs & Services → OAuth consent screen: External, app name
   "Hukix", support email ceo@hukix.dev, save. Add scopes:
   openid, email, profile, gmail.readonly, drive.readonly,
   calendar.readonly. Publish the app (or add test users first).
3. Enable APIs: Gmail API, Google Drive API, Google Calendar API.
4. Credentials → Create credentials → OAuth client ID →
   Web application, name "Hukix Web".
5. Authorized redirect URIs — add ALL of these:
   - https://hukix-api.neilsonsmarry.workers.dev/auth/google/callback
   - https://hukix-api.neilsonsmarry.workers.dev/connectors/gmail/callback
   - https://hukix-api.neilsonsmarry.workers.dev/connectors/drive/callback
   - https://hukix-api.neilsonsmarry.workers.dev/connectors/calendar/callback
6. Worker secrets: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET.
   (Gmail/Drive/Calendar connectors reuse this same client.)

## 2. Email code login (Brevo or Resend)

Brevo route (hukix.dev sender domain already authenticated):
1. Brevo dashboard → SMTP & API → API Keys → create key.
2. Worker secret: BREVO_API_KEY.
   Optional plain var EMAIL_FROM = "Hukix <support@hukix.dev>"
   (default already this; sender must be verified in Brevo).
Resend alternative: verify hukix.dev in Resend, secret
RESEND_API_KEY. Either one turns email login + team invite
emails on.

## 3. GitHub connector — LIVE 2026-12-18, reuses login app

User order: use the GitHub app made earlier. The connector now
falls back to the login app secrets (GITHUB_CLIENT_ID/SECRET,
already on the Worker) and returns through the login callback
/auth/github/callback; githubCallback routes connector state to
the connector handler. No new app or secret needed. Verified
live: /connectors shows github available with repos, file,
issues and pull-request tools; GitHub login still true.
Optional later: separate GITHUB_CONNECTOR_* app, whose callback
must then also be /auth/github/callback.
Owner step remaining: put the Hukix logo on that GitHub OAuth
app (github.com/settings/developers → the Hukix app → upload
logo). Ready file: ~/workspace/hukix-brand/hukix-logo-512.png
(source hukix-logo.webp). No API exists for the app logo.

## 4. Slack connector

api.slack.com/apps → Create New App (from scratch):
1. OAuth & Permissions → Redirect URL:
   https://hukix-api.neilsonsmarry.workers.dev/connectors/slack/callback
2. Bot Token Scopes: channels:read, chat:write.
3. Worker secrets: SLACK_CONNECTOR_CLIENT_ID,
   SLACK_CONNECTOR_CLIENT_SECRET.

## 5. Notion connector

notion.so/my-integrations → New integration (public):
1. Redirect URI:
   https://hukix-api.neilsonsmarry.workers.dev/connectors/notion/callback
2. Worker secrets: NOTION_CONNECTOR_CLIENT_ID,
   NOTION_CONNECTOR_CLIENT_SECRET.

## 6. Vercel connector

vercel.com/dashboard → Settings → Apps / Integrations → create:
1. Redirect URL:
   https://hukix-api.neilsonsmarry.workers.dev/connectors/vercel/callback
2. Worker secrets: VERCEL_CONNECTOR_CLIENT_ID,
   VERCEL_CONNECTOR_CLIENT_SECRET.

## Verify after each secret

- GET https://hukix-api.neilsonsmarry.workers.dev/auth/status
  → google/email flip to true.
- GET .../connectors → that connector flips coming_soon →
  available; Connect button appears on hukix.dev Connectors page.

## Status checked 2026-12-18 (live /connectors)

- Gmail, Drive, Calendar: **available** — they reuse the Google
  login client (GOOGLE_CLIENT_ID/SECRET already set). Still to
  confirm in Google project hukix-517822: Gmail/Drive/Calendar
  APIs enabled, the three connector redirect URIs added, and
  gmail.readonly / drive.readonly / calendar.readonly on the
  consent screen. These are restricted/sensitive scopes: public
  users beyond test users need Google verification (brand +
  scope review; gmail.readonly is restricted and can require a
  security assessment). Until verified, only test users added
  in the console can connect.
- GitHub, Slack, Notion, Vercel: **coming_soon** — code and
  read-only tools are complete (GitHub now also lists pull
  requests); only the OAuth app + Worker secrets above are
  missing. Each flips to available the moment its secrets are
  set, no redeploy needed.
- Note: GitHub scope `repo` also grants write at GitHub's side
  even though Hukix tools only read. A GitHub App with
  read-only permissions is the stricter option.

## 7. Social + hosting connectors (added 2026-12-30)

Code is complete for Facebook, Instagram, X, LinkedIn, YouTube,
Netlify, Cloudflare (API-token connect, no owner app needed) and
GitHub Pages (reuses the GitHub login app, like the GitHub
connector). Vercel gained redeploy + domain tools. Every write
tool (post, publish, comment, deploy, build, domain, DNS, cache
purge) requires the user's approval in chat first.

Callback base today: https://hukix-api.neilsonsmarry.workers.dev
After the branding flip (section 8) it becomes
https://hukix.dev/api-backend — register BOTH redirect URIs with
each provider so the flip breaks nothing.

### Facebook
developers.facebook.com → Create App (type: Business):
1. Add Facebook Login product. Valid OAuth Redirect URI:
   <base>/connectors/facebook/callback
2. Permissions: public_profile, pages_show_list,
   pages_read_engagement, pages_manage_posts.
3. Worker secrets: FACEBOOK_CONNECTOR_CLIENT_ID (App ID),
   FACEBOOK_CONNECTOR_CLIENT_SECRET (App Secret).
4. Public users: Meta App Review + business verification for
   pages_manage_posts. Until approved, only app roles/testers
   can connect. Long-lived token (~60 days) is fetched in code;
   after expiry the user reconnects.

### Instagram
developers.facebook.com → same or new app → Instagram product
(Instagram API with Instagram Login):
1. Redirect URI: <base>/connectors/instagram/callback
2. Permissions: instagram_business_basic,
   instagram_business_content_publish.
3. Worker secrets: INSTAGRAM_CONNECTOR_CLIENT_ID,
   INSTAGRAM_CONNECTOR_CLIENT_SECRET.
4. Users need a Business/Creator account. Public publishing
   needs Meta App Review. Long-lived token handled in code.

### X (Twitter)
developer.x.com → Project + App → User authentication settings:
1. OAuth 2.0, type Web App, callback:
   <base>/connectors/x/callback
2. Scopes in code: tweet.read tweet.write users.read
   offline.access (PKCE handled in code, refresh handled).
3. Worker secrets: X_CONNECTOR_CLIENT_ID,
   X_CONNECTOR_CLIENT_SECRET.
4. Posting needs a paid X API plan for most apps (Free tier is
   write-limited). No app review, but the plan gates volume.

### LinkedIn
linkedin.com/developers → Create App (needs a LinkedIn Page):
1. Products: Sign In with LinkedIn using OpenID Connect +
   Share on LinkedIn.
2. Redirect URI: <base>/connectors/linkedin/callback
3. Worker secrets: LINKEDIN_CONNECTOR_CLIENT_ID,
   LINKEDIN_CONNECTOR_CLIENT_SECRET.
4. Reading own posts is not in LinkedIn's public API
   (r_member_social is restricted) — profile + post only.

### YouTube
Reuses the Google login client (section 1). Owner steps:
1. Enable YouTube Data API v3 in the Google project.
2. Add redirect URI: <base>/connectors/youtube/callback
3. Add scopes to consent screen: youtube.readonly,
   youtube.force-ssl.
4. Public use needs Google verification for these scopes;
   until then test users only.

### Netlify
app.netlify.com → User settings → Applications → OAuth:
1. Redirect URI: <base>/connectors/netlify/callback
2. Worker secrets: NETLIFY_CONNECTOR_CLIENT_ID,
   NETLIFY_CONNECTOR_CLIENT_SECRET.
No review. Refresh tokens handled in code.

### Cloudflare
No owner app. Each user pastes their own scoped API token on
the Connectors page (dash.cloudflare.com/profile/api-tokens).
Token is validated, stored AES-GCM-encrypted, never shown.
Suggested user token permissions: Zone Read, DNS Edit,
Workers Scripts Read, Pages Read.

### GitHub Pages
No owner step: reuses the GitHub login app and callback,
exactly like the GitHub connector.

## 8. Branding: show "Hukix", not workers.dev (user order 2026-12-30)

Goal: consent screens say Hukix / hukix.dev, never
neilsonsmarry.workers.dev or a personal email.

Ready in code/site:
- vercel.json rewrite: hukix.dev/api-backend/* proxies to the
  Worker, so the backend lives behind hukix.dev.
- Worker PUBLIC_API_URL support: when set to
  https://hukix.dev/api-backend, every OAuth callback URL is on
  hukix.dev. NOT set yet — flipping before providers know the
  new redirect URIs would break sign-in.
- Privacy policy live at hukix.dev/privacy (support@hukix.dev),
  terms live at hukix.dev/terms. Transparent logo ready:
  ~/workspace/hukix-brand/hukix-logo-transparent.webp (and
  hukix-logo-512.png for app consoles that want PNG).

Owner steps (only the account owner can do these):
1. Google Cloud Console → OAuth consent screen: App name
   "Hukix", user support email support@hukix.dev, logo upload
   (transparent Hukix logo), app home page https://hukix.dev,
   privacy https://hukix.dev/privacy, terms
   https://hukix.dev/terms, authorized domain hukix.dev
   (verify domain ownership in Search Console if asked).
2. Google OAuth client → add redirect URIs (keep the old
   workers.dev ones until the flip is verified):
   - https://hukix.dev/api-backend/auth/google/callback
   - https://hukix.dev/api-backend/connectors/gmail/callback
   - https://hukix.dev/api-backend/connectors/drive/callback
   - https://hukix.dev/api-backend/connectors/calendar/callback
   - https://hukix.dev/api-backend/connectors/youtube/callback
3. GitHub OAuth app → callback URL can hold only ONE value:
   change it to
   https://hukix.dev/api-backend/auth/github/callback
   at flip time (assistant does the flip the same hour), and
   upload the Hukix logo on the app.
4. Every other provider app (Slack, Notion, Vercel, Facebook,
   Instagram, X, LinkedIn, Netlify): app name "Hukix", logo,
   support email support@hukix.dev, redirect URI
   https://hukix.dev/api-backend/connectors/<name>/callback
   (add alongside the workers.dev one where allowed).
5. Tell the assistant "branding flip karo": assistant sets
   PUBLIC_API_URL=https://hukix.dev/api-backend on the Worker,
   points the site at hukix.dev/api-backend, deploys, and
   live-verifies Google + GitHub sign-in and one connector.
   After that, workers.dev redirect URIs can be removed.
6. Google verification (public users beyond test users):
   submit the consent screen for verification with the Hukix
   name/logo/domain above; gmail.readonly is a restricted
   scope and can require a security assessment.
