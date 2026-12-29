# Hukix — Google OAuth verification pack (ready to submit)

Prepared 2026-12-30. Everything below is copy-paste ready for
Google Cloud Console (project **hukix-517822**, the project whose
OAuth client is already live on the Hukix Worker — verify this in
the console before changing anything; do not edit another project).

## 1. OAuth consent screen — exact values

- User type: **External**
- App name: **Hukix**
- User support email: **support@hukix.dev**
- App logo: `~/workspace/hukix-brand/hukix-logo-google-consent.png`
  (512×512 transparent PNG, corner alpha 0 verified, 131 KB)
- Application home page: **https://hukix.dev**
- Privacy policy: **https://hukix.dev/privacy** (live, verified 200)
- Terms of service: **https://hukix.dev/terms** (live, verified 200)
- Authorized domains: **hukix.dev**
- Developer contact email: **support@hukix.dev**

## 2. OAuth client — redirect URIs (add, keep old ones for now)

Client: the existing "Hukix Web" client (GOOGLE_CLIENT_ID on the
Worker). Add these hukix.dev URIs alongside the workers.dev ones;
the assistant flips the backend to hukix.dev only after they exist:

- https://hukix.dev/api-backend/auth/google/callback
- https://hukix.dev/api-backend/connectors/gmail/callback
- https://hukix.dev/api-backend/connectors/drive/callback
- https://hukix.dev/api-backend/connectors/calendar/callback
- https://hukix.dev/api-backend/connectors/youtube/callback

Backend side is already live: https://hukix.dev/api-backend/health
answers through the hukix.dev rewrite (verified 200), and the
Worker switches callback URLs to hukix.dev when PUBLIC_API_URL is
set (code ready, tested).

## 3. Scopes requested

Non-sensitive: openid, email, profile.
Sensitive/restricted (connectors, opt-in only):
- https://www.googleapis.com/auth/gmail.readonly (restricted)
- https://www.googleapis.com/auth/drive.readonly (sensitive)
- https://www.googleapis.com/auth/calendar.readonly (sensitive)
- https://www.googleapis.com/auth/youtube.readonly (sensitive)
- https://www.googleapis.com/auth/youtube.force-ssl (sensitive)

## 4. Scope justifications (paste into the verification form)

**App description:**
Hukix is an AI coding agent at hukix.dev. Users chat with the
agent to write, fix, and explain code. Optional connectors let a
user connect their own accounts so the agent can answer questions
about their own data in chat. Connectors are off by default, each
one is connected explicitly by the user, write actions require the
user's approval in chat, and disconnecting deletes our stored
tokens. Tokens are stored encrypted and are never shown to the
model or other users.

**gmail.readonly:** Used only when a user connects the Gmail
connector and asks Hukix about their email in chat (for example
"search my email for invoices"). The agent searches and reads the
matching messages to answer. We request read-only access; Hukix
never sends, deletes, or modifies email. Without this scope the
Gmail connector cannot work at all.

**drive.readonly:** Used only when a user connects the Google
Drive connector and asks Hukix about their files in chat (for
example "find my project notes"). The agent searches Drive and
reads the file the user asked about. Read-only; Hukix never
creates, edits, or deletes Drive files.

**calendar.readonly:** Used only when a user connects the Google
Calendar connector and asks about their schedule (for example
"what is on my calendar tomorrow?"). The agent lists upcoming
events from the primary calendar. Read-only; Hukix never creates
or changes events.

**youtube.readonly:** Used only when a user connects the YouTube
connector and asks about their channel or videos. The agent reads
channel statistics and the user's uploads to answer.

**youtube.force-ssl:** Used only for the YouTube connector's
comment tool: when a user asks Hukix to comment on a video, the
exact comment text is shown to the user and posted only after
their explicit approval in chat.

**Limited Use:** Hukix's use of Google user data follows the
Google API Services User Data Policy, including Limited Use. Data
is used only to provide the user-facing features above, is not
sold, is not used for advertising, and is not used to train
models. This is also stated in the privacy policy at
https://hukix.dev/privacy.

## 5. Domain verification (hukix.dev)

Google requires the authorized domain to be verified by the
project owner in Google Search Console:
1. Search Console (same Google account as the Cloud project) →
   Add property → Domain → hukix.dev.
2. Google gives a TXT record value
   (google-site-verification=...). That value only exists inside
   the owner's Search Console — it cannot be prepared in advance.
3. Add the TXT record where hukix.dev DNS is managed (Vercel DNS
   for this domain), then click Verify in Search Console.
4. Back in Cloud Console, hukix.dev can then be saved as an
   authorized domain.

## 6. Demo video — script (record 2–4 minutes, unlisted YouTube)

Google requires a video showing the OAuth grant and each scope
in use. Record the real hukix.dev site:

1. (0:00) Open https://hukix.dev, show the Hukix home page and
   say: "This is Hukix, an AI coding agent."
2. (0:15) Click sign in → Continue with Google. Show the consent
   screen with the Hukix name/logo. Sign in with the test account.
3. (0:40) Open the Connectors page. Show Gmail, Drive, Calendar,
   YouTube cards as "Not connected" (opt-in).
4. (0:55) Connect Gmail → Google consent screen showing
   gmail.readonly → allow. Back on Hukix, card shows Connected.
5. (1:20) In chat ask: "Search my email for invoices" — show
   Hukix using the Gmail tool and answering from the results.
6. (1:45) Connect Google Drive the same way; ask: "Find my
   project notes in Drive" — show the search result used in chat.
7. (2:10) Connect Google Calendar; ask: "What is on my calendar
   tomorrow?" — show events listed in the answer.
8. (2:35) Connect YouTube; ask: "How is my YouTube channel
   doing?" — show channel stats. Then ask Hukix to comment on a
   video and show the approval prompt before anything is posted.
9. (3:10) Back on Connectors page, disconnect Gmail. Say:
   "Disconnecting deletes Hukix's stored tokens."
10. (3:25) Show https://hukix.dev/privacy briefly. End.

Use a test Google account with sample mail/files/events so no
personal data appears. Keep the browser URL bar visible so
hukix.dev is on screen throughout.

## 7. Submission order in the console

1. Verify project hukix-517822 is selected.
2. Consent screen: fill section 1 values, save.
3. Scopes: add section 3 scopes, save.
4. Credentials: add section 2 redirect URIs to the Hukix Web
   client, save. Tell the assistant — backend flips to
   hukix.dev/api-backend and sign-in is live-verified.
5. Search Console domain verification (section 5).
6. Record + upload demo video (section 6), paste the unlisted
   YouTube link and section 4 justifications into the
   verification form, submit.
7. Reply to Google's review emails from support@hukix.dev.
   gmail.readonly is restricted: Google may require a security
   assessment (CASA) — that is a paid third-party step, owner's
   decision when Google asks.

Until verification completes, only test users added on the
consent screen can connect Google connectors; sign-in itself
(openid/email/profile) works for everyone.
