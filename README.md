# Hukix — hukix.tech

Public website for Hukix, the AI coding agent. Static site, no build step:
`index.html` (chat UI + Download / Model / Pricing views), `robots.txt`,
`sitemap.xml`, `vercel.json`, `CNAME`.

Chat calls `POST /api/chat` (same origin) with `{mode, messages}` and expects
JSON `{reply}`. Until that endpoint is wired, the UI shows an honest
"live chat coming soon" notice pointing to the terminal download.

## Deploy on Vercel

1. Import this folder/repo as a Vercel project (framework preset: Other, no build command, output = root).
2. Project → Settings → Domains → add `hukix.tech` (and `www.hukix.tech` if wanted).
3. At the DNS registrar, add the records Vercel shows — typically:
   - `A` record: `@` → `76.76.21.21`
   - `CNAME` record: `www` → `cname.vercel-dns.com`
4. Wait for DNS + SSL to verify in the Vercel dashboard.

## Deploy on GitHub Pages

1. Push this folder to a GitHub repo (the `CNAME` file with `hukix.tech` is already included).
2. Repo → Settings → Pages → Source: deploy from branch `main`, folder `/ (root)`.
3. At the DNS registrar, add:
   - `A` records for `@` → `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153`
   - `CNAME` record: `www` → `<github-username>.github.io`
4. In Pages settings, set custom domain `hukix.tech` and enable "Enforce HTTPS" once the certificate is issued.

Note: GitHub Pages cannot run the `/api/chat` backend; on Pages the chat will
show the coming-soon notice until an external API URL is wired in. Vercel can
host both the site and a serverless `/api/chat` function in the same project.
