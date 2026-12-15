# SEO Automation & Agents

Automate checks and reporting, keep humans on judgement.

## Inputs needed
- Site, recurring SEO tasks, tools/APIs available, approval rules

## Workflow
1. AI SEO workflows: draft briefs, outlines and meta text with AI; a human edits, fact-checks and approves.
2. Automated reporting: scheduled pulls from Search Console/Analytics into one dated report, anomalies flagged.
3. Keyword clustering at scale: group by intent with embeddings/SERP overlap, spot-check clusters by hand.
4. Content optimization assists: compare a page against top results, list missing subtopics, never auto-publish rewrites.
5. Automated internal linking: suggest links from related pages; approve before applying, cap links per page.
6. API integrations: Indexing API submissions, sitemap pings, uptime and crawl checks on a schedule with logs.
7. SEO agents: narrow agents per job (crawl watcher, rank tracker, brief writer) with clear stop rules and reports.

## Checks before delivery
- [ ] Automation never publishes, deletes or redirects without approval.
- [ ] Every automated run logs what it did and what changed.
- [ ] Time saved is measured; a workflow that creates cleanup is removed.

## Output format
1. Summary: what was checked, in 3 lines or fewer.
2. Findings table: issue, evidence (URL/query/number with source and date), impact.
3. Fixes in priority order: exact change, where, expected effect.
4. Proof: before/after measurement or live verification link.
5. Next step: one clear action for the owner.

## Guardrails
- Honest numbers only: estimates labelled as estimates, no ranking or traffic guarantees.
- No copied content, fake reviews, bought links, or doorway pages.
- Backup before bulk changes; verify live after every fix.
