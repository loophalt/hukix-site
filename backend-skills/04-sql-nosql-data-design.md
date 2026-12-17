# SQL + NoSQL Data Design

Pick the store and shape that fit the access patterns, not the fashion.

## Inputs needed
- Entities and relationships, read/write patterns with volumes, consistency needs per operation, reporting needs, expected growth

## Workflow
1. List access patterns first: every query, its frequency, filters, sort, and latency budget.
2. Default to a relational store when data is relational and consistency matters; reach for NoSQL when patterns are key-based, document-shaped, or write-heavy at scale.
3. Model SQL with constraints doing real work: foreign keys, unique indexes, check constraints, and indexes matched to the query list.
4. Model NoSQL around the queries: denormalize deliberately, design partition keys for even spread, and write down how duplicates stay in sync.
5. Plan migrations as expand-and-contract: additive change, backfill, switch reads, then remove the old shape.
6. Decide backup, restore, and retention before launch; test a restore, not just a backup.

## Checks before delivery
- [ ] Every listed query has an index or key design that serves it; EXPLAIN checked on realistic data volume.
- [ ] No hot partition or unbounded list in the design.
- [ ] Migration runs forward and the rollback path is written.
- [ ] Restore from backup tested with timing recorded.

## Output format
1. Summary: store choice and why, in 3 lines or fewer.
2. Schema or collection design with keys, indexes, and constraints.
3. Access-pattern table: query, pattern used, expected cost.
4. Migration and rollback plan.
5. Proof: query plans or load numbers on realistic data.

## Guardrails
- Money and inventory need transactions or an explicit reconciliation design.
- Never store secrets or personal data without encryption and access rules.
- No schema change in production without a migration script in version control.
