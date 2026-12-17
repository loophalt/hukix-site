# REST + gRPC API Design

Design APIs clients can build on for years, not endpoints that change under them.

## Inputs needed
- Domain resources and use cases, client types (web, mobile, internal services, partners), language/runtime, latency and payload constraints, versioning expectations

## Workflow
1. Model resources and operations from the domain first; name them in the caller's language, not the database's.
2. For REST: nouns in paths, correct HTTP methods and status codes, consistent error shape with a machine-readable code, pagination, filtering, and sorting on every list endpoint.
3. For gRPC: define the .proto contract first, keep field numbers stable forever, use streaming only where the data truly flows, and set deadlines on every call.
4. Decide idempotency: which writes are safe to retry, and give them idempotency keys where a duplicate would cost money or corrupt state.
5. Version deliberately: additive changes by default, a new version only for breaking changes, with a deprecation window announced in headers and docs.
6. Publish the contract (OpenAPI or .proto) as the source of truth and generate clients and mocks from it.

## Checks before delivery
- [ ] Every endpoint has documented inputs, outputs, error codes, and auth requirement.
- [ ] List endpoints paginate; no endpoint returns an unbounded collection.
- [ ] Retried writes cannot double-charge or double-create.
- [ ] Contract file validates and generated client compiles.

## Output format
1. Summary: API surface in 3 lines or fewer.
2. Contract: OpenAPI or .proto file, complete.
3. Endpoint table: method/path or RPC, purpose, auth, errors.
4. Versioning and deprecation notes.
5. Proof: example requests with real responses from a running instance.

## Guardrails
- Never leak internal IDs, stack traces, or database errors to clients.
- No breaking change without a version bump and migration note.
- Auth and rate limits are part of the design, not an afterthought.
