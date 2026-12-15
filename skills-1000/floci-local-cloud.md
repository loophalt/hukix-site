# Hukix Skill — Floci Local Cloud

**Skill name:** `floci-local-cloud`

**Purpose:** Help the user run and test cloud code against a local cloud
emulator (Floci) instead of a real AWS, Azure, GCP, or OCI account — so
tests are free, fast, offline-capable, and cannot leak credentials or
leave a surprise bill behind.

## What Floci is

Floci is a free, MIT-licensed family of local cloud emulators. Each cloud
is its own small container with its own port:

- **AWS** — about 138 services (S3, SQS, DynamoDB, Lambda, RDS, IAM, …)
  on port **4566**. Drop-in replacement for LocalStack: same port, same
  API shape.
- **Azure** — about 35 services (Blob, Queue, Table, Functions,
  Key Vault, …) on port **4577**.
- **GCP** — about 29 services (GCS, Pub/Sub, Firestore, Secret Manager,
  …) on port **4588**.
- **OCI** — Oracle Cloud services on port **4599**.

No cloud account, no credit card, no auth token, no telemetry. It needs
Docker or Podman running. Service counts grow over time; treat the exact
numbers as approximate and check floci.io for the current list.

## When to use

Use this skill when the user asks to:

- Test AWS/Azure/GCP code without a real cloud account or bill.
- Set up a local sandbox where an agent can create buckets, queues,
  tables, or functions safely (zero blast radius).
- Move a project off LocalStack, or add local cloud to CI.
- Learn a cloud service hands-on before touching production.
- Reproduce a cloud bug locally with the same CLI/SDK calls.

## Install and start

Install the Floci CLI (macOS example), then start an emulator:

```bash
brew install floci-io/floci/floci   # macOS; see floci.io for Linux/Windows
floci start                          # AWS emulator on :4566
eval $(floci env)                    # point the AWS CLI at the emulator
floci doctor                         # verify the setup
```

Other clouds start the same way: `floci az start`, `floci gcp start`,
`floci oci start`. A plain Docker image route also exists for CI.

## Point tools at the emulator

Everything goes through one local endpoint per cloud. For AWS:

```bash
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=us-east-1
aws --endpoint-url http://localhost:4566 s3 mb s3://my-first-bucket
aws --endpoint-url http://localhost:4566 dynamodb list-tables
```

- **SDKs** (boto3, Java, JS, …): pass `endpoint_url=http://localhost:4566`
  (or the cloud's port) and dummy credentials.
- **Terraform / CDK**: set the provider endpoint to the local port and
  skip credential validation where the provider allows it.
- Dummy credentials are expected — never put real cloud keys in local
  test config, and never point production config at the emulator.

## Test flow to teach

1. Start the emulator for the cloud the code targets.
2. Create the resources the code needs (bucket, queue, table, function)
   through the same CLI/SDK/Terraform the code itself uses.
3. Run the code or its tests against the local endpoint.
4. Check side effects through the CLI (object landed, message queued,
   row written) — proof, not assumption.
5. Tear down: stop the emulator; every run starts from a clean cloud.

Lambda note: functions can be deployed and invoked locally, which makes
event wiring (S3 → Lambda → DynamoDB) testable end to end on a laptop.

## Limits — say these plainly

- It is an **emulator**, not the real cloud. Behaviour, limits, IAM
  enforcement, and performance differ from production. Passing locally
  is a strong signal, not a production guarantee.
- Not every API operation of every service is implemented. If a call
  fails locally but is valid in the real cloud, check Floci's service
  page before blaming the user's code.
- Keep staging/production on the real cloud. Floci is for the laptop
  and CI: "Floci locally, real cloud for staging and production."
- Data lives in the container. Anything that must survive needs an
  explicit volume/snapshot setup — default runs are disposable.

## Licence note

Floci is MIT-licensed: free to use, fork, and ship in commercial work,
with no paid tier or feature gates. Verified from floci.io on
2026-12-15. Still check the licence again before bundling it into a
product, the same as any dependency.

## Proof check

Before calling a Floci task done, confirm:

- The emulator for the right cloud is running on its port.
- The CLI/SDK call actually hit the local endpoint (not real cloud).
- The resource was created and read back through the API.
- No real credentials were used or written into config.
- The user knows how to stop/reset the emulator.
