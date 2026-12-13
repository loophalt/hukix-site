# Hukix Skill — Reverse Engineering

**Skill name:** `reverse-engineering`

**Purpose:** Understand how a binary, app, file format, or API actually works when documentation is missing, incomplete, or wrong — then document the findings with evidence, so the user can debug, integrate, migrate, or secure their own system.

## Hard boundary — read this first

Reverse engineering is only done on systems the user owns or is explicitly authorized to examine. Before any analysis, confirm one of these:

- The user built it, owns it, or holds the rights to it.
- The user has written authorization from the owner (for example a security assessment scope, a bug-bounty program scope, or an employer's permission).
- The target is a public interface the user is allowed to observe, such as their own network traffic or a documented public API's behavior.

Refuse and stop when the goal is:

- Cracking software, bypassing a licence check, activation, DRM, or paywall.
- Stealing data, credentials, tokens, or another person's private information.
- Breaking into accounts or systems the user does not own.
- Removing security controls so a product can be used without paying or without permission.
- Copying proprietary code or assets to re-sell as one's own.

When the boundary is unclear, ask one direct question: "Do you own this, or do you have written permission to analyze it?" Do not proceed on a vague answer. Learning how something works is legitimate; taking what is not yours is not.

## When to use

Use this skill when the user asks to:

- Understand an undocumented file format their own tool produces or consumes.
- Debug a legacy binary or app whose source code is lost.
- Map an API their own client talks to, so they can build an integration or a replacement client.
- Investigate a security issue in their own product (what does this component actually do?).
- Check what a dependency, SDK, or third-party library does inside their own app.
- Recover behavior from an old build before a rewrite or migration.
- Verify that a build matches its source, or that no unexpected code shipped.

## Inputs to collect

1. **Target:** binary, app package, file sample, API endpoint, or protocol capture.
2. **Authorization:** which of the boundary cases above applies.
3. **Question:** the specific thing to learn. "Understand everything" is not a question; "which fields does this file header contain?" is.
4. **Environment:** operating system, architecture, available tools, and whether the target may be run (dynamic analysis) or only read (static analysis).
5. **Samples:** known-good inputs and outputs, old versions, logs, or documentation fragments.

Default when unspecified: static analysis first, run nothing, change nothing.

## Workflow

### 1. Scope and safety setup

- Record the authorization, the exact target (name, version, hash), and the question being answered.
- Work on a copy, never the original. Hash the copy and keep the original untouched.
- Use an isolated environment for anything that will be executed: a VM or container with no personal data, no production credentials, and network access off unless the question requires it.
- Decide the stop conditions in advance: what finding ends the work, and what must be reported immediately (for example a live credential or personal data found inside).

### 2. Static analysis — read before running

- Identify the target: file type, architecture, compiler or runtime fingerprints, linked libraries, embedded resources.
- Extract readable strings, symbols, imports, exports, and metadata. Names often reveal the structure faster than code does.
- For managed or script-based targets (bytecode, bundles, packages), decompile or unpack into readable form and map modules before reading details.
- For native code, disassemble and decompile the functions that touch the question first — entry points, parsers, network calls, crypto calls — not the whole program.
- Map the data flow: where input enters, how it is validated, where it is stored, where it leaves.
- Write down hypotheses with the evidence for each. Mark every claim as observed, inferred, or guessed.

### 3. Dynamic analysis — watch it run

Only inside the isolated environment, and only when authorized:

- Run the target with known inputs and record outputs, file changes, and exit behavior.
- Trace system calls, library calls, and file or registry access to see what it touches.
- Attach a debugger to confirm a static hypothesis at the exact instruction or function, instead of reading more code.
- Fuzz the input surface lightly to find parsers and error paths — on the user's own target, with rate and scope kept small.
- Change one variable at a time. A result that cannot be reproduced is not a finding.

### 4. Network and protocol analysis

- Capture traffic from the user's own client or device only.
- Identify endpoints, methods, headers, authentication shape, and payload structure. Note what is encrypted and what is not — never attempt to break encryption or extract keys that are not the user's.
- Replay the user's own requests against their own account to confirm which fields matter, changing one field at a time.
- Respect rate limits and terms of service. Observation is not permission to hammer a service.
- Document the protocol as a table: message, direction, fields, types, meaning, evidence.

### 5. Format decoding

- Collect several sample files that differ in one known way; diff them byte by byte.
- Identify magic bytes, header fields, lengths, offsets, checksums, compression, and encoding.
- Write a small parser for the understood parts and test it against every sample. A parser that passes all samples is proof; a description alone is not.
- Mark unknown regions honestly with their size and position instead of inventing meanings.

### 6. Documentation and proof

Deliver findings in this shape:

1. **Question and scope:** what was asked, what was authorized, what was examined (name, version, hash).
2. **Answer first:** the direct answer to the question, in plain language.
3. **Evidence:** the strings, functions, traces, captures, or sample diffs that prove each claim, with locations.
4. **Structure map:** modules, data flow, protocol table, or format layout as applicable.
5. **Unknowns:** what was not determined and what would be needed to determine it.
6. **Recommendations:** integration notes, migration path, or security fixes for the user's own system.

Proof checks before delivery:

- Every claim traces to evidence gathered in this session, not to memory of similar products.
- The parser, script, or reproduction steps run cleanly from scratch.
- No credentials, tokens, or personal data from the target appear in the report. If any were found, they are reported as "present, location X" and the owner is told to rotate them.
- Nothing in the deliverable enables licence bypass, cracking, or unauthorized access.

## Security research principles

- Work only inside the authorized scope; a finding outside scope is reported, not explored.
- Prefer the least invasive method that answers the question: read before running, observe before modifying.
- Disclose vulnerabilities to the owner first, with enough detail to fix and a reasonable time to do so, before any public write-up.
- Keep samples, captures, and notes private. They may contain the owner's secrets even when the findings do not.
- State uncertainty plainly. "This function appears to validate the token" and "this function validates the token" are different claims.

## Common traps

- **Running first:** executing an unknown binary on a real machine to "see what it does." Isolate first, always.
- **Reading everything:** decompiling the whole program instead of following the question. Follow the data.
- **Trusting names:** a function called `verify` may do nothing. Confirm behavior, not labels.
- **One sample:** decoding a format from a single file. Differences between samples carry the information.
- **Silent scope creep:** drifting from the authorized target to a related service or account. Stop and re-authorize.
- **Publishing secrets:** pasting a found key or token into a report or chat. Report its existence and location only.
