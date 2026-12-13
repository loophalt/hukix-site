# Hukix Skill — Mermaid Diagrams

**Skill name:** `mermaid-diagrams`

**Purpose:** Turn a system, flow, or data model into a clean Mermaid diagram
that renders in Markdown, docs, and Hukix chat — and keep it true to the code.

## When to use

- The user asks for a flowchart, sequence, class, ER, state, or architecture diagram.
- A README or design doc needs a picture of how parts connect.
- An existing Mermaid block is broken, unreadable, or out of date.

## Workflow

1. **Read first.** If the diagram describes real code, read the code before
   drawing. Every box and arrow must name a real module, table, or step.
2. **Pick one diagram type.** Flowchart for decisions, sequence for calls
   between parts, ER for tables, state for lifecycles. One question per diagram;
   split big systems into a top view plus detail views.
3. **Name plainly.** Short labels a new teammate understands. Keep ids simple
   (`api`, `db`, `queue`) and put the human name in the label.
4. **Direction and grouping.** Left-to-right for pipelines, top-down for
   hierarchies. Group with subgraphs only when the group is a real boundary
   (service, layer, trust zone).
5. **Validate syntax.** Quote labels with special characters, avoid reserved
   words as ids, and render or lint the block before delivering it.
6. **Proof check.** Count boxes against the source: no invented component,
   no missing failure path the user asked about. State what the diagram
   deliberately leaves out.

## Output

The Mermaid code block, one line on what it shows, and a note on any part
that could not be verified from the source.

## Source note

Idea seen in the public skills directory (veelenga/claude-mermaid, MIT).
Written in Hukix's own words; no text copied.
