# Hukix Skill — Arena Review

**Skill name:** `arena-review`

**Purpose:** For a hard or shape-defining task, build several independent
candidates, judge them against fixed criteria, and graft the strongest parts
into one final answer instead of betting everything on the first attempt.

## When to use

- Architecture, naming, landing-page, or algorithm choices with no obvious winner.
- A task where one attempt would lock in the wrong shape early.
- The user asks for options with a real recommendation, not a list.

## Workflow

1. **Fix criteria first.** Correctness, simplicity, cost, risk, fit with the
   existing code. Write them down before generating anything.
2. **Independent candidates.** Produce 3 candidates that genuinely differ in
   approach, not three wordings of one idea. Each gets its trade-offs stated.
3. **Test, do not vibe.** Where code is involved, run the same checks on each
   candidate: tests, size, speed, failure cases. Scores come from evidence.
4. **Pick a base, graft the rest.** Choose the strongest candidate as the
   spine; move proven better parts from the others into it, noting each graft.
5. **Proof check.** The final version passes the original criteria, and the
   report says why each loser lost — so the decision can be revisited later.

## Output

Winner, grafted parts, criteria table with evidence, and the rejected
options with one-line reasons.

## Source note

Idea seen in the public skills directory (shrimpwtf/oh-my-pstack, MIT).
Written in Hukix's own words; no text copied.
