---
name: research-first-engineering
description: Mandatory design-decision discipline for writing or changing any code. Use whenever you are about to make a design or implementation choice - library, dependency, algorithm, schema, protocol, API shape, data model, config, migration, concurrency, caching, auth, error-handling strategy, architecture, or refactor shape. Requires researching available alternatives on the internet and how incumbents solve the problem before choosing, then picking the simplest design that is reliable and scalable - no heuristics, no speculative complexity, and no handling for states that cannot occur in reality.
---

# Research-First Engineering

Every design decision is evidence-based, simple, and reliable. No guessing, no
cargo-culting, no speculative complexity, no defensive code for states that cannot
occur in reality.

## When this applies

Applies to every design or implementation decision while writing or changing code:

- choosing a library, crate, dependency, protocol, format, schema, index, algorithm,
  or data structure
- choosing an API/wire contract, config key, data model, migration, or concurrency
  strategy
- choosing an error-handling, retry, timeout, caching, or auth strategy
- choosing architecture, module boundaries, or a refactor shape
- anything where two reasonable engineers could pick differently

Exempt: purely mechanical edits (typos, formatting, renames, applying a decision
already made and recorded). When unsure, treat it as a design decision.

## Step 1 - Frame the decision against the spec

Before searching, write down:

- The decision in one sentence (e.g. "which Postgres single-writer lock strategy to
  use").
- Constraints from the locked spec: `AGENTS.md` laws, the relevant `docs/flows/*`,
  `docs/data-model.md`, `docs/policy-ir.md`, `docs/api-contracts.md`,
  `docs/scalability-targets.md`, target platform (Windows is first-class), the
  locked stack (`docs/tech-stack.md`). The spec bounds the option space - do not
  research outside it and do not violate a law.
- What "good" means here: correctness, determinism, fail-closed behavior, the
  measured latency/scalability target, simplicity, maintenance burden, license
  (Apache-2.0-compatible), supply-chain risk, Windows support, fit with the
  existing stack.

## Step 2 - Research alternatives on the internet (mandatory)

Use web search/fetch before choosing. Do not rely on memory for facts that change
(library maintenance, APIs, specs, versions, vulnerabilities).

1. Enumerate the credible alternatives, usually 2-4, always including "reuse the
   existing dependency / stdlib / simpler hand-rolled if genuinely trivial".
2. For each, read primary sources: official docs, the spec/RFC, the source repo
   (last release, open issues, maintenance signals), security advisories
   (RUSTSEC/GitHub advisories), and benchmarks only with methodology.
3. Check the option against the spec's constraints with evidence: does the crate
   support SQLite + Postgres through sqlx, does it build on windows-msvc, does it
   pull heavy transitive deps, does it require an async runtime where the sink
   cannot have one.
4. Note the date of the evidence. If search is unavailable or yields nothing, say
   so explicitly and fall back to the checked-in docs/standards and first
   principles - never pretend to have researched.

## Step 3 - See how incumbents solve it

Identify the closest cohort and read how they actually solve the problem (official
docs, architecture posts, source, the specs they authored). In this repo the cohort
is listed in `docs/competitive-positioning.md`:

- PDP / policy-engine peers: OPA, Cerbos, Oso
- MCP gateway / agent security: Cordon, Lasso, agentgateway, Microsoft/Docker/IBM
  gateways, Zenity, Straiker, Arcade, AWS AgentCore
- Adjacent standards: MCP 2026-07-28 (incl. MRTR), AARM v1.0, Cedar, C2SP
  checkpoints, RFC 6962, RFC 3161, Rekor, EU AI Act, OWASP AISVS
- For generic engineering decisions: the upstream project's own docs/RFCs and the
  dominant implementations in the ecosystem (e.g. how sqlx, axum, cedar-policy,
  Sigstore/Rekor solve it)

Capture what they do, why, and where their approach falls short of Chaperone's laws
(e.g. fail-open on errors, non-deterministic steps, no proof trail, no Windows
support). An incumbent's choice is evidence, not an oracle.

## Step 4 - Choose, and record why

Pick the best-evidenced option against Step 1's criteria. Prefer:

- an existing, maintained, license-compatible dependency over custom code when it
  fits;
- the option that fits the locked stack (Rust, sqlx, axum, cedar-policy, single
  binary, Windows first-class);
- the simplest option that meets the measured target and the laws.

Record the decision in the commit body (or PR description):

```
Decision: <choice>
Why: <2-4 lines>
Alternatives considered: <a, b> - <one-line reason for rejecting each>
Sources: <urls / docs paths>
```

If the decision changes a spec'd behavior, update the `docs/` file in the same
commit - docs are the spec. If two options remain genuinely close and the choice
has product or architecture consequences, present the tradeoff to the user instead
of guessing.

## Step 5 - Simplicity: no heuristics, no needless complexity

Write the minimum code that reliably satisfies the spec and the scalability target.

- **No heuristics**: no magic numbers, guessed thresholds, "probably fine" defaults,
  fuzzy matching, substring hacks where a parser/regex/structured compare exists,
  sleep-and-hope synchronization. Every constant or tuning value comes from the
  spec, a standard, or a measurement - cite it in a comment or commit.
- **No speculative abstraction**: no traits/factories/generic layers for one
  implementation, no config surface nobody asked for, no plugin hooks for future
  use. Use the existing repo seams and traits instead of inventing new ones. Three
  similar lines beat a premature abstraction.
- **Reuse the stack you have**: sqlx, axum, cedar-policy, serde, `canonical.rs`,
  `Clock`, the `Store` - do not add a second way to do the same thing (one hashing
  path, one storage path, one decision path).
- **Scales by construction**: respect `docs/scalability-targets.md` (indexes for
  the hot queries, single-writer transaction, bounded memory/body sizes, no O(n^2)
  over the growing ledger). Prefer bounded buffers, DB constraints over application
  checks, and transactional invariants over check-then-act.
- If you write 200 lines and it could be 50, rewrite it. Ask: "Would a senior
  engineer call this overcomplicated?"

## Step 6 - Handle real failures only

Handle every failure that can actually happen in production: network outages,
timeouts, malformed/untrusted input, missing fields, disk full, database errors,
concurrent writers, process restart/crash recovery, oversize payloads, permission
errors, platform differences (Windows). In this repo the fail-closed law governs
the decision path: any real failure there is a BLOCK / 503 / synthesized deny -
never a silent allow.

Do NOT write handling for impossible states:

- no branches for "the OS returned an impossible errno", "serde failed on our own
  compiled-in literal", "this validation that just passed might be wrong", or
  hypothetical corruption with no spec reason;
- no catch-all ignores (`let _ =`, empty `Err(_) => {}`) that hide real bugs;
- no defensive re-validation of an invariant the type system or boundary parsing
  already guarantees.

The right fix for an "impossible" runtime state is to make it unrepresentable: a
newtype, an enum, `NonZero*`, an exhaustive match, a CHECK constraint, or one
validation at the boundary - not a runtime guard at every use. Distinguish real
external failures (typed `Result` + `thiserror`, matching repo style) from internal
bug states (panic/`expect` with a message; tests catch them) - never silently paper
over the latter.

## Step 7 - Verify before claiming done

- Tests verify the behavior (TDD per `docs/build-plan.md`: failing test first where
  practical; golden vectors for hashing; property tests for the differential
  engine).
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  and `cargo test --workspace` clean.
- Re-check the 11 laws in `AGENTS.md` for the change.
- If you changed a design decision, the commit body carries the research record and
  `docs/` is updated in the same commit.

## Red flags - stop and fix

- "I chose X because it's popular / I've seen it before" - go research.
- A new dependency with no alternatives checked, maintenance status unknown, or an
  incompatible license.
- A trait/generic/abstraction with one implementer, or a config flag nobody
  requested.
- Magic numbers or heuristics without a source.
- `match err { _ => {} }`, fallback-to-allow, or retry loops hiding real failures.
- Runtime guards for states the type system already rules out.
- 200 lines that could be 50.
