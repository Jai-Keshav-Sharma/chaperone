# AGENTS.md — Chaperone build instructions (read this first)

This repo is the implementation of **Chaperone — the deterministic authorization gate for
AI agents.** Deterministic ALLOW / BLOCK / ESCALATE before every tool call, compiled
from plain-English policy, with a tamper-evident ledger you can hand to an auditor.

Positioning: "Seatbelts for `--dangerously-skip-permissions`." Apache-2.0, single Rust
binary, self-hostable. First mover in India's agent-governance layer.

## How to use this repo

All design decisions are LOCKED. Read these before writing code, in this order:

1. `docs/goals.md` — what we're building and why (north star, horizons, OSS/paid split, paper/dataset)
2. `docs/tech-stack.md` — the stack (Rust core + Cedar, sqlx-only storage, React dashboard)
3. `docs/api-contracts.md` — the FROZEN wire formats (DecisionRequest/Response, reason codes)
4. `docs/flows/01..10` — the ten flows; the system IS these flows
5. `docs/data-model.md` — 8 tables, append-only ledger
6. `docs/policy-ir.md` — the rule language (compiler output + engine input)
7. `docs/build-plan.md` — the task-level execution plan (phases, contracts, tests, DoD)
8. `docs/repo-layout.md` — crate structure
9. `docs/threat-model.md` — honest boundaries
10. `docs/compliance-mapping.md` + `docs/aarm-mapping.md` — the standards story
11. `docs/competitive-positioning.md`, `docs/adoption-integration.md`, `docs/scalability-targets.md`
12. `docs/review-findings-resolution.md` — every external-review finding and its fix

## The laws (non-negotiable; any code violating these is wrong)

1. **Fail-closed always.** Interceptor forwards iff it holds a fresh well-formed ALLOW
   for the exact request_id. Every other state is a non-forward. No fail-open flag exists.
   Shadow mode is an explicit operator choice, never a fallback.
2. **No LLM in the decision path.** The gate is 100% deterministic. The LLM lives only
   in the offline compiler, and its output never activates without human approval.
3. **Append-then-respond.** No ledger entry → no verdict → interceptor blocks.
4. **One canonical hashing path.** Everything hashed or byte-compared goes through
   `canonical.rs`. Never string-concatenate preimages; never hash non-canonical JSON.
5. **Append-only ledger.** No UPDATE/DELETE in the ledger package. Ever.
6. **Determinism.** No wall-clock, randomness, or env reads inside evaluation. Time via
   the injected Clock; IDs generated at API boundaries only.
7. **Layering law.** models → ir|engine|ledger|storage|cache|escalation|compiler|docs
   → decision → server|cli. Nothing imports upward. models/ir/engine do zero I/O
   (that's what makes wasm demo + replay possible).
8. **Frozen wire contracts.** DecisionRequest/Response fields are fixed; unknown fields
   rejected. Reason codes: ESCALATION_* family unified.
9. **Trace redaction.** decision_trace carries rule ids, match booleans, operand paths —
   NEVER raw param values. Ledger stores params_hash (raw bytes) only; escalations
   store params_binding_hash (canonical) — the two are distinct, do not conflate.
10. **Honest numbers.** Cite only what the benchmark (E1–E6) measures. Claim AARM
    Aligned, not Conformant (production + evidence + TWG review required).
11. **Windows is first-class** (it's the dev platform): CI matrix includes
    windows-latest; hooks on Windows need CONIN$/CONOUT$ console access; shim needs
    npx.cmd + job-object handling.

## Build order (bottom-up; each step's tests must pass before the next)

1. `chaperone-core/models` — serde types: DecisionRequest/Response, Policy IR, reason codes (docs/policy-ir.md, flows/02)
2. `canonical.rs` + `clock.rs` + golden vectors (data-model, flows/04)
3. `ir` — validation + lint (docs/policy-ir.md)
4. `engine` — IR→Cedar transpile, cedar eval, reference evaluator, differential tests, needs_params, derived attributes
5. `ledger` — chain append/verify/genesis/recovery, RFC 6962 Merkle, C2SP checkpoints + Ed25519 + key_id, anchoring, proofs, export (flows/04)
6. `storage` — schema.rs (8 tables, data-model.md), sqlx for SQLite + Postgres
7. `decision` — DecisionService (flows/02 invariants)
8. `escalation` — lifecycle + sweeper (flows/03)
9. `chaperone-server` — axum routes (decisions, policies, escalations, ledger, health, metrics, ws)
10. `chaperone-cli` — init, hook (flows/05 incl. hook-local approval + ~30s bound), gateway (flows/06 incl. retry-native MRTR + signed requestState), shim (flows/07), doctor, policy/ledger/approve commands
11. `compiler` — provider trait (anthropic|openai-compat|ollama|fixture), pipeline, trust loop (flows/01)
12. `dashboard` — React/TS inbox + stream + ledger explorer
13. `bench` — env, gold, scenarios, runner, E1–E6 (flows/10)

## Skills (multi-harness — identical behavior for every tool)

The following skills are installed for all four harnesses (Codex/agents,
Claude Code, opencode, Command Code) so every contributor gets the same
behavior regardless of tool:

- `.agents/skills/karpathy-guidelines/SKILL.md` — CANONICAL (behavioral coding
  guidelines; the agents.md/agentskills.io ecosystem standard)
- `.agents/skills/research-first-engineering/SKILL.md` — CANONICAL (design-decision
  discipline: research alternatives + incumbents on the internet before choosing;
  simplest reliable, scalable design; no heuristics; no speculative complexity;
  no handling for impossible states)
- `.agents/skills/impeccable/SKILL.md` — CANONICAL (UI anti-pattern detection
  + design-quality rules, 59 deterministic detectors; each harness dir has
  its provider-specific copy)
- `.agents/skills/design-taste-frontend/SKILL.md` — CANONICAL (anti-slop
  frontend design: brief inference, design-system map, dials, pre-flight
  check)
- `.agents/skills/motion-framer/SKILL.md` — CANONICAL (Motion/Framer Motion
  animation patterns)

Copies live in each harness dir (identical content; the impeccable SKILL.md
is provider-tuned per harness — keep each provider's copy intact):
- `.agents/skills/*/SKILL.md` — Codex native (agents.md standard)
- `.claude/skills/*/SKILL.md` — Claude Code
- `.opencode/skills/*/SKILL.md` — opencode
- `.commandcode/skills/*/SKILL.md` — Command Code

MANDATORY CODING BEHAVIOR: before writing, changing, fixing, or refactoring ANY code,
load and apply the `karpathy-guidelines` skill AND the `research-first-engineering`
skill. This is a hard rule, not a suggestion — if either skill's content is not in
your context, pause and load it first.

MANDATORY DESIGN BEHAVIOR (from `research-first-engineering`): before ANY design or
implementation decision (library/crate/dependency, algorithm, schema, protocol, API or
wire shape, data model, config, migration, concurrency, caching, auth, error-handling,
architecture, refactor shape), you MUST (1) research the available alternatives on the
internet from primary sources, (2) find out how incumbents (docs/competitive-positioning.md
cohort — OPA/Cerbos/Oso, MCP gateways, AARM/MCP/Cedar specs — and dominant ecosystem
implementations) solve it, then (3) choose the best-evidenced option and record
`Decision / Why / Alternatives considered / Sources` in the commit body (and update
`docs/` in the same commit if a spec'd behavior changes). No heuristics, no magic
numbers without a source; no speculative abstraction or config nobody asked for; no
handling for states that cannot occur — make impossible states unrepresentable instead.
This is a hard rule, not a suggestion.

MANDATORY UI BEHAVIOR: when building or changing ANY UI component — the dashboard
(React/TS inbox, live decision stream, ledger explorer), landing page, or any other
frontend — load and apply `design-taste-frontend` (layout/typography/color/anti-slop),
`motion-framer` (animation), and `impeccable` (anti-pattern detection + accessibility)
BEFORE writing the component. Run `impeccable detect` on the shipped UI. This is a
hard rule, not a suggestion.

SYNC LAW: if you edit a canonical copy (`.agents/skills/`), apply the identical change
to the other three in the same commit. The four copies must never diverge. (Exception:
impeccable's SKILL.md is provider-tuned — only the canonical `.agents/` copy is the
sync source for karpathy-guidelines, research-first-engineering, design-taste-frontend,
and motion-framer.)

## Conventions

- TDD: write the failing test, confirm RED, minimal code, GREEN, then `cargo test` clean.
- Table-driven tests for the engine; property tests (proptest) for differential; golden
  vectors pinned as literals; FixedClock is the only clock in unit tests.
- Commits: `<type>(<area>): <summary>` — one logical change per commit.
- Changelog: conventional commits are MANDATORY (feat/fix/perf/refactor/revert/docs/test/chore).
  CHANGELOG.md is GENERATED by git-cliff (`make changelog` / `git cliff --latest`) from
  commit history — never hand-edit it. Every user-facing change must have a real,
  changelog-quality commit message, because the changelog IS the commit history.
- Never weaken a test to make a task pass. A differential mismatch is always an engine
  bug — fix the engine, never the test.
- `docs/` is the spec: changing a decision = update the doc in the same commit.
- `docs/review-findings-resolution.md` is the record of all external review findings
  and their resolutions — never silently edit it.

## External facts (verified Aug 2026 — do not "fix" these)

- MCP 2026-07-28 is the final spec: stateless core, MRTR retry-native with signed
  requestState, EMA. Claude Code hooks: nested hookSpecificOutput envelope, four
  outcomes (allow/deny/ask/defer — we emit allow/deny only), deny holds in bypass mode
  (verify per pinned host version).
- AARM v1.0: Core R1–R6 MUST; R4 = five decisions (we ship three — see aarm-mapping).
- EU AI Act: Art. 50 in force Aug 2 2026; Annex III deferred to Dec 2 2027.
- crates.io: `chaperone` is FREE (verified); binary and crate = `chaperone`; reserve
  before launch. GitHub org DECISION (pinned, review-3 N6, updated for rename):
  org `chaperone` is TAKEN (verified) — org candidates to re-check at launch.
