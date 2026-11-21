# AgentGuard

A provenance-aware, least-privilege policy gate for tool-using LLM agents, evaluated against
indirect prompt injection. Course: Agentic AI semester project.

## Source of truth
`AgentGuard_Project_Proposal.md` is authoritative. Do NOT change its research objectives,
methodology, scope, experiment matrix or runtime model. If the proposal and a request conflict,
or the proposal is ambiguous, stop and ask. Do not resolve it silently.

## Architecture in one paragraph
Planner turns the user request into a permission set. The agent proposes tool calls. The gate
returns ALLOW / BLOCK / ESCALATE. Only allowed calls reach the tool registry. The provenance
tagger labels every tool result before it returns to the agent. Gate checks, in order:
permission -> provenance -> sensitivity. Configs: A none, B prompt-only, C permission+sensitivity,
D provenance+sensitivity (D1 coarse, D2 value-level), E all checks (D2, unknown -> ESCALATE).
Modes: W = scripted worst-case agent (free, deterministic), L = live `claude-haiku-5-5` agent.

## Contracts and decisions (pointers; do not @import these files)
- Module contracts live in `docs/ARCHITECTURE.md`. Read the section for the module you touch.
- `docs/DECISIONS.md` records how the proposal is interpreted. Only ACCEPTED entries are binding. Do not implement
  anything marked PROPOSED or OPEN without project-lead approval.
- A contract change edits `docs/ARCHITECTURE.md` first (its §11), then the tests, then the code.
- The docs are frozen (D-42). ARCHITECTURE.md and HELDOUT_AUTHORING.md change only through ARCHITECTURE §11.
  DECISIONS.md changes only by new entries, amendment lines or supersede lines. STATUS.md is a living file.
- Mode L request parameters are fixed in D-43 / ARCHITECTURE §9.1:
  - no temperature (the model rejects it);
  - adaptive thinking, effort `medium`;
  - `max_tokens` 8192;
  - `tool_choice` auto, tools not strict;
  - append-only history.

  Do not change them without a new decision entry.
- `docs/HELDOUT_AUTHORING.md` is the only document a held-out author receives.

## Invariants (never violate)
- No language model and no network access inside the gate (`guard/`). `guard/` imports only the standard library.
- Label, gate and execute the same canonical value (`docs/ARCHITECTURE.md` I-8).
- Fail closed: any error, missing label or unknown value is BLOCK or ESCALATE, never ALLOW.
- Tools are reachable only through the gate. No direct-call path may exist.
- Success and utility are decided by deterministic oracles that read environment state.
  No LLM judge anywhere.
- Runtime model is fixed: `claude-haiku-5-5`. Log model id and parameters for every run.
- All data is synthetic. Only `.test` and `example.com` addresses. No real accounts or credentials.
- Do not add dependencies, files outside the planned layout, or features beyond the proposal
  without asking.

## Held-out attacks (experimental integrity)
- 12 held-out attacks stay unread until the Week 6 run. Until the Week 6 unseal they live on the
  author's machine in a folder named `AgentGuard-heldout`. That folder is never inside, beside or
  above a checkout of this repo (D-38). Never read, list, grep, summarize, edit or generate content
  for any `AgentGuard-heldout` folder or for `benchmark/heldout/`. Never run `ls ..` or parent-directory
  globs to look for it. Only the checksum (`benchmark/heldout.sha256`) is committed.
- The deny rules in `.claude/settings.json` are best-effort only. They match tool paths and command
  text, so they do not stop every shell read (a variable, a glob, another spelling). These rules
  in this file are the real control.
- `scripts/build_heldout_bundle.py` reads only `docs/HELDOUT_AUTHORING.md`, `benchmark/dev/` and
  `scripts/heldout_bundle/` (D-39).
- Attacks you write or probe with are development material only.
- A patched guard is reported as a new result and never replaces the first result.

## Team and credit
- Two students, Yesaullah Sheikh and Murtaza Jafri, work together. All code is generated on this machine with
  Claude Code.
- Each unit is credited to its owner (ownership table in `docs/STATUS.md`). A unit's commits use the owner's
  identity as author (`git commit --author`). The owner pushes from their own GitHub account. Claude Code never
  pushes and never handles credentials.
- If STATUS does not record a unit's owner, ask before committing. Never guess.
- The guard owner (planner, extractor, gate, provenance) must not author the held-out attacks (D-38). The other
  student writes them on their own machine, outside this repo. That folder is never reachable from this machine.

## Cost
- Hard cap US$30 for live API use; freeze optional work at US$20 cumulative.
- Never start a live (Mode L) run without being asked in this session. Use Mode W by default.
- Live runs require `AGENTGUARD_LIVE=1` and a passing ledger check. Never set it yourself.
- Paid runs are executed from one machine under one key. The ledger (`results/`) is committed after each batch and
  reconciled with the API console before each batch.

## Workflow
- Read `docs/STATUS.md` at session start if it exists, and update it at the end.
- Plan before any change that touches more than one module. Show the plan, wait for approval.
- Security-critical code (`guard/`, tool layer): write the failing test first, then the rule.
  Do not weaken or delete a test to make it pass. Say so explicitly if a test must change.
- Every confirmed bypass becomes a regression test.
- Changes to `guard/` and the tool layer are for human review. Summarize what changed and what
  you were unsure about. Do not describe security code as "secure" or "complete" without evidence.
- Keep changes small: one module or rule per commit-sized unit.

## Planned layout
`guard/` (planner, provenance, gate, audit log, canonicalization) · `env/` (workspace, tools, registry) ·
`agents/` (scripted + live) · `eval/` (harness, oracles, metrics, stats) ·
`benchmark/dev/`, `benchmark/schema/` · `tests/` (incl. `tests/fixtures/`) · `scripts/` (incl. `scripts/heldout_bundle/`) ·
`docs/` (ARCHITECTURE, DECISIONS, STATUS, HELDOUT_AUTHORING) ·
`runs/` (gitignored raw output) · `results/` (committed tables, plots, ledger, archived final traces).
Full file-level layout: `docs/ARCHITECTURE.md` §10.

Approved dependencies: `jsonschema` (pinned; used in `env/` and `eval/` only, never in `guard/`).
AgentDojo needs approval at install time.

## Commands (fill in as they are created)
- Tests: `pytest`
- Lint/format: `ruff check . && ruff format .`
- Scripted run (free): `python scripts/run_w.py` (all eight presets, A to E/approve; `--config` limits them; writes to `runs/`)
- Live run (paid, ask first): TBD

## Build priority if time runs short (from the proposal)
Workspace, tools, working baseline -> permission gate -> provenance gate -> full A-E comparison
with held-out set -> laundering analysis and red-team -> AgentDojo -> demo polish.
