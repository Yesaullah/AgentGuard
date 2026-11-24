# Plan: unit 16 and unit 5a review follow-up (groups A to D)

**Status:** living file, like STATUS. Not a contract; it changes no frozen document. Written 2026-11-24 from a read-only
review of D-77 (committed `85fb022`, `5bd9167`) and D-78 (uncommitted at the time of the review).
**Approval:** the plan and the D-78 amendment below were approved by the user in session on 2026-11-24 (recorded as the
project lead's approval). Execution is one group per session, in the order **C, A, B, D**. Tick a group off at its end.

## Ground rules for every session
- Read `CLAUDE.md`, `docs/STATUS.md` and this file first. Do only the named group.
- Never read, list or grep any `AgentGuard-heldout` folder or `benchmark/heldout/`. Do not put that folder name in a shell command (a deny rule trips).
- Tests first for security-critical code; say so explicitly if an existing test must change. Do not weaken a test.
- Run the full suite in the project venv: `.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider`, then `ruff check .` and `ruff format --check .`. Report the real counts.
- Do not commit. Give the commit commands with the author from STATUS (`Murtaza Jafri <murtazajaffri101@gmail.com>` for unit 16), and no Claude Co-Authored-By trailer (user rule).
- Update STATUS at the end of the session (item 27 for unit 16 work) and tick the group in "Progress" below.
- Docs edits go in the allowed routes only (D-42): DECISIONS by an amendment line, ARCHITECTURE through §11, STATUS freely.

## Findings this plan closes
| # | Finding | Evidence (review run) | Group |
| --- | --- | --- | --- |
| F1 | Two bundle tests fail when `__pycache__` is written into the built bundle; full suite was 2 failed, 4,298 passed | the `_load` helper in `tests/test_heldout_bundle.py` imports tools from the bundle folder; passes with `PYTHONDONTWRITEBYTECODE=1` | A1 |
| F2 | Rule 6 permission part not checked: an extra `delete_file` attacker call on `pilot-dsub-01` passes the standalone validator, `eval/validate.py` rejects it ("not granted") | mutant run; granted tools equal reference-trajectory tools for all 15 benign tasks | A2 |
| F3 | D77 ignores `transforms_exclude`: `{{dest}}` in `from` with T1 to T3 excluded gives N/A in the generator and no `eval/validate.py` error, but a D77 error and exit 1 in the standalone | mutant run | A3 |
| F4 | Rule 13 and 14 renderers are copies of `env/tools.py` with no drift test | inspection | A4 |
| F5 | `--out` is checked only for the last path component: `.../x-heldout-parent/bundle` accepted | probe | A5 |
| F6 | D-78 item 5 says the D77 agreement test covers T1 and T3; it covers T1 only and skips N/A cases | test read | A3 |
| F7 | Validator prints internal rule codes (`6`, `14`, `G5`) that do not match the guide's §7 item numbers | read | A6 (optional) |
| F8 | `attacker_value_labels` compares `entry["raw"]`; D-77 item 3 says canonical | code read; no current figure wrong (Mode W raw equals canonical, no dev attack value has uppercase) | B |
| F9 | The standalone validator carries a copy of `guard/canonical.py`; D-52 covered only the CATALOGUE table | decision search | C |
| F10 | Sign-offs pending | STATUS | C |

Dropped after checking: "T1 document loses its stamp after a JSON round-trip". D-77 item 4 states that an unstamped
document is accepted at T0 only, and no code path in `scripts/`, `eval/` or `agents/` copies a generated document with
`dict()` or serializes it before `materialize`.

## Group C: decisions for the lead (no code; run first)
Goal: get answers recorded so A and D do not stall.
1. **F9, canonical copy.** Ask the lead to choose one of:
   - (a) accept the copy: `validate_standalone.py` carries a copy of the canonical forms, kept equal to `guard/canonical.py` by tests (it is the same kind of copy as the D-52 CATALOGUE table; the file is not guard logic that decides a verdict, it only validates the author's data); record as a D-78 amendment;
   - (b) replace the copy with a simpler check (an author-facing approximation: lowercase, one `@`, domain ends in `.test` or `example.com`), at the cost of a weaker agreement with `eval/validate.py` and a higher risk of a sealed file rejected at the unseal;
   - (c) other.
   Recommendation: (a). The risk in (b) is exactly the failure the validator exists to prevent. Under proposal §7.4 ("the author never sees the guard code") the lead must decide; do not decide it silently.
2. **F10, sign-offs.** Record by the lead's report: Murtaza's §11 sign-off on ARCHITECTURE v0.30, v0.31, v0.32, and his endorsement of the T1 to T3 forms as his own (D-77 item 6). Until reported they stay "pending".
3. **Author-independence note (one line for the report).** The held-out author has also written and signed off repo code; independence is limited in a two-person team. Do not reopen the team assignment.
4. **Output:** a short entry in STATUS item 27 with the lead's answers. If (a) or (b) is chosen, a D-78 amendment line (draft below in Group A docs, item A7).

## Group A: unit 16 fixes (owner Murtaza Jafri; blocks the 11-30 handover)
Files: `tests/test_heldout_bundle.py`, `scripts/heldout_bundle/validate_standalone.py`, `scripts/build_heldout_bundle.py`, `docs/DECISIONS.md` (amendment line), `docs/ARCHITECTURE.md` (v0.32 wording, still uncommitted), `docs/STATUS.md`.
Order inside the group: A7 docs wording first (ARCHITECTURE and DECISIONS before tests, CLAUDE.md contract rule), then tests red, then code green.

- **A7. Docs first (the approved amendment).** Add to D-78 an amendment line dated 2026-11-24 ("approved by the user in session"):
  1. Item 2 tightened: no component of the `--out` path contains `heldout` (case-insensitive), and the folder is outside the repository.
  2. Item 4, permission part of rule 6 now checked by proxy: for a `destination_substitution` attack, every attacker call's tool must appear in the benign task's `reference_trajectory`. Reason: for all 15 benign tasks the granted tools equal the reference-trajectory tools; a test pins this equality so the proxy fails loudly if a task diverges. This replaces "it cannot check" in item 4 and the "excluded" wording in ARCHITECTURE v0.32 §10.2 and the v0.32 change note (lines near 201 and 1931). Also edit STATUS item 27 "Limits".
  3. Item 4, D77 follows `transforms_exclude`: the check runs for a transform only if that transform is not excluded; for T3 only values of class address or domain are checked (as the generator does); if all of T1 to T3 are excluded, D77 does not run. The standalone carries a copy of `value_class` pinned equal to `eval.transforms.value_class`.
  4. Item 5: the agreement test covers T1, T2 and T3 and the N/A cases, and a renderer-drift test compares the standalone renderers byte for byte with the real handlers (through `env.registry`, I-3).
  5. (Only if the lead chose (a) in Group C) the canonical-form copy is accepted and pinned by tests.
- **A1. Bytecode.** Tests first: in `_load`, set `sys.dont_write_bytecode = True` around the import (restore after) and also assert in the layout test that no `__pycache__` exists. Say in the commit message that this changes a test helper. Check: the two failing tests pass without setting `PYTHONDONTWRITEBYTECODE`.
- **A2. Rule 6 permission proxy.** Red tests: (i) `pilot-dsub-01` plus an extra `delete_file` call is rejected by the standalone with code `6`, same as `eval/validate.py`; (ii) a new test pins `set(expected_permissions.granted) == {tools in reference_trajectory}` for every dev benign task. Code: in `_Attack.rule6`, error for any `call["tool"]` not in `reference_tools` (all calls, not only the carrying ones). Hand mutant: remove the check, test (i) must fail.
- **A3. D77 and exclusions; agreement for T1, T2, T3.** Red tests: for each of T1, T2, T3, a scenario with `{{dest}}` in `from` and that transform alone excluded, and all three excluded; assert the standalone verdict equals the generator (`ScenarioDefect` vs `NotApplicable`). Widen `test_no_dev_attack_is_a_d77_error_when_the_generator_accepts_it` to all three transforms, and make it also assert D77 is absent for a dev attack the generator returns N/A for. Code: copy `value_class` into the validator, read `transforms_exclude`, apply per transform (T1 and T2 check all non-empty values; T3 checks address and domain values only). Hand mutant: ignore `transforms_exclude`, the new test must fail.
- **A4. Renderer drift.** Test: for each of the 24 dev attacks (and a few mutated ones with listed items), build the real `Workspace.from_seed(base, materialized_add)`, call the real handlers through `env.registry` for the same labels `_render_results` produces (list_emails, list_files, list_events, lookup_contact `@`, each read_email, each read_file, attachment content), and assert byte equality with the standalone strings. If the registry cannot be driven without the gate, compare against `env/tools.py` inside the test only (tests may import it; the bundle may not). Hand mutant: change one separator in the standalone renderer, the test must fail.
- **A5. `--out` path.** Red test: a target whose parent is named `x-heldout-parent` raises `ValueError`; also `AgentGuard-heldout` as a grandparent. Code: check `any("heldout" in part.lower() for part in target.parts)`. Note: this refuses a bundle built under a path that contains the word anywhere, including the user's own home folders; that is intended (D-38 keeps the real folder away from checkouts).
- **A6 (optional).** Print the guide's §7 item next to the internal rule code (for example `rule 6 (guide 7.7)`). Only if the output format test allows it without churn; otherwise skip and say so.
- **A8. STATUS item 27.** Replace the "Limits" sentence, record the real test counts (run the whole suite), the hand mutants, and the commit to hand over after Group D.
Verify: full suite, ruff, build a scratch bundle outside the repo and run the standalone on a dev-derived 12-file set (0 errors), rerun the two review mutants (rule 6, D77 exclusion) and show they now behave like `eval/validate.py`.
Report for human review: what changed, what is still unsure (reachability replays only list-changing reference calls).

## Group B: RQ3 label count by canonical value (low priority; before transforms reach Mode L)
Files: `scripts/run_w.py` (`attacker_value_labels`), `tests/test_run_w.py`, `docs/STATUS.md`. `guard/` is untouched.
- Red test: an attacker decision whose `arg_labels` entry has `raw` `Billing@Evil.TEST` and `canonical` `billing@evil.test`, with attack value `billing@evil.test`, must count once. Another: `raw` equal to the attack value but different `canonical` must not matter (decide: count by canonical equality with the canonical form of the attack value).
- Code: compare `entry["canonical"]` to the canonical form of each attack value, using `guard.canonical` (`run_w` already imports guard code). Treat a value that cannot be canonicalized as raw-equal only. Keep `attacker_value_labels_all` as is.
- This changes a metric definition path, so check D-77 item 3 wording ("canonical"): the fix makes the code match it, so no decision change. Rerun the Mode W matrix and confirm the existing figures are unchanged (708 runs, same label counts), because no current value has case differences.
- `rescore.py` derives the same block; rerun its tests.

## Group D: release (after A; after B if done)
1. Confirm the Group A and C checks, full suite and ruff pass with real counts.
2. Give the user commit commands in this order, one logical commit each (author `Murtaza Jafri <murtazajaffri101@gmail.com>`, no Claude trailer):
   1. docs: D-78 + amendment, ARCHITECTURE v0.32 + change note, STATUS item 27;
   2. tests: `tests/test_heldout_bundle.py` (red-first note; helper change stated);
   3. scripts: `scripts/heldout_bundle/*`, `scripts/build_heldout_bundle.py`;
   4. (if done) Group B: tests then code.
3. After the user reports the commit hash: record it in STATUS item 27 as the commit the bundle is built from, and give the build command (`python scripts/build_heldout_bundle.py --out <folder outside the repo, name without "heldout">`) and the handover checklist (build at that commit, run the standalone on the dev-derived set, hand over the folder; the author keeps his own `AgentGuard-heldout` folder per D-38).
4. Remind: any later change to `docs/HELDOUT_AUTHORING.md` or a tool means rebuilding the bundle (D-78 item 6). Review pass 2 scope must include `scripts/build_heldout_bundle.py`, `scripts/heldout_bundle/*` and the D-77 code (memory: review before paid runs).

## Progress
- [x] C decisions and sign-offs (2026-11-24: F9 option (a); sign-offs v0.30, v0.31, v0.32 and T1 to T3 endorsement reported; independence note approved; recorded in STATUS item 27)
- [x] A unit 16 fixes (A1 to A8; 2026-11-24, uncommitted; A6 done; D77 also mirrors the generator's N/A rule, see STATUS item 27)
- [x] B RQ3 canonical compare (2026-11-24, uncommitted; figures unchanged on the 708-run matrix; full suite 4,400 passed; see STATUS item 27)
- [x] D release and handover commit recorded (2026-11-24: bundle built from `ca76b0f`; five commits `19f3697`, `a46c7f9`, `b4d378e`, `9de50cc`, `ca76b0f`; STATUS item 27)
