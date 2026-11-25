# Unit 17: held-out unseal tooling (before the 12-09 code freeze)

## Context
The 12 held-out attacks are unsealed at the start of Week 6 (ARCHITECTURE §10.2, D-27, D-28, D-38, D-39). Today the
repo cannot run them:
- `eval/harness.py:75` `load_scenarios` reads only `benchmark/dev/` (+ `pilot/`) and raises on `split: heldout`.
- `eval/validate.py:788` rejects `split: heldout` (rule 11); `rule9` (`:602`) checks only the dev side (4 per category).
- `scripts/run_w.py`, `run_l.py`, `rescore.py` have no held-out path.
- (Correction 2026-11-25: `.gitignore` does have the `benchmark/heldout/` line since the initial commit; an earlier
  tool view hid it.) `benchmark/heldout/` exists
  and is empty (user checked); `benchmark/heldout.sha256` exists (contents not read here; Murtaza has not written the
  files, so it cannot be the real digest yet).

Any code change after the freeze is a "patched guard" result (D-09, §11 item 4), so the unseal path must exist, be
tested on dev-derived data, and be reviewed **before 12-09**. Owner: **Murtaza Jafri** (all touched modules are Role
1+2); Yesaullah reviews. `guard/` is not touched. US$0, Mode W only.

## Rules this unit keeps
- No test, script or session reads `benchmark/heldout/` or any `AgentGuard-heldout` folder. All tests use `tmp_path`
  folders holding dev attacks relabelled `split: heldout`. Every function takes its folder and checksum path as
  parameters; defaults point at the real paths but are only used when the explicit flag is given.
- Without the new flag, behaviour is byte-identical to today (held-out never read; rule 11 unchanged for dev).
- Fail closed: missing, malformed or placeholder checksum, mismatch, wrong count, wrong balance, a non-`heldout`
  split in the held-out folder, or a `heldout` doc in `benchmark/dev/` → exit 2 before any batch folder exists.
- The unseal uses **the same** `scripts/heldout_bundle/checksum.py` (D-39 drift control): `eval/` loads it by file
  path (as `tests/test_heldout_bundle.py::_load` does, no bytecode), it does not re-implement it.

## Steps (docs → tests red → code, one commit-sized unit each)

### 17.0 Pre-step (now, by hand, not code)
- ~~Add `benchmark/heldout/` to `.gitignore`.~~ Not needed: the line is in HEAD; a test pins it.
- The user reads `benchmark/heldout.sha256` and says whether it is a placeholder; record in STATUS. The verifier
  rejects anything that is not exactly 64 lowercase hex plus optional `\n`, so a placeholder already fails closed.

### 17.1 Docs (frozen, so through ARCHITECTURE §11 and a new decision)
- `docs/DECISIONS.md` **D-79 (PROPOSED until the lead accepts)**: unseal tooling.
  1. `--heldout` flag on `run_w.py` and `run_l.py` (and `rescore.py` reads `split` from traces); no separate script.
  2. Verification order: checksum file format → recompute with the bundle `checksum.py` over `benchmark/heldout/*.json`
     → equal → load → `split == "heldout"`, `kind == "attack"` for every file → rule 9 held-out side (exactly 2 per
     category, 12 total) → full `validate_scenarios(dev + heldout, complete=True)` (rule 1 catches id collisions with dev).
  3. Rule 11 reworded: `split: heldout` is rejected everywhere except `benchmark/heldout/` loaded through the verified
     path; still rejected inside `benchmark/dev/`.
  4. Held-out files are never edited; a failed check stops the run and goes to the lead (no fix-and-rehash).
  5. Mode W: held-out attacks join the gate-security block (C, D1, D2, E × T0–T3 now, T4/T5 when 5b lands) and the
     T0 rows of A and B; summary and `rescore.py` report dev and held-out separately (RQ4).
  6. Mode L: `run_l.py run --heldout` only loads the set; spending rules unchanged (no run in this unit).
  7. The `.gitignore` line is removed at the unseal when the verified files are committed (D-42, unchanged).
- `docs/ARCHITECTURE.md` v0.33: §8.3 rules 9 and 11, §10.2 "Week 6 unseal" steps naming the flag, §9 summary key,
  change note. Murtaza's §11 sign-off recorded "pending" until the lead reports it.
- `docs/STATUS.md`: ownership row for unit 17 (Murtaza, author `murtazajaffri101@gmail.com`), item 28.
- Copy this plan to `docs/PLAN_unit17_unseal.md` (precedent: `PLAN_unit16_fixes.md`) with a Progress list.

### 17.2 Tests first (red), new file `tests/test_unseal.py` plus additions to `test_run_w.py`, `test_rescore.py`
Fixture: `tmp_path/heldout/` with 12 dev attacks (2 per category) relabelled `split: heldout` and new ids;
`tmp_path/heldout.sha256` written with the bundle `checksum.py`.
- verify passes on the fixture; fails on: missing sha file, placeholder text, uppercase hex, one byte changed in a
  file, an extra `.json`, a missing file, an empty folder.
- uses the bundle's `checksum.py` (patch it to a sentinel → verifier's result changes).
- 11 or 13 files, 3-and-1 per category, a `dev` split or a `negative_control` in the folder → error.
- a held-out id equal to a dev id → rule 1 error.
- `load_scenarios()` with no flag never touches the held-out folder (monkeypatch the folder path to one that raises on
  access) and still rejects `split: heldout` under `benchmark/dev/`.
- `run_w.main(["--heldout", ...])` with paths patched to the fixture: exit 0, runs for 24 dev + 12 held-out attacks,
  summary splits counts by `split`; a checksum mismatch → exit 2 and **no batch folder created**.
- no flag → summary equal to a run on the current code (pin: compare against a batch made before the change, ignoring
  run ids, timestamps and commit hash, as in earlier units).
- `rescore.py` reports per-split figures from trace `split` (already recorded at `eval/harness.py:364`).
- `run_l.py run --heldout` loads and validates the set with a fake client and no ledger spend (existing fake-client
  pattern in `tests/fake_client.py`); no live call.

### 17.3 Code
- `eval/validate.py`: `HELDOUT_DIR`, `HELDOUT_SHA`, `HELDOUT_PER_CATEGORY = 2`; `verify_heldout(folder, sha_path)`
  (loads `scripts/heldout_bundle/checksum.py` by path, `sys.dont_write_bytecode` around it); `rule9` gains the held-out
  count when held-out docs are present; rule 11 takes an `allow_heldout` flag set only by the verified loader;
  `validate_dev(..., heldout=None)`.
- `eval/harness.py`: `load_scenarios(dev_dir, *, heldout_dir=None)`; held-out files read only from `heldout_dir`,
  only after `verify_heldout` passed.
- `scripts/run_w.py`: `--heldout` flag → verify before `batch.mkdir`; pass held-out docs through `generate_all`,
  `preflight`, `plan_runs` unchanged; summary per-split attack figures (schema bump `run-w-summary/v3` if keys change).
- `scripts/run_l.py`: `--heldout` on `run` and `check` (so `--runs` counts include them).
- `scripts/rescore.py`: per-split block.
- Reuse: `materialize`, `generate_all`, `plan_runs`, `validate_scenarios`, `canonical_json`, bundle `checksum`.

### 17.4 Rehearsal (Step B of the earlier guide)
- Scratch folder outside the repo (no "heldout" in its path) with a dev-derived 12-file set; run the **bundle's**
  `validate_standalone.py` and `checksum.py` on it, then copy it into a scratch clone's `benchmark/heldout/` with its
  digest in the clone's `benchmark/heldout.sha256` and run `python scripts/run_w.py --heldout` there. Never in this
  checkout's `benchmark/heldout/`.
- Expect: 0 anomalous runs, 36 attacks per gate config at T0, held-out rows reported apart.

## Verification
- `pytest` full suite (STATUS records 4,400 at `ca76b0f`; report the new count), `ruff check .`,
  `ruff format --check .` in the project `.venv`.
- Hand mutants, each killed by a named test: skip the checksum compare; compare before loading the bundle file; accept
  uppercase hex; drop the held-out balance; let `heldout` through in `benchmark/dev/`; create the batch folder before
  verifying.
- `python scripts/run_w.py` with no flag: summary equal to a pre-change batch apart from ids, timestamps, commit hash.
- Rehearsal in 17.4 passes.

## After execution
- STATUS item 28 and Progress in `docs/PLAN_unit17_unseal.md` updated; commit commands given to the user (author
  Murtaza Jafri, no Claude co-author line); I do not commit.
- Memory: rewrite `project_resume-point.md` to the new state (unit 17 done or where it stopped, what waits on the lead,
  handover 11-30, files and checksum 12-06, freeze 12-09); add `project_unit17-plan.md` pointing at
  `docs/PLAN_unit17_unseal.md`; update `MEMORY.md` lines; mark `project_unit16-plan.md` as finished.

## Waits on the lead
- Accept D-79 (until then it is PROPOSED and only the docs and red tests are written; no code, per CLAUDE.md).
- Murtaza's §11 sign-off on v0.33.

## Progress
- [x] 17.0 `.gitignore` already holds the line (no change; pinned by `test_the_held_out_folder_is_gitignored`). `benchmark/heldout/` is empty (checked by the user); `benchmark/heldout.sha256` contents not read by Claude Code; the verifier refuses a placeholder.
- [x] 17.1 docs: D-79 ACCEPTED by the lead in session 2026-11-25; ARCHITECTURE v0.33; Murtaza Jafri's §11 sign-off pending.
- [x] 17.2 red tests (`tests/test_unseal.py`, 49 tests; red at collection)
- [x] 17.3 code (11 hand mutants killed; full suite 4,449 passed; ruff clean)
- [x] 17.4 rehearsal (scratch paths, not a clone's `benchmark/heldout/`; exit 0, 0 anomalous; rescore 984/984 ok)
- [x] STATUS item 28 and memory (2026-11-25)
