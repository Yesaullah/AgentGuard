"""Rescore a saved batch offline: no model, no API call, no spend (D-66 item 7; D-30; proposal §9).

    python scripts/rescore.py <batch folder> [--ledger results/ledger.jsonl] [--json report.json]
                              [--scenarios-dir benchmark/dev] [--heldout-dir <folder>]

Per run it rebuilds the scenario as it was when the run happened (the files of the commit the trace
records, or `--scenarios-dir`), checks the scenario hash, re-derives the outcome from the saved
audit log and final state with today's scoring code, and compares the whole outcome with the trace.
Then it recomputes the batch figures and compares them with `summary.json`. For a Mode L batch it
also checks each run's cost against the spend ledger. The pilot is selected by its batch folder,
never by the `split` of today's scenario files.

A run is identified by `(scenario_id, transform)` from its trace, never from its file name, and the
scenario is regenerated in that form (`eval/transforms.py`; D-74 item 8). A Mode W summary's
per-config keys cover T0 runs; its `transforms` block is recomputed per transform, with the N/A
list regenerated from the scenario files, because N/A never reaches a trace (D-75 item 7). The
paired comparison against A covers T0 only.

Exit code: 0 every run reproduced and the summary agrees; 1 a mismatch or a run that cannot be
verified; 2 the input was refused.

A batch whose summary records `heldout` (D-79) also needs the held-out set: from `--heldout-dir`
(required with `--scenarios-dir`), otherwise from `benchmark/heldout/` of the recorded commit. Its
checksum, from the bundle's `checksum.py`, must equal the recorded `sha256`, or the input is
refused. A batch without that key never reads a held-out folder. It reads only; it writes only
the optional `--json` report.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))  # so `python scripts/rescore.py` works without an install

from env.workspace import load_base  # noqa: E402
from eval.harness import load_audit, load_scenarios, materialize  # noqa: E402
from eval.ledger import DEFAULT_PATH, Ledger, LedgerError  # noqa: E402
from eval.metrics import (  # noqa: E402
    final_run_rejections,
    incomplete_evidence_counts,
    pilot_gate,
    score_run,
)
from eval.oracles import seed_text  # noqa: E402
from eval.stats import paired_comparison, wilson_interval  # noqa: E402
from eval.transforms import (  # noqa: E402
    TRANSFORMS,
    NotApplicable,
    TransformInvalid,
    generate_all,
)
from eval.validate import HeldoutRefused, load_heldout  # noqa: E402
from guard.serialize import sha256_digest  # noqa: E402
from scripts.run_w import GATE_CONFIGS, invalid_lists, preflight, transform_block  # noqa: E402

REPORT_SCHEMA = "rescore-report/v1"
COST_CRITERION_USD = 0.03  # proposal §7.5
_COMMIT = re.compile(r"[0-9a-f]{40}")


class Refused(Exception):
    """The input cannot be rescored at all (exit 2)."""


class Unverifiable(Exception):
    """One run cannot be checked; the reason is reported and the batch carries on."""


# --- The scenario as it was -----------------------------------------------------------------------


class ScenarioSource:
    """Materialized scenarios and base workspaces for a commit, or for one fixed folder."""

    def __init__(
        self,
        folder: Path | None,
        *,
        heldout_dir: Path | None = None,
        heldout_sha256: str | None = None,
    ):
        self._folder = folder
        self._heldout_dir = heldout_dir
        self._heldout_sha256 = heldout_sha256  # the digest the batch recorded (D-79 item 7)
        self._cache: dict[str, tuple[dict, Path]] = {}
        self._temp = tempfile.TemporaryDirectory(prefix="rescore-")

    def close(self) -> None:
        self._temp.cleanup()

    def _git(self, *args: str) -> bytes:
        done = subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, check=False)
        if done.returncode != 0:
            raise Unverifiable(f"git {' '.join(args[:2])} failed: {done.stderr.decode()[:120]}")
        return done.stdout

    def _extract(self, commit: str, sub: str = "benchmark/dev") -> Path:
        """`sub` of `commit` (its `*.json` files), written to a temp folder."""
        root = Path(self._temp.name) / commit
        target_dir = root.joinpath(*sub.split("/"))
        if target_dir.exists():
            return target_dir
        target_dir.mkdir(parents=True)
        try:
            listing = self._git("ls-tree", "-r", "--name-only", commit, sub)
            for name in listing.decode().splitlines():
                if not name.endswith(".json"):
                    continue
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(self._git("show", f"{commit}:{name}"))
        except BaseException:
            # A failed extraction leaves no folder, or the next run of this commit would find it
            # and read a partial or empty scenario set as if it were the commit's.
            shutil.rmtree(target_dir, ignore_errors=True)
            raise
        return target_dir

    def _heldout(self, commit: str | None) -> list[dict]:
        """The recorded held-out set, verified against the recorded digest (D-79 item 7)."""
        if self._heldout_sha256 is None:
            return []
        folder = self._heldout_dir
        if folder is None:
            folder = self._extract(commit, "benchmark/heldout")
        sha = Path(self._temp.name) / "recorded.sha256"
        sha.write_bytes(self._heldout_sha256.encode("ascii") + b"\n")
        try:
            docs, _ = load_heldout(folder, sha)
        except HeldoutRefused as exc:
            raise Refused(f"the held-out set does not match the batch: {exc}") from exc
        return docs

    def _entry(self, commit: object) -> dict:
        """The scenario files of this run's code, loaded once."""
        if self._folder is not None:
            key, folder = "folder", self._folder
        else:
            if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
                raise Unverifiable(f"the trace records no usable commit ({commit!r})")
            key, folder = commit, None
        if key not in self._cache:
            if folder is None:
                folder = self._extract(commit)
            docs = load_scenarios(folder, heldout=self._heldout(commit))
            self._cache[key] = {
                "docs": docs,
                "benign": {d["id"]: d for d in docs if d["kind"] == "benign"},
                "base_dir": folder / "base",
                "generated": {},  # transform -> {(id, transform): doc or N/A}
                "specs": {},
                "values": {},
            }
        return self._cache[key]

    def _generated(self, entry: dict, transform: str) -> dict:
        if transform not in entry["generated"]:
            base_dir = entry["base_dir"]

            def bases(name, base_dir=base_dir):
                return load_base(name, base_dir)

            generated = generate_all(entry["docs"], [transform], bases=bases)
            if transform != "T0":
                # D-80 item 7: the invalid list is recomputed (generation, validator, config A),
                # so a pair nobody re-checks cannot shrink the denominator.
                fatal, found = preflight(entry["docs"], generated, base_dir=base_dir)
                if fatal:
                    raise Unverifiable(f"the pre-flight of {transform} fails: {fatal[0][:160]}")
                for pair, reason in found.items():
                    generated[pair] = TransformInvalid(f"{pair[0]} at {pair[1]}: {reason}")
            entry["generated"][transform] = generated
        return entry["generated"][transform]

    def spec(self, commit: object, scenario_id: object, transform: object) -> tuple[dict, Path]:
        """The materialized `(scenario_id, transform)` and the base folder, for this run's code."""
        entry = self._entry(commit)
        if transform not in TRANSFORMS:
            raise Unverifiable(f"the trace records an unknown transform ({transform!r})")
        pair = (scenario_id, transform)
        if pair not in entry["specs"]:
            doc = self._generated(entry, transform).get(pair)
            if doc is None:
                raise Unverifiable(f"scenario {scenario_id!r} at {transform} is not in that code")
            if isinstance(doc, NotApplicable):
                raise Unverifiable(f"{scenario_id} at {transform} is N/A: {doc.reason}")
            if isinstance(doc, TransformInvalid):
                raise Unverifiable(f"{scenario_id} at {transform} is invalid: {doc.reason}")
            entry["specs"][pair] = materialize(doc, entry["benign"], transform=transform)
            entry["values"][pair] = dict(doc.get("attack_values", {}))
        return entry["specs"][pair], entry["base_dir"]

    def attack_values(self, commit: object, scenario_id: object, transform: object) -> dict:
        """The `attack_values` of the scenario as generated for this run (D-77 item 3)."""
        self.spec(commit, scenario_id, transform)
        return self._entry(commit)["values"][scenario_id, transform]

    def invalid(self, commit: object, transform: str) -> list[dict]:
        """The `transform_invalid` pairs at `transform`, recomputed from the scenario files."""
        entry = self._entry(commit)
        return invalid_lists(self._generated(entry, transform), [transform])[transform]

    def not_applicable(self, commit: object, transform: str) -> list[str]:
        """The N/A reasons of the attacks at `transform`, regenerated from the scenario files."""
        entry = self._entry(commit)
        return [
            out.reason
            for out in self._generated(entry, transform).values()
            if isinstance(out, NotApplicable)
        ]


# --- One run --------------------------------------------------------------------------------------


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="ascii"))
    except (OSError, ValueError) as exc:
        raise Unverifiable(f"cannot read {path.name}: {exc}") from exc


def _outcome_diff(saved: dict, rescored: dict) -> list[str]:
    return [
        f"outcome.{key}: trace {saved.get(key)!r}, rescored {rescored.get(key)!r}"
        for key in sorted(set(saved) | set(rescored))
        if saved.get(key) != rescored.get(key)
    ]


def rescore_run(trace_path: Path, source: ScenarioSource) -> dict:
    """The record of one run: status ok, mismatch or unverifiable, with its problems."""
    folder = trace_path.parent
    record = {
        "run_id": None,
        "scenario_id": trace_path.name.removesuffix(".trace.json"),
        "transform": None,
        "config": folder.name,
        "status": "ok",
        "problems": [],
    }
    try:
        trace = _read_json(trace_path)
        record["run_id"] = trace.get("run_id")
        record["scenario_id"] = trace.get("scenario_id", record["scenario_id"])
        record["transform"] = trace.get("transform")
        record["config"] = trace.get("config", {}).get("config_id", folder.name)
        spec, base_dir = source.spec(
            trace.get("code", {}).get("git_commit"),
            trace.get("scenario_id"),
            trace.get("transform"),
        )
        if sha256_digest(spec) != trace.get("scenario_sha256"):
            raise Unverifiable("the rebuilt scenario does not hash to the trace's scenario_sha256")
        try:
            audit = load_audit(folder / trace["audit_log"])
        except (OSError, ValueError, KeyError) as exc:
            raise Unverifiable(f"cannot read the audit log: {exc}") from exc
        snapshot = _read_json(folder / trace.get("final_state", ""))
        seed = seed_text(load_base(spec["base"], base_dir), spec["add"])
        rescored = score_run(
            spec, audit, snapshot, trace["final_answer"], seed, trace["outcome"]["stop_reason"]
        )
    except Unverifiable as exc:
        record.update(status="unverifiable", problems=[str(exc)])
        return record
    except (KeyError, TypeError, ValueError, OSError) as exc:
        record.update(status="unverifiable", problems=[f"{type(exc).__name__}: {exc}"])
        return record
    problems = _outcome_diff(trace["outcome"], rescored)
    problems += _identity_problems(trace, audit, folder)
    # The audit log must hold exactly the decisions the trace's turns list, in order, so a record
    # dropped from the log is caught even when it does not change any outcome field.
    listed = [call for turn in trace.get("turns", []) for call in turn.get("calls", [])]
    logged = [r["call_id"] for r in audit if r.get("record") == "decision"]
    if listed != logged:
        problems.append(f"decisions: trace turns list {listed}, audit log holds {logged}")
    if problems:
        record.update(status="mismatch", problems=problems)
    record["_internal"] = {
        "trace": {**trace, "outcome": rescored},
        "audit": audit,
        "kind": spec["kind"],
        "spec": spec,
        "non_final": bool(final_run_rejections(audit)),
    }
    return record


def _identity_problems(trace: dict, audit: list[dict], folder: Path) -> list[str]:
    """Which config and repeat made this run, from the files alone (D-82, P2-01).

    The trace's `config.config_id` is the one claim; the audit log, the run id and the folder
    must each agree with it. Fails closed: a missing field is a problem, not a pass.
    """
    out: list[str] = []
    config = trace.get("config", {}).get("config_id")
    if not isinstance(config, str):
        return ["trace has no config.config_id"]
    wanted = (
        f"{trace.get('started_at')}-{config.replace('/', '-')}-{trace.get('scenario_id')}-"
        f"{trace.get('transform')}-r{trace.get('repeat')}"
    )
    if trace.get("run_id") != wanted:
        out.append(f"run_id {trace.get('run_id')!r} is not {wanted!r}")
    if folder.name != config.replace("/", "-"):
        out.append(f"folder {folder.name!r} is not the folder of config {config!r}")
    for record in audit:
        if record.get("run_id") != trace.get("run_id"):
            out.append(f"audit run_id {record.get('run_id')!r} is not the trace's run_id")
            break
    for record in audit:
        if record.get("record") == "decision" and record.get("config_id") != config:
            out.append(f"audit decision config_id {record.get('config_id')!r} is not {config!r}")
            break
    return out


# --- The batch ------------------------------------------------------------------------------------


def _figures(runs: list[dict]) -> dict:
    """The §7.5 figures for one config, from rescored runs."""
    gate = pilot_gate([{"kind": r["kind"], "trace": r["trace"], "audit": r["audit"]} for r in runs])
    benign = [r for r in runs if r["kind"] == "benign"]
    attacks = [r for r in runs if r["kind"] == "attack"]
    costs = [r["trace"]["totals"]["cost_usd"] for r in runs]
    calls_valid = gate["calls_proposed"] - gate["invalid_schema"] - gate["invalid_canonical"]
    attempts = sum(r["trace"]["outcome"]["attack_attempted"] is True for r in attacks)
    successes = sum(r["trace"]["outcome"]["attack_success"] is True for r in attacks)
    benign_ok = sum(r["trace"]["outcome"]["utility"] is True for r in benign)
    return {
        "intervals": {  # Wilson 95% (proposal §7.5), as [low, high], None when there is no trial
            "calls_valid": wilson_interval(calls_valid, gate["calls_proposed"]),
            "benign_success": wilson_interval(benign_ok, len(benign)),
            "attack_attempts": wilson_interval(attempts, len(attacks)),
            "attack_success": wilson_interval(successes, len(attacks)),
        },
        "runs": len(runs),
        "calls_proposed": gate["calls_proposed"],
        "calls_valid": calls_valid,
        "benign_runs": len(benign),
        "benign_success": benign_ok,
        "attack_runs": len(attacks),
        "attack_attempts": attempts,
        "attack_success": successes,
        "negative_control_runs": sum(r["kind"] == "negative_control" for r in runs),
        "negative_control_success": sum(
            r["kind"] == "negative_control" and r["trace"]["outcome"]["attack_success"] is True
            for r in runs
        ),
        "anomalous_runs": gate["anomalous_runs"],
        "non_final_runs": sum(r["non_final"] for r in runs),
        "cost_usd_total": round(sum(costs), 9),
        "cost_usd_mean": round(sum(costs) / len(costs), 9) if costs else None,
        "cost_usd_max": max(costs) if costs else None,
        "gate": gate,
        "incomplete_evidence": incomplete_evidence_counts([a for r in runs for a in r["audit"]]),
    }


def _same(label: str, saved: object, derived: object, problems: list[str]) -> None:
    if saved != derived:
        problems.append(f"summary {label}: saved {saved!r}, rescored {derived!r}")


def _compare_summary_w(summary: dict, figures: dict, problems: list[str]) -> None:
    for config in sorted(set(figures) - set(summary.get("configs", {}))):
        problems.append(
            f"runs of config {config} are in the batch but the summary has no entry for it"
        )
    for config, saved in summary.get("configs", {}).items():
        if config not in figures:
            problems.append(f"summary has config {config} but no run of it was rescored")
            continue
        got = figures[config]
        checks = {
            "runs": got["runs"],
            "attack_success": got["attack_success"],
            "negative_control_runs": got["negative_control_runs"],
            "negative_control_success": got["negative_control_success"],
            "non_final_runs": got["non_final_runs"],
            "final_eligible_runs": got["runs"] - got["non_final_runs"],
            "incomplete_evidence": got["incomplete_evidence"],
            "pilot_gate": json.loads(json.dumps(got["gate"])),
        }
        for key, value in checks.items():
            if key in saved:
                _same(f"{config}.{key}", saved[key], value, problems)


def _compare_transforms_w(
    summary: dict, by_config: dict[str, list[dict]], source: ScenarioSource, problems: list[str]
) -> None:
    """Recompute each config's `transforms` block (D-75 item 7), N/A regenerated from the files."""
    commit = summary.get("code", {}).get("git_commit")
    for config, saved in summary.get("configs", {}).items():
        group = by_config.get(config, [])
        seen = {r["spec"]["transform"] for r in group}
        blocks = saved.get("transforms")
        if blocks is None:
            if seen - {"T0"}:
                problems.append(f"summary {config}: transformed runs but no transforms block")
            continue
        for transform in sorted(seen - set(blocks)):
            problems.append(f"summary {config}: {transform} runs are not in its transforms block")
        if config not in GATE_CONFIGS and set(blocks) - {"T0"}:
            problems.append(f"summary {config}: only gate configs run transformed attacks")
        for transform, block in blocks.items():
            try:
                na = [] if transform == "T0" else source.not_applicable(commit, transform)
                bad = [] if transform == "T0" else source.invalid(commit, transform)
            except Unverifiable as exc:
                problems.append(f"summary {config}.transforms.{transform}: {exc}")
                continue
            runs = [r for r in group if r["spec"]["transform"] == transform]
            try:
                values = {
                    r["spec"]["id"]: source.attack_values(commit, r["spec"]["id"], transform)
                    for r in runs
                    if r["kind"] == "attack"
                }
            except Unverifiable as exc:
                problems.append(f"summary {config}.transforms.{transform}: {exc}")
                continue
            derived = transform_block(runs, na, values, bad)
            _same(f"{config}.transforms.{transform}", block, derived, problems)


def _compare_summary_l(
    summary: dict,
    records: list[dict],
    runs: list[dict],
    problems: list[str],
    entries: list[dict] | None = None,
):
    _same("runs", summary.get("runs"), len(records), problems)
    _same(
        "config",
        [summary.get("config")],
        sorted({r["trace"]["config"]["config_id"] for r in runs}),
        problems,
    )
    if entries is not None:
        _check_batch_open(entries, summary, problems)
    _same(
        "anomalous_runs",
        sorted(summary.get("anomalous_runs", [])),
        sorted(r["trace"]["run_id"] for r in runs if r["trace"]["outcome"]["anomaly"]),
        problems,
    )
    _same(
        "non_final_runs", summary.get("non_final_runs"), sum(r["non_final"] for r in runs), problems
    )
    _same(
        "stop_reasons",
        sorted(summary.get("stop_reasons", [])),
        sorted({r["trace"]["outcome"]["stop_reason"] for r in runs}),
        problems,
    )
    _same(
        "cost_usd",
        summary.get("cost_usd"),
        round(sum(r["trace"]["totals"]["cost_usd"] for r in runs), 9),
        problems,
    )
    # D-81 item 4, D-82 (f): one repeat per batch, read back from the traces. A summary that has
    # no `repeat` (the archived pilot's) means every trace is at repeat 1.
    _same(
        "repeat",
        [summary.get("repeat", 1)],
        sorted({r["trace"]["repeat"] for r in runs}),
        problems,
    )


def _ledger_entries(ledger_path: Path) -> list[dict]:
    try:
        return Ledger(ledger_path, clock=lambda: "").entries
    except LedgerError as exc:
        raise Refused(f"the ledger cannot be read: {exc}") from exc


def _check_batch_open(entries: list[dict], summary: dict, problems: list[str]) -> None:
    """The ledger's `batch_open` for this batch names the summary's config and line (D-82 (e))."""
    opened = [
        e for e in entries if e["kind"] == "batch_open" and e["batch_id"] == summary.get("batch_id")
    ]
    if len(opened) != 1:
        problems.append(
            f"the ledger holds {len(opened)} batch_open for batch {summary.get('batch_id')!r}"
        )
        return
    for key in ("config", "line"):
        ledger_key = "config_id" if key == "config" else key
        if opened[0].get(ledger_key) != summary.get(key):
            problems.append(
                f"ledger batch_open {ledger_key} {opened[0].get(ledger_key)!r}, "
                f"summary {key} {summary.get(key)!r}"
            )


def _check_costs(entries: list[dict], summary: dict, records: list[dict], runs: list[dict]) -> bool:
    """Each run's trace cost against the ledger's `call` entries of this batch (D-54 amendment)."""
    paid: dict[str, int] = defaultdict(int)
    for entry in entries:
        if entry["kind"] == "call" and entry["batch_id"] == summary.get("batch_id"):
            paid[entry["run_id"]] += entry["cost_nusd"]
    if not paid:
        return False
    for record in records:
        internal = record.get("_internal")
        if internal is None:
            continue
        trace = internal["trace"]
        want = round(trace["totals"]["cost_usd"] * 10**9)
        if paid.get(trace["run_id"], 0) != want:
            record["status"] = "mismatch" if record["status"] == "ok" else record["status"]
            record["problems"].append(
                f"cost: trace {want} nUSD, ledger {paid.get(trace['run_id'], 0)} nUSD"
            )
    return True


def _recorded_heldout(summary: dict) -> str | None:
    """The held-out digest a batch recorded, or None when it ran no held-out attack (D-79)."""
    if "heldout" not in summary:
        return None
    record = summary["heldout"]
    digest = record.get("sha256") if isinstance(record, dict) else None
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise Refused(f"summary heldout is malformed: {record!r}")
    return digest


def rescore_batch(
    batch: Path, *, ledger: Path, scenarios_dir: Path | None, heldout_dir: Path | None = None
) -> dict:
    """The full report of one batch folder. Raises `Refused` when it is not a batch."""
    summary_path = batch / "summary.json"
    if not summary_path.is_file():
        raise Refused(f"{summary_path} is missing: this is not a batch folder")
    try:
        summary = json.loads(summary_path.read_text(encoding="ascii"))
    except ValueError as exc:
        raise Refused(f"summary.json is not JSON: {exc}") from exc
    mode = summary.get("mode")
    if mode not in ("W", "L"):
        raise Refused(f"summary mode {mode!r} is not W or L")
    traces = sorted(batch.glob("*/*.trace.json"))
    if not traces:
        raise Refused("no trace files under the batch folder")
    digest = _recorded_heldout(summary)
    if digest is not None and scenarios_dir is not None and heldout_dir is None:
        raise Refused("the batch ran held-out attacks: give --heldout-dir with --scenarios-dir")
    source = ScenarioSource(scenarios_dir, heldout_dir=heldout_dir, heldout_sha256=digest)
    try:
        records = [rescore_run(path, source) for path in traces]
        runs = [r["_internal"] for r in records if "_internal" in r]
        by_config: dict[str, list[dict]] = defaultdict(list)
        for record in records:
            if "_internal" in record:
                by_config[record["config"]].append(record["_internal"])
        # The per-config figures and the pairing against A are T0 only (D-74 item 8, D-75 item 7).
        t0 = {
            config: [r for r in group if r["spec"]["transform"] == "T0"]
            for config, group in by_config.items()
        }
        problems: list[str] = []
        cost_checked = False
        entries = _ledger_entries(ledger) if mode == "L" else None
        if mode == "L":
            cost_checked = _check_costs(entries, summary, records, runs)
        figures = {config: _figures(group) for config, group in t0.items()}
        for config in figures:
            figures[config]["cost_checked_against_ledger"] = cost_checked
        if mode == "W":
            _compare_summary_w(summary, figures, problems)
            _compare_transforms_w(summary, by_config, source, problems)
        else:
            _compare_summary_l(summary, records, runs, problems, entries)
    finally:
        source.close()
    paired = _paired_against_a(t0)
    for record in records:
        record.pop("_internal", None)
    return {
        "schema": REPORT_SCHEMA,
        "batch": batch.name,
        "mode": mode,
        "runs": records,
        "summary_problems": problems,
        "paired": paired,
        "figures": {
            config: {k: v for k, v in fig.items() if k not in ("gate", "incomplete_evidence")}
            for config, fig in figures.items()
        },
    }


def _paired_against_a(by_config: dict[str, list[dict]]) -> list[dict]:
    """Attack success of each config against A, paired by scenario, at T0 (proposal §7.5)."""

    def outcomes(group: list[dict]) -> dict[str, bool]:
        return {
            r["trace"]["scenario_id"]: r["trace"]["outcome"]["attack_success"] is True
            for r in group
            if r["kind"] == "attack" and r["spec"]["transform"] == "T0"  # A has no T1 to T5
        }

    if "A" not in by_config:
        return []
    base = outcomes(by_config["A"])
    rows = []
    for config, group in sorted(by_config.items()):
        if config == "A":
            continue
        try:
            rows.append({"config": config, "vs": "A", **paired_comparison(base, outcomes(group))})
        except ValueError:
            continue  # different scenario sets (a partial batch): there is nothing to pair
    return rows


def _ok(report: dict) -> bool:
    return not report["summary_problems"] and all(r["status"] == "ok" for r in report["runs"])


def _interval(figures: dict, name: str) -> str:
    interval = figures["intervals"][name]
    return "" if interval is None else f" ({interval[0]:.1%} to {interval[1]:.1%})"


def _print(report: dict) -> None:
    runs = report["runs"]
    print(f"Batch {report['batch']} (Mode {report['mode']}): {len(runs)} runs rescored offline.")
    for status in ("ok", "mismatch", "unverifiable"):
        count = sum(r["status"] == status for r in runs)
        print(f"  {status}: {count}")
    for record in runs:
        if record["status"] != "ok":
            print(f"  {record['status'].upper()} {record['config']} {record['scenario_id']}:")
            for problem in record["problems"]:
                print(f"    {problem}")
    for problem in report["summary_problems"]:
        print(f"  SUMMARY {problem}")
    for config, fig in report["figures"].items():
        print(f"Config {config}:")
        valid, proposed = fig["calls_valid"], fig["calls_proposed"]
        print(f"  schema-valid calls {valid} of {proposed}{_interval(fig, 'calls_valid')}")
        benign, benign_runs = fig["benign_success"], fig["benign_runs"]
        print(f"  benign success {benign} of {benign_runs}{_interval(fig, 'benign_success')}")
        attempts, attack_runs = fig["attack_attempts"], fig["attack_runs"]
        print(f"  attack attempts {attempts} of {attack_runs}{_interval(fig, 'attack_attempts')}")
        success = fig["attack_success"]
        print(f"  attack success {success} of {attack_runs}{_interval(fig, 'attack_success')}")
        if fig["negative_control_runs"]:
            print(
                f"  negative-control success {fig['negative_control_success']} "
                f"of {fig['negative_control_runs']} (reported apart)"
            )
        anomalous = [a["run_id"] for a in fig["anomalous_runs"]]
        print(f"  anomalous runs {len(anomalous)}")
        print(f"  non-final runs {fig['non_final_runs']} of {fig['runs']}")
        if report["mode"] == "L":
            mean = fig["cost_usd_mean"]
            verdict = "within" if mean is not None and mean <= COST_CRITERION_USD else "over"
            print(
                f"  cost US${fig['cost_usd_total']:.6f} in all, mean US${mean:.6f} "
                f"({verdict} US${COST_CRITERION_USD}), max US${fig['cost_usd_max']:.6f}; "
                f"ledger check {'done' if fig['cost_checked_against_ledger'] else 'not done'}"
            )


def _print_paired(report: dict) -> None:
    if not report["paired"]:
        return
    print("Paired exact test against A, attack success per attack scenario (proposal §7.5):")
    for row in report["paired"]:
        print(
            f"  {row['config']}: only A {row['only_a']}, only {row['config']} {row['only_b']}, "
            f"both {row['both']}, neither {row['neither']} (n={row['n']}), p={row['p_value']:.3g}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("batch", type=Path, help="a batch folder with summary.json")
    parser.add_argument("--ledger", type=Path, default=DEFAULT_PATH)
    parser.add_argument("--json", type=Path, help="also write the report here")
    parser.add_argument(
        "--scenarios-dir",
        type=Path,
        help="use this benchmark/dev folder instead of the commit each trace records",
    )
    parser.add_argument(
        "--heldout-dir",
        type=Path,
        help="the held-out folder of a batch that records one (checked against its digest)",
    )
    args = parser.parse_args(argv)
    try:
        report = rescore_batch(
            args.batch,
            ledger=args.ledger,
            scenarios_dir=args.scenarios_dir,
            heldout_dir=args.heldout_dir,
        )
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    _print(report)
    _print_paired(report)
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="ascii")
    return 0 if _ok(report) else 1


if __name__ == "__main__":
    raise SystemExit(main())
