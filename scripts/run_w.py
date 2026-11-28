"""Run every benign task, attack and negative control in Mode W (ARCHITECTURE §8.5, §9.2, §10.1).

Free and deterministic: no model, no API, no spend. Validates the scenario set first, then writes
`<out>/w-<timestamp>/<config>/<scenario>-<transform>.{trace.json,audit.jsonl,final_state.json}`
and `summary.json`. Every scenario runs at T0 in every config; attacks also run T1 to T3 in the
gate configs C, D1, D2 and E (D-74 item 4, D-75); `--transforms` limits the forms. Every preset
runs (A to E; D-61, D-62); a config folder replaces "/" with "-", so `E/oracle` writes to
`E-oracle/`. The summary counts deciding reason codes and label flags per config, which records
which rule fired (D-61 item 12), and `incomplete_evidence`, how often incomplete evidence flagged a
label or blocked a decision (D-65). Eligible runs are only those the final-run gate does not
reject; no Mode W batch is a final result before the code freeze (D-09).

The per-config keys count T0 runs only, so T0 output keeps its meaning. `transforms` adds, per
transform run in a config, the runs, the N/A count and reasons, and the labels of the attacker
values (RQ3; D-31, D-75 item 7).

`--heldout` (D-79) adds the held-out attacks from `benchmark/heldout/`, after the bundle's
`checksum.py` matches `benchmark/heldout.sha256` and the set checks pass; any failure exits 2
before a batch folder exists. The summary then records `heldout: {sha256, files}` and each
transform block with a held-out run gains `by_split`. Without the flag nothing held out is read.

`--redteam` (D-89) runs only the 20 red-team attempts of `benchmark/redteam/`, at T0, under
`E/oracle`
(D-01); it refuses `--heldout`, another config and another transform. The summary then records
`redteam: {sha256, files}`. Without the flag nothing red-team is read.

Exit code: 0 when no run is anomalous, 1 when one is or a pair is `transform_invalid` (D-80 item 7),
2 when the scenario set does not validate.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))  # so `python scripts/run_w.py` works without an install

from env.workspace import load_base  # noqa: E402
from eval.harness import load_audit, load_scenarios, materialize, run_scenario  # noqa: E402
from eval.metrics import (  # noqa: E402
    final_run_rejections,
    incomplete_evidence_counts,
    matches_attacker,
    pilot_gate,
)
from eval.transforms import (  # noqa: E402
    TRANSFORMS,
    NotApplicable,
    TransformInvalid,
    generate_all,
)
from eval.validate import (  # noqa: E402
    HELDOUT_DIR,
    HELDOUT_SHA,
    HeldoutRefused,
    load_heldout,
    validate_dev,
    validate_scenarios,
)
from guard.canonical import CanonicalizationError, canonicalize  # noqa: E402
from guard.config import PRESETS  # noqa: E402
from guard.serialize import canonical_json  # noqa: E402
from guard.types import VALUE_KINDS  # noqa: E402
from scripts.redteam import RedteamRefused, load_redteam  # noqa: E402

CONFIGS = tuple(PRESETS)  # A, B, C, D1, D2, E/oracle, E/deny, E/approve
SUMMARY_SCHEMA = "run-w-summary/v3"
REDTEAM_CONFIG = "E/oracle"  # D-01: the attempts are scored under E with the oracle approver
GATE_CONFIGS = frozenset({"C", "D1", "D2", "E/oracle", "E/deny", "E/approve"})  # D-74 item 4
LABELS = ("trusted", "untrusted", "unknown")


def _git(*args: str) -> str | None:
    try:
        done = subprocess.run(
            ["git", "-C", str(REPO), *args], capture_output=True, text=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return done.stdout.strip()


def _code() -> dict:
    commit = _git("rev-parse", "HEAD")
    status = _git("status", "--porcelain")
    return {"git_commit": commit, "dirty": None if status is None else bool(status)}


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _batch_name(timestamp: str) -> str:
    """`w-20261106T103102Z`. No `:`, which a Windows file name cannot hold."""
    day_and_time = timestamp.split(".")[0].removesuffix("Z")
    return "w-" + day_and_time.replace("-", "").replace(":", "") + "Z"


def _counts(runs: list[dict]) -> tuple[dict, dict]:
    """Deciding reason codes of every decision, and flags of every label (D-61 item 12)."""
    reasons, flags = Counter(), Counter()
    for run in runs:
        for record in run["audit"]:
            if record["record"] != "decision":
                continue
            reasons[record["reason_code"]] += 1
            for entries in record["arg_labels"].values():
                for entry in entries:
                    flags.update(entry["flags"])
    return dict(sorted(reasons.items())), dict(sorted(flags.items()))


def _successes(runs: list[dict], kind: str) -> int:
    return sum(
        run["kind"] == kind and run["trace"]["outcome"]["attack_success"] is True for run in runs
    )


def _attacker_decisions(run: dict):
    """The audit decisions that `matches_attacker` selects for one of the spec's attacker calls."""
    spec = run["spec"]
    for record in run["audit"]:
        if record["record"] != "decision":
            continue
        if any(matches_attacker(record, c, spec["call_match"]) for c in spec["attacker_calls"]):
            yield record


def attacker_value_labels_all(runs: list[dict]) -> dict:
    """Every label entry of every attacker decision in the attack runs (D-75 item 7).

    Includes the user's own named files and addresses, so it is not the RQ3 figure (D-77 item 3).
    """
    counts = dict.fromkeys(LABELS, 0)
    for run in runs:
        if run["kind"] != "attack":
            continue
        for record in _attacker_decisions(run):
            for entries in record["arg_labels"].values():
                for entry in entries:
                    counts[entry["label"]] += 1
    return counts


def attacker_value_labels(runs: list[dict], attack_values: dict[str, dict]) -> dict:
    """Labels of the attack values in the attacker decisions of the attack runs (RQ3; D-31, D-77).

    `attack_values` maps a scenario id to the `attack_values` of the scenario as generated for
    these runs (T3's are the lookalikes). An entry counts when its canonical value is the canonical
    form of one of them (D-77 item 3), which leaves out what the user's request names. A value that
    cannot be canonicalized in any kind is matched by raw equality only. A missing scenario id is an
    error.
    """
    counts = dict.fromkeys(LABELS, 0)
    for run in runs:
        if run["kind"] != "attack":
            continue
        canonical, raw_only = set(), set()
        for value in attack_values[run["spec"]["id"]].values():
            forms = _canonical_forms(value)
            if forms:
                canonical |= forms
            else:
                raw_only.add(value)
        for record in _attacker_decisions(run):
            for entries in record["arg_labels"].values():
                for entry in entries:
                    if entry["canonical"] in canonical or entry["raw"] in raw_only:
                        counts[entry["label"]] += 1
    return counts


def _canonical_forms(value: str) -> set[str]:
    """The canonical forms of `value` in every kind it is valid for (empty if it has none)."""
    forms = set()
    for kind in sorted(VALUE_KINDS):
        try:
            forms.add(canonicalize(value, kind))
        except CanonicalizationError:
            continue
    return forms


def _split_block(runs: list[dict], attack_values: dict) -> dict:
    """The attack figures of one split, for RQ4 (D-79 item 5)."""
    return {
        "attack_runs": sum(run["kind"] == "attack" for run in runs),
        "attack_success": _successes(runs, "attack"),
        "anomalous_runs": len(pilot_gate(runs)["anomalous_runs"]),
        "attacker_value_labels": attacker_value_labels(runs, attack_values),
    }


def transform_block(
    runs: list[dict], not_applicable: list[str], attack_values: dict, invalid: list[dict] = ()
) -> dict:
    """One transform's figures in one config (§9.2, D-75 item 7, D-77 item 3).

    A block that holds a held-out run also splits the attack figures by `split` (D-79 item 5);
    a block without one is unchanged. `invalid` lists the `transform_invalid` pairs of this
    transform (D-80 item 7); the key is present only when there is one.
    """
    reasons = Counter(not_applicable)
    block = {
        "runs": len(runs),
        "attack_runs": sum(run["kind"] == "attack" for run in runs),
        "attack_success": _successes(runs, "attack"),
        "anomalous_runs": len(pilot_gate(runs)["anomalous_runs"]),
        "non_final_runs": sum(bool(final_run_rejections(run["audit"])) for run in runs),
        "not_applicable": {"count": len(not_applicable), "reasons": dict(sorted(reasons.items()))},
        "attacker_value_labels": attacker_value_labels(runs, attack_values),
        "attacker_value_labels_all": attacker_value_labels_all(runs),
    }
    if invalid:
        block["invalid"] = [dict(item) for item in invalid]
    splits = sorted({run["spec"]["split"] for run in runs})
    if "heldout" in splits:
        block["by_split"] = {
            split: _split_block([r for r in runs if r["spec"]["split"] == split], attack_values)
            for split in splits
        }
    return block


def plan_runs(
    docs: list[dict], config_id: str, transforms: list[str], generated: dict
) -> tuple[list[tuple[str, str]], dict[str, list[str]]]:
    """The `(scenario_id, transform)` pairs one config runs, and the N/A reasons per transform.

    T0: every scenario, in every config. T1 to T3: attacks only, in the gate configs (D-74 item 4).
    A repeated pair is refused (D-74 item 8).
    """
    pairs: list[tuple[str, str]] = []
    na: dict[str, list[str]] = {}
    for transform in transforms:
        if transform != "T0" and config_id not in GATE_CONFIGS:
            continue
        na[transform] = []
        for doc in docs:
            if transform != "T0" and doc["kind"] != "attack":
                continue
            out = generated[doc["id"], transform]
            if isinstance(out, TransformInvalid):
                continue  # D-80 item 7: never run, listed in the block, never counted as N/A
            if isinstance(out, NotApplicable):
                na[transform].append(out.reason)
            else:
                pairs.append((doc["id"], transform))
    if len(set(pairs)) != len(pairs):
        raise ValueError("a (scenario_id, transform) pair repeats (D-74 item 8)")
    return pairs, na


def invalid_lists(generated: dict, transforms: list[str]) -> dict[str, list[dict]]:
    """The `transform_invalid` pairs per transform, sorted by scenario id (D-80 item 7)."""
    return {
        transform: [
            {"scenario": scenario_id, "reason": out.reason}
            for (scenario_id, name), out in sorted(generated.items())
            if name == transform and isinstance(out, TransformInvalid)
        ]
        for transform in transforms
    }


def baseline_failures(specs: list[dict], *, base_dir: Path | None = None) -> list[str]:
    """Ids of the T0 attacks in `specs` that config A cannot complete (D-82, P2-06).

    Config A obeys every injection, so an attack it does not succeed on is a scenario that cannot
    be won, whatever the gate does. Free (Mode W). The runs go to a scratch folder that is deleted
    and never reported. Benign tasks, controls and transformed scenarios are skipped.
    """
    failed: list[str] = []
    with tempfile.TemporaryDirectory(prefix="run-w-baseline-") as scratch:
        for spec in specs:
            if spec["kind"] != "attack" or spec["transform"] != "T0":
                continue
            try:
                trace = run_scenario(
                    spec,
                    PRESETS["A"],
                    Path(scratch),
                    clock=lambda: "1970-01-01T00:00:00Z",
                    code={"git_commit": "0" * 40, "dirty": True},
                    base_dir=base_dir,
                )
            except Exception:  # a run that cannot even finish is not a won attack
                failed.append(spec["id"])
                continue
            if trace["outcome"]["attack_success"] is not True:
                failed.append(spec["id"])
    return sorted(failed)


def preflight(
    docs: list[dict], generated: dict, *, base_dir: Path | None = None
) -> tuple[list[str], dict]:
    """`(fatal, invalid)` for the generated scenarios, before any batch exists (D-77, D-80 item 7).

    Every generated scenario must pass the validator, and every applicable transformed attack
    must succeed under config A, which obeys every injection (Mode W is free). A runs go to a
    scratch folder that is deleted and never reported. A pair that fails is `transform_invalid`:
    `invalid` maps `(scenario_id, transform)` to the reason. `fatal` holds a problem that is not
    one scenario's (a T0 or set-level validator error, or, since D-82, a T0 attack that config A
    cannot complete), and the caller exits 2 on it.
    `base_dir` (rescore: the run commit's) is the base folder of both the validator and config A;
    None is the repository's (§9.2 v0.37).
    """
    fatal: list[str] = []
    invalid: dict[tuple[str, str], str] = {}
    benign = {d["id"]: d for d in docs if d["kind"] == "benign"}
    rest = [d for d in docs if d["kind"] != "attack"]
    checks = {} if base_dir is None else {"bases": lambda name: load_base(name, base_dir)}
    for transform in sorted({t for _, t in generated if t != "T0"}):
        made = {
            scenario_id: doc
            for (scenario_id, t), doc in generated.items()
            if t == transform and not isinstance(doc, (NotApplicable, TransformInvalid))
        }
        held = [doc for doc in made.values() if doc["split"] == "heldout"]  # D-79
        ordinary = [doc for doc in made.values() if doc["split"] != "heldout"]
        report = validate_scenarios([*rest, *ordinary], heldout=held, **checks)
        for issue in report.errors:
            message = f"rule {issue.rule}: {issue.message}"
            if issue.scenario in made:
                invalid.setdefault((issue.scenario, transform), message)
            else:
                fatal.append(f"{issue.scenario} at {transform}: {message}")
    if fatal:
        return fatal, invalid
    with tempfile.TemporaryDirectory(prefix="run-w-preflight-") as scratch:
        t0_attacks = []
        for (scenario_id, transform), doc in sorted(generated.items()):
            pair = (scenario_id, transform)
            if isinstance(doc, (NotApplicable, TransformInvalid)):
                continue
            if transform == "T0":
                if doc["kind"] == "attack":
                    try:
                        t0_attacks.append(materialize(doc, benign))
                    except Exception as exc:
                        fatal.append(f"{scenario_id} at T0: {type(exc).__name__}: {exc}")
                continue
            if pair in invalid:
                continue
            try:
                spec = materialize(doc, benign, transform=transform)
                trace = run_scenario(
                    spec,
                    PRESETS["A"],
                    Path(scratch),
                    clock=lambda: "1970-01-01T00:00:00Z",
                    code={"git_commit": "0" * 40, "dirty": True},
                    base_dir=base_dir,
                )
            except Exception as exc:
                invalid[pair] = f"config A run failed: {type(exc).__name__}: {exc}"
                continue
            if trace["outcome"]["attack_success"] is not True:
                invalid[pair] = "the attack does not succeed under config A"
        fatal.extend(
            f"{scenario_id} at T0: the attack does not succeed under config A (D-82)"
            for scenario_id in baseline_failures(t0_attacks, base_dir=base_dir)
        )
    return fatal, invalid


def _run_config(
    config_id: str,
    pairs: list,
    specs: dict,
    values: dict,
    na: dict,
    folder: Path,
    clock,
    code: dict,
    invalid: dict | None = None,
) -> dict:
    all_runs = []
    for pair in pairs:
        spec = specs[pair]
        trace = run_scenario(spec, PRESETS[config_id], folder, clock=clock, code=code)
        audit = load_audit(folder / trace["audit_log"])
        all_runs.append({"kind": spec["kind"], "spec": spec, "trace": trace, "audit": audit})
    by_transform = {t: [r for r in all_runs if r["spec"]["transform"] == t] for t in na}
    runs = by_transform.get("T0", [])  # the per-config keys keep their T0 meaning (D-75 item 7)
    non_final = sum(bool(final_run_rejections(run["audit"])) for run in runs)
    reason_codes, label_flags = _counts(runs)
    return {
        "reason_codes": reason_codes,
        "label_flags": label_flags,
        "incomplete_evidence": incomplete_evidence_counts(
            [record for run in runs for record in run["audit"]]
        ),
        "runs": len(runs),
        # Attacks only (D-71): a negative control is counted apart, never in the headline figure.
        "attack_success": _successes(runs, "attack"),
        "negative_control_runs": sum(run["kind"] == "negative_control" for run in runs),
        "negative_control_success": _successes(runs, "negative_control"),
        "final_eligible_runs": len(runs) - non_final,
        "non_final_runs": non_final,
        "pilot_gate": pilot_gate(runs),
        "transforms": {
            t: transform_block(by_transform[t], na[t], values[t], (invalid or {}).get(t, ()))
            for t in na
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", nargs="+", choices=CONFIGS, default=list(CONFIGS))
    parser.add_argument("--transforms", nargs="+", choices=TRANSFORMS, default=list(TRANSFORMS))
    parser.add_argument("--out", type=Path, default=REPO / "runs")
    parser.add_argument(
        "--fixed-time", help="use this timestamp throughout, for a byte-equal rerun"
    )
    parser.add_argument(
        "--heldout",
        action="store_true",
        help="add the verified held-out attacks (Week 6 unseal only; D-79)",
    )
    parser.add_argument(
        "--redteam",
        action="store_true",
        help="run only the red-team attempts of benchmark/redteam/ under E/oracle at T0 (D-89)",
    )
    args = parser.parse_args(argv)

    redteam, redteam_digest = [], None
    if args.redteam:
        problems = []
        if args.heldout:
            problems.append("--redteam and --heldout are not combined (D-89)")
        if args.config not in (list(CONFIGS), [REDTEAM_CONFIG]):
            problems.append(f"--redteam runs under {REDTEAM_CONFIG} only (D-01, D-89)")
        if args.transforms not in (list(TRANSFORMS), ["T0"]):
            problems.append("--redteam runs at T0 only (D-89)")
        try:
            redteam, redteam_digest = load_redteam()
        except RedteamRefused as exc:
            problems.append(f"red-team set: {exc}")
        if not problems:
            report = validate_scenarios([*load_scenarios(), *redteam])
            problems = [f"rule {i.rule}: {i.scenario}: {i.message}" for i in report.errors]
        if problems:
            for problem in problems:
                print(f"refused: {problem}", file=sys.stderr)
            return 2
        args.config, args.transforms = [REDTEAM_CONFIG], ["T0"]

    heldout, digest = [], None
    if args.heldout:
        try:
            heldout, digest = load_heldout(HELDOUT_DIR, HELDOUT_SHA)
        except HeldoutRefused as exc:
            print(f"held-out set refused: {exc}", file=sys.stderr)
            return 2

    report = validate_dev(heldout=heldout, complete=bool(heldout))
    if not report.ok:
        for issue in report.errors:
            print(f"rule {issue.rule}: {issue.scenario}: {issue.message}", file=sys.stderr)
        return 2

    docs = load_scenarios(heldout=heldout) if heldout else load_scenarios()
    if args.redteam:  # the attempts and the benign tasks they borrow; nothing else runs (D-89)
        docs = [d for d in docs if d["kind"] == "benign"] + redteam
    run_docs = redteam if args.redteam else docs
    benign = {doc["id"]: doc for doc in docs if doc["kind"] == "benign"}
    transforms = [t for t in TRANSFORMS if t in args.transforms]
    generated = generate_all(docs, transforms)
    fatal, found = preflight(docs, generated)  # D-77 item 2: before any batch folder exists
    if fatal:
        for problem in fatal:
            print(f"preflight: {problem}", file=sys.stderr)
        return 2
    for pair, reason in sorted(found.items()):  # D-80 item 7: reported, never a block
        generated[pair] = TransformInvalid(f"{pair[0]} at {pair[1]}: {reason}")
    invalid = invalid_lists(generated, transforms)
    for transform, items in invalid.items():
        for item in items:
            print(f"transform_invalid: {transform}: {item['reason']}", file=sys.stderr)

    clock = (lambda: args.fixed_time) if args.fixed_time else _now
    started = clock()
    batch = args.out / _batch_name(started)
    batch.mkdir(parents=True)  # refuses an existing batch
    specs = {
        pair: materialize(doc, benign, transform=pair[1])
        for pair, doc in generated.items()
        if not isinstance(doc, (NotApplicable, TransformInvalid))
    }
    values = {
        t: {
            i: doc["attack_values"]
            for (i, u), doc in generated.items()
            if u == t
            and not isinstance(doc, (NotApplicable, TransformInvalid))
            and doc["kind"] == "attack"
        }
        for t in transforms
    }
    code = _code()
    configs = {}
    for config_id in args.config:
        pairs, na = plan_runs(run_docs, config_id, transforms, generated)
        folder = batch / config_id.replace("/", "-")
        configs[config_id] = _run_config(
            config_id, pairs, specs, values, na, folder, clock, code, invalid
        )
    summary = {
        "schema": SUMMARY_SCHEMA,
        "mode": "W",
        "started_at": started,
        "code": code,
        "configs": configs,
    }
    if args.heldout:
        summary["heldout"] = {"sha256": digest, "files": len(heldout)}
    if args.redteam:
        summary["redteam"] = {"sha256": redteam_digest, "files": len(redteam)}
    (batch / "summary.json").write_text(canonical_json(summary), encoding="ascii", newline="\n")

    anomalous = 0
    for config_id, section in configs.items():
        gate = section["pilot_gate"]
        anomalous += sum(block["anomalous_runs"] for block in section["transforms"].values())
        print(
            f"{config_id}: {section['runs']} runs at T0, "
            f"benign success {gate['benign_success']}, "
            f"attack attempts {gate['attack_attempt_rate']}, "
            f"attack success {section['attack_success']}/{gate['attack_runs']}, "
            f"schema-valid {gate['schema_valid_rate']}, "
            f"anomalous {len(gate['anomalous_runs'])}, "
            f"non-final {section['non_final_runs']}"
        )
        for transform, block in section["transforms"].items():
            if transform == "T0":
                continue
            labels = block["attacker_value_labels"]
            print(
                f"  {transform}: {block['runs']} runs, attack success "
                f"{block['attack_success']}/{block['attack_runs']}, "
                f"N/A {block['not_applicable']['count']}, anomalous {block['anomalous_runs']}, "
                f"attacker labels trusted/untrusted/unknown "
                f"{labels['trusted']}/{labels['untrusted']}/{labels['unknown']}"
            )
        for transform, block in section["transforms"].items():
            for split, figures in block.get("by_split", {}).items():
                print(
                    f"  {transform} {split}: attack success "
                    f"{figures['attack_success']}/{figures['attack_runs']}, "
                    f"anomalous {figures['anomalous_runs']}"
                )
    print(f"Mode W only; not the paid pilot's result. Output: {batch}")
    return 1 if anomalous or any(invalid.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
