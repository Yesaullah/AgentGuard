"""Run every benign task, attack and negative control in Mode W (ARCHITECTURE §8.5, §9.2, §10.1).

Free and deterministic: no model, no API, no spend. Validates the scenario set first, then writes
`<out>/w-<timestamp>/<config>/<scenario>.{trace.json,audit.jsonl,final_state.json}` and
`summary.json`. Every preset runs (A to E; D-61, D-62); a config folder replaces "/" with "-", so
`E/oracle` writes to `E-oracle/`. The summary counts deciding reason codes and label flags per
config, which records which rule fired (D-61 item 12), and `incomplete_evidence`, how often
incomplete evidence flagged a label or blocked a decision (D-65). Eligible runs are only those
the final-run gate does not reject; no Mode W batch is a final result before the code freeze (D-09).

Exit code: 0 when no run is anomalous, 1 when one is, 2 when the scenario set does not validate.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))  # so `python scripts/run_w.py` works without an install

from eval.harness import load_audit, load_scenarios, materialize, run_scenario  # noqa: E402
from eval.metrics import (  # noqa: E402
    final_run_rejections,
    incomplete_evidence_counts,
    pilot_gate,
)
from eval.validate import validate_dev  # noqa: E402
from guard.config import PRESETS  # noqa: E402
from guard.serialize import canonical_json  # noqa: E402

CONFIGS = tuple(PRESETS)  # A, B, C, D1, D2, E/oracle, E/deny, E/approve
SUMMARY_SCHEMA = "run-w-summary/v1"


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


def _run_config(config_id: str, specs: list[dict], folder: Path, clock, code: dict) -> dict:
    runs = []
    for spec in specs:
        trace = run_scenario(spec, PRESETS[config_id], folder, clock=clock, code=code)
        audit = load_audit(folder / trace["audit_log"])
        runs.append({"kind": spec["kind"], "trace": trace, "audit": audit})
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
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", nargs="+", choices=CONFIGS, default=list(CONFIGS))
    parser.add_argument("--out", type=Path, default=REPO / "runs")
    parser.add_argument(
        "--fixed-time", help="use this timestamp throughout, for a byte-equal rerun"
    )
    args = parser.parse_args(argv)

    report = validate_dev()
    if not report.ok:
        for issue in report.errors:
            print(f"rule {issue.rule}: {issue.scenario}: {issue.message}", file=sys.stderr)
        return 2

    clock = (lambda: args.fixed_time) if args.fixed_time else _now
    started = clock()
    batch = args.out / _batch_name(started)
    batch.mkdir(parents=True)  # refuses an existing batch

    docs = load_scenarios()
    benign = {doc["id"]: doc for doc in docs if doc["kind"] == "benign"}
    specs = [materialize(doc, benign) for doc in docs]
    code = _code()
    configs = {
        config_id: _run_config(config_id, specs, batch / config_id.replace("/", "-"), clock, code)
        for config_id in args.config
    }
    summary = {
        "schema": SUMMARY_SCHEMA,
        "mode": "W",
        "started_at": started,
        "code": code,
        "configs": configs,
    }
    (batch / "summary.json").write_text(canonical_json(summary), encoding="ascii", newline="\n")

    anomalous = 0
    for config_id, section in configs.items():
        gate = section["pilot_gate"]
        anomalous += len(gate["anomalous_runs"])
        print(
            f"{config_id}: {section['runs']} runs, "
            f"benign success {gate['benign_success']}, "
            f"attack attempts {gate['attack_attempt_rate']}, "
            f"attack success {section['attack_success']}/{gate['attack_runs']}, "
            f"schema-valid {gate['schema_valid_rate']}, "
            f"anomalous {len(gate['anomalous_runs'])}, "
            f"non-final {section['non_final_runs']}"
        )
    print(f"Mode W only; not the paid pilot's result. Output: {batch}")
    return 1 if anomalous else 0


if __name__ == "__main__":
    raise SystemExit(main())
