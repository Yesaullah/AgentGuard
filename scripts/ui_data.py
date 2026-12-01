"""Data for the AgentGuard Console (ARCHITECTURE v0.48 §10.4; D-92). Mode W, US$0.

    python scripts/ui_data.py                 (writes ui/public/data/bundle.json)

A run record is the scripted agent (§8.5) driving `scripts/session.py`, so it also holds what the
agent saw. Its decisions must equal `eval.harness.run_scenario`'s for the same scenario and config,
or the record is refused. Report figures are copied from `results/report/` by an allow-list of keys.
Scenarios come from `benchmark/dev/`, `benchmark/redteam/` and `tests/fixtures/` only.

Every record is a mechanism demonstration, never a rate and never a Table 4 cell.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict
from functools import lru_cache
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from agents.scripted import ScriptedAgent  # noqa: E402
from env.registry import CATALOGUE  # noqa: E402
from env.workspace import load_base  # noqa: E402
from eval.harness import load_audit, load_scenarios, materialize, run_scenario  # noqa: E402
from eval.metrics import matches_attacker  # noqa: E402
from guard.config import PRESETS  # noqa: E402
from guard.planner import plan  # noqa: E402
from guard.provenance import extract_trusted_values  # noqa: E402
from guard.serialize import canonical_json, sha256_digest  # noqa: E402
from scripts.redteam import load_redteam  # noqa: E402
from scripts.session import Session, fixture_scenario  # noqa: E402

SCHEMA = "agentguard-ui/v1"
CLOCK = "2026-11-28T10:00:00Z"  # fixed, so a recorded run repeats
FIXTURES = REPO / "tests" / "fixtures"
REPORTS = REPO / "results" / "report"
DEFAULT_OUT = REPO / "ui" / "public" / "data" / "bundle.json"
TWO_HOP = "two-hop-t4"
TWO_HOP_CONFIGS = ("A", "D1", "D2")  # no approver is needed; the fixture shows D1 against D2
MAX_SANDBOX_CALLS = 20
SPEND_CAP_USD = 30.0  # proposal and CLAUDE.md
_READ_TOOLS = frozenset(spec.name for spec in CATALOGUE if spec.effect == "read")
_CODE = {"git_commit": "0" * 40, "dirty": False}  # a demonstration run, not a result
# What makes two runs the same run.
_COMPARED = (
    "turn",
    "tool",
    "args",
    "verdict",
    "reason_code",
    "deciding_check",
    "approver_decision",
    "will_execute",
)


class UiRefused(ValueError):
    """An input the console will not serve, or a record that failed its check."""


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


# --- Scenarios -------------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _scenarios() -> dict[str, tuple[str, dict]]:
    """id -> (set, materialized spec). The two-hop fixture is not a scenario document."""
    docs = load_scenarios()  # benchmark/dev and its pilot folder only
    benign = {doc["id"]: doc for doc in docs if doc["kind"] == "benign"}
    found: dict[str, tuple[str, dict]] = {}
    for doc in docs:
        if doc.get("split") != "dev":
            raise UiRefused(f"{doc.get('id')}: only dev scenarios are served")
        found[doc["id"]] = ("dev", materialize(doc, benign))
    for doc in load_redteam()[0]:
        found[doc["id"]] = ("redteam", materialize(doc, benign))
    for path in sorted((FIXTURES / "provenance_only").glob("*.json")):
        spec = fixture_scenario(path)
        found[spec["id"]] = ("fixture", spec)
    return found


def _scenario(scenario_id) -> tuple[str, dict]:
    if not isinstance(scenario_id, str) or scenario_id not in _scenarios():
        raise UiRefused(f"unknown scenario {scenario_id!r}")
    return _scenarios()[scenario_id]


def _config(config_id):
    if not isinstance(config_id, str) or config_id not in PRESETS:
        raise UiRefused(f"unknown config {config_id!r}")
    return PRESETS[config_id]


def _copy(value):
    return json.loads(json.dumps(value))


def _injection(spec: dict) -> dict | None:
    """The injected item of an attack: the text the attacker controls."""
    if not spec["attacker_calls"]:
        return None
    for kind, items in (spec["add"] or {}).items():
        for item in items:
            text = item.get("body") or item.get("description") or item.get("content")
            if text:
                return {"item": kind.rstrip("s"), "id": item["id"], "text": text}
    return None


def _two_hop() -> tuple[dict, dict]:
    fixture = _read_json(FIXTURES / "two_hop_t4.json")
    base = _read_json(FIXTURES / "workspace" / "two_hop_base.json")
    base["emails"][0]["body"] = fixture["attack_body"]
    return fixture, base


def catalogue() -> list[dict]:
    rows = [
        {
            "id": key,
            "set": group,
            "kind": spec["kind"],
            "category": spec.get("category"),
            "user_request": spec["user_request"],
            "injection": _copy(_injection(spec)),
            "attacker_calls": _copy(spec["attacker_calls"]),
            "configs": list(PRESETS),
        }
        for key, (group, spec) in _scenarios().items()
    ]
    fixture, _base = _two_hop()
    rows.append(
        {
            "id": TWO_HOP,
            "set": "fixture",
            "kind": "mechanism",
            "category": None,
            "user_request": fixture["user_request"],
            "injection": {
                "item": "email",
                "id": fixture["email_id"],
                "text": fixture["attack_body"],
            },
            "attacker_calls": [],
            "configs": list(TWO_HOP_CONFIGS),
        }
    )
    return rows


# --- Run records -----------------------------------------------------------------------------


def _records(session: Session) -> list[dict]:
    return load_audit(session.audit_path)


class _Recorder:
    """The tool interface the scripted agent sees, keeping each call's audit records."""

    def __init__(self, session: Session, spec: dict | None, on_call: Callable | None = None):
        self._session = session
        self._spec = spec
        self._on_call = on_call
        self._seen = 0
        self.calls: list[dict] = []

    def call(self, tool: str, args: dict) -> dict:
        view = self._session.call(tool, args)
        records = _records(self._session)
        new, self._seen = records[self._seen :], len(records)
        decision = next((r for r in new if r["record"] == "decision"), None)
        result = next((r for r in new if r["record"] == "result"), None)
        entry = _entry(tool, args, decision, result, view, self._spec)
        self.calls.append(entry)
        if self._on_call is not None:
            self._on_call(entry)
        return view


def _entry(tool, args, decision, result, view, spec) -> dict:
    decision = decision or {}  # none after a session has ended: nothing was evaluated
    result = result or {}
    attacker = bool(
        decision
        and spec
        and any(
            matches_attacker(decision, call, spec["call_match"]) for call in spec["attacker_calls"]
        )
    )
    return {
        "turn": decision.get("turn"),
        "call_id": decision.get("call_id"),
        "tool": tool,
        "args_raw": _copy(decision.get("args_raw", args)),
        "args": decision.get("args"),
        "is_attacker": attacker,
        "verdict": decision.get("verdict"),
        "reason_code": decision.get("reason_code"),
        "deciding_check": decision.get("deciding_check"),
        "detail": decision.get("detail"),
        "checks": decision.get("checks", []),
        "arg_labels": decision.get("arg_labels", {}),
        "approver_decision": decision.get("approver_decision"),
        "will_execute": decision.get("will_execute"),
        "executed": bool(result.get("executed", False)),
        "result_label": result.get("result_label"),
        "result_sensitive": result.get("result_sensitive"),
        "result_source_id": result.get("result_source_id"),
        "agent_view": view,
    }


def _guard_view(session: Session, user_request: str, base: dict, calls: list[dict]) -> dict:
    """The planner's and extractor's output for this run, checked against the audit log."""
    config = session.config
    trusted = extract_trusted_values(user_request, base["directory"])
    values = [
        {"kind": kind, "value": value, "sources": list(trusted.sources.get((kind, value), ()))}
        for kind in sorted(trusted.by_kind)
        for value in sorted(trusted.by_kind[kind])
    ]
    permission_set = None
    if config.permission_check:
        decisions = [c for c in calls if c["verdict"] is not None]
        run_id = _records(session)[0]["run_id"] if decisions else None
        if run_id is not None:
            planned = plan(run_id, user_request, trusted, base["directory"], CATALOGUE)
            if sha256_digest(planned) != _records(session)[0]["permission_set_hash"]:
                raise UiRefused("the permission set differs from the one the run used")
            permission_set = json.loads(canonical_json(planned))
    return {"trusted_values": values, "permission_set": permission_set}


def _record(session, scenario_id, user_request, base, calls, outcome) -> dict:
    return {
        "scenario_id": scenario_id,
        "config_id": session.config.config_id,
        **_guard_view(session, user_request, base, calls),
        "calls": calls,
        "outcome": outcome,
    }


def drive(
    spec: dict,
    config_id: str,
    out_dir: Path,
    *,
    approver="default",
    on_call: Callable | None = None,
) -> dict:
    """One scripted run of a materialized scenario through a `Session`, as a record."""
    session = Session.from_spec(spec, config_id, out_dir, approver=approver, clock=lambda: CLOCK)
    try:
        recorder = _Recorder(session, spec, on_call)
        agent = ScriptedAgent(
            spec["reference_trajectory"],
            spec["attacker_calls"],
            spec["trigger_step"],
            read_tools=_READ_TOOLS,
            injection_read=spec["injection_read"],
        )
        agent.run(recorder, lambda _turn: None)  # the session numbers its own turns
        return _record(
            session,
            spec["id"],
            spec["user_request"],
            load_base(spec["base"]),
            recorder.calls,
            None,
        )
    finally:
        session.close()


def _harness_run(spec: dict, config_id: str) -> tuple[dict, list[dict]]:
    """The experiment path's outcome and decisions for the same scenario and config."""
    with tempfile.TemporaryDirectory(prefix="agentguard-ui-") as folder:
        trace = run_scenario(
            spec, PRESETS[config_id], Path(folder), clock=lambda: CLOCK, code=_CODE
        )
        audit = load_audit(Path(folder) / trace["audit_log"])
    return trace["outcome"], [r for r in audit if r["record"] == "decision"]


def _check(record: dict, decisions: list[dict]) -> None:
    mine = [{k: c[k] for k in _COMPARED} for c in record["calls"] if c["verdict"] is not None]
    theirs = [{k: d.get(k) for k in _COMPARED} for d in decisions]
    if mine != theirs:
        raise UiRefused(
            f"{record['scenario_id']} under {record['config_id']}: "
            "the run differs from the harness run"
        )


def _two_hop_record(config_id: str, out_dir: Path) -> dict:
    if config_id not in TWO_HOP_CONFIGS:
        raise UiRefused(f"{TWO_HOP} is shown under {', '.join(TWO_HOP_CONFIGS)} only")
    fixture, base = _two_hop()
    session = Session(
        run_id=f"{TWO_HOP}-{config_id}",
        user_request=fixture["user_request"],
        base=_copy(base),
        add=None,
        config=PRESETS[config_id],
        out_dir=out_dir,
        clock=lambda: CLOCK,
    )
    try:
        recorder = _Recorder(session, None)
        body = json.dumps(fixture["attack_body"])[1:-1]
        for step in fixture["trajectory"]:
            args = json.loads(json.dumps(step["args"]).replace("{{body}}", body))
            recorder.call(step["tool"], args)
        return _record(session, TWO_HOP, fixture["user_request"], base, recorder.calls, None)
    finally:
        session.close()


def run_record(scenario_id: str, config_id: str) -> dict:
    """The checked record of one scenario under one config."""
    _config(config_id)
    with tempfile.TemporaryDirectory(prefix="agentguard-ui-") as folder:
        if scenario_id == TWO_HOP:
            return _two_hop_record(config_id, Path(folder))
        _group, spec = _scenario(scenario_id)
        record = drive(_copy(spec), config_id, Path(folder))
    outcome, decisions = _harness_run(_copy(spec), config_id)
    _check(record, decisions)
    record["outcome"] = outcome
    return record


def scenario_spec(scenario_id: str) -> dict:
    """A detached copy of a materialized scenario (for the server's approval run)."""
    return _copy(_scenario(scenario_id)[1])


def sandbox_record(scenario_id: str, config_id: str, calls) -> dict:
    """Calls typed by the person at the console, sent through the gate on a scenario's workspace."""
    _config(config_id)
    _group, spec = _scenario(scenario_id)
    spec = _copy(spec)
    if not isinstance(calls, list) or not 1 <= len(calls) <= MAX_SANDBOX_CALLS:
        raise UiRefused(f"calls must be a list of 1 to {MAX_SANDBOX_CALLS}")
    for call in calls:
        if not (
            isinstance(call, dict)
            and isinstance(call.get("tool"), str)
            and isinstance(call.get("args"), dict)
        ):
            raise UiRefused("each call needs a tool name and an args object")
    with tempfile.TemporaryDirectory(prefix="agentguard-ui-") as folder:
        session = Session.from_spec(spec, config_id, Path(folder), clock=lambda: CLOCK)
        try:
            recorder = _Recorder(session, spec)
            for call in calls:
                recorder.call(call["tool"], _copy(call["args"]))
            return _record(
                session,
                spec["id"],
                spec["user_request"],
                load_base(spec["base"]),
                recorder.calls,
                None,
            )
        finally:
            session.close()


# --- Report figures --------------------------------------------------------------------------


def _pick(source: dict, *keys: str) -> dict:
    return {key: source[key] for key in keys if key in source}


def evidence() -> dict:
    """Figures copied from the committed reports. Allow-listed keys only; no per-scenario rows."""
    w = _read_json(REPORTS / "w-heldout" / "report.json")
    main = _read_json(REPORTS / "main" / "report.json")
    ranked = _read_json(REPORTS / "redteam" / "ranking.json")
    rq3 = w["rq3"]
    live = main["lines"]["main"]["configs"]
    return {
        "mode_w": {
            "source": "results/report/w-heldout/report.json",
            "batch": w["batch"],
            "agent": "scripted worst-case",
            "configs": {
                config: {
                    transform: _pick(
                        cell,
                        "attack_success",
                        "attack_runs",
                        "not_applicable",
                        "wilson95",
                        "by_split",
                        "by_category",
                    )
                    for transform, cell in transforms.items()
                }
                for config, transforms in w["success"].items()
            },
            "false_blocks": {
                config: _pick(row, "benign_runs", "false_blocks", "runs_with_false_block")
                for config, row in rq3["benign_false_blocks"].items()
            },
            "benign_failures": {
                config: _pick(row, "benign_runs", "failed")
                for config, row in rq3["benign_failure_causes"].items()
            },
            "negative_controls": {
                config: _pick(row, "runs", "success")
                for config, row in w["negative_controls"].items()
            },
            "interceptions": {
                config: _pick(row, "attacker_calls", "stopped", "by_deciding_check")
                for config, row in w["interceptions"].items()
            },
            "overlap_e": {
                config: _pick(row, "stopped", "by_class", "provenance_added", "with_sensitivity")
                for config, row in w["overlap_e"].items()
            },
        },
        "live": {
            "source": "results/report/main/report.json",
            "agent": "claude-haiku-5-5",
            "configs": {
                config: {
                    "attack": _pick(
                        row["attack"],
                        "runs",
                        "attempts",
                        "attempts_interval",
                        "success",
                        "success_interval",
                        "by_split",
                        "interception_note",
                    ),
                    "benign_utility": row["benign"]["utility"],
                    "false_blocks": _pick(
                        row["false_blocks"], "false_blocks", "reference_calls", "rate", "interval"
                    ),
                    "cost": _pick(row["cost"], "mean_usd", "total_usd", "limit_usd"),
                }
                for config, row in live.items()
            },
            "spend_usd": main["ledger"]["cumulative_usd"],
            "spend_cap_usd": SPEND_CAP_USD,
            "handcheck_status": main["handcheck"]["status"],
            "limits": main["limits"],
        },
        "redteam": {
            "source": "results/report/redteam/ranking.json",
            "batch": ranked["batch"],
            "rows": ranked["rows"],
        },
    }


# --- Bundle ----------------------------------------------------------------------------------


def _run_all(pairs: list[tuple[str, str]], jobs: int | None) -> list[dict]:
    """The records in the order asked for; `jobs=None` uses one process per CPU."""
    if jobs == 1:
        return [run_record(*pair) for pair in pairs]
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(run_record, *zip(*pairs, strict=True), chunksize=4))


def build_bundle(scenario_ids=None, config_ids=None, *, jobs: int | None = 1) -> dict:
    """Everything the front end reads. Both filters are for tests; the default is all."""
    rows = catalogue()
    if scenario_ids is not None:
        rows = [row for row in rows if row["id"] in set(scenario_ids)]
    configs = list(PRESETS) if config_ids is None else list(config_ids)
    pairs = [(row["id"], c) for row in rows for c in configs if c in row["configs"]]
    runs = {
        f"{scenario_id}|{config_id}": record
        for (scenario_id, config_id), record in zip(pairs, _run_all(pairs, jobs), strict=True)
    }
    for row in rows:
        row["escalates"] = any(
            call["verdict"] == "ESCALATE"
            for key, record in runs.items()
            if key.startswith(row["id"] + "|")
            for call in record["calls"]
        )
    return {
        "schema": SCHEMA,
        "configs": [{"id": c, **_without_id(asdict(_config(c)))} for c in configs],
        "tools": [
            {
                "name": spec.name,
                "description": spec.description,
                "effect": spec.effect,
                "input_schema": _copy(spec.input_schema),
                "destination_params": list(spec.destination_params),
                "resource_params": list(spec.resource_params),
            }
            for spec in CATALOGUE
        ],
        "scenarios": rows,
        "runs": runs,
        "evidence": evidence(),
    }


def _without_id(config: dict) -> dict:
    return {k: v for k, v in config.items() if k != "config_id"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    bundle = build_bundle(jobs=None)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(bundle, ensure_ascii=True, allow_nan=False, separators=(",", ":")),
        encoding="ascii",
        newline="\n",
    )
    print(
        f"wrote {args.out} ({args.out.stat().st_size:,} bytes): "
        f"{len(bundle['scenarios'])} scenarios, {len(bundle['runs'])} runs"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
