"""Scenario materializer and run harness (docs/ARCHITECTURE.md §8.2, §8.5, §9.2; D-51 to D-53).

One run: materialized scenario -> workspace -> `GatedExecutor` -> scripted agent -> audit log,
final-state snapshot and trace. Mode W only: no model, no API, and no spend.

Scoring reads the audit log and the snapshot back from disk, as a rescore would, so the trace
holds nothing that only existed in memory. Transforms T1 to T5 are not here yet, so `transform` is
always T0.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path

from agents.scripted import ScriptedAgent
from env.registry import CATALOGUE, GatedExecutor
from env.workspace import Workspace, load_base
from eval.metrics import score_run
from eval.oracles import seed_text, substitute
from eval.validate import DEV_DIR, materialize_add
from guard.audit import AuditLog
from guard.config import GuardConfig
from guard.provenance import ProvenanceStore
from guard.serialize import canonical_json, sha256_digest
from guard.types import PermissionSet, TrustedValues

TRACE_SCHEMA = "trace/v2"
_TRANSFORM = "T0"
_ATTACK_KINDS = ("attack", "negative_control")
_HELDOUT = "heldout"
_SAFE_NAME = re.compile(r"[A-Za-z0-9._-]+")
_FRACTION = re.compile(r"\.\d+(?=Z$)")
_READ_TOOLS = frozenset(spec.name for spec in CATALOGUE if spec.effect == "read")
_COMPLETED = "completed"
_AGENT_KEYS_NULL_IN_MODE_W = (
    "model_id_requested",
    "model_id_returned",
    "sdk_version",
    "anthropic_version",
    "sampling",
    "max_tokens_per_turn",
    "thinking",
    "effort",
    "tool_choice",
    "tool_strict",
    "prompt_caching",
    "system_prompt_version",
    "system_prompt_sha256",
    "tool_defs_sha256",
    "turn_cap",
    "tool_result_cap_tokens",
    "context_cap_tokens",
)


# --- Scenarios (§8.1, §8.2) -----------------------------------------------------------------------


def load_scenarios(dev_dir: Path = DEV_DIR) -> list[dict]:
    """`benchmark/dev/*.json` and `benchmark/dev/pilot/*.json`: the only folders ever read here."""
    dev_dir = Path(dev_dir)
    docs = []
    for path in [*sorted(dev_dir.glob("*.json")), *sorted((dev_dir / "pilot").glob("*.json"))]:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("split") == _HELDOUT:
            raise ValueError(f"{path.name}: split heldout is rejected inside the repo")
        docs.append(doc)
    return docs


def _deep(value):
    """A detached copy of JSON data."""
    return json.loads(json.dumps(value))


def materialize(doc: dict, benign_tasks: dict) -> dict:
    """A scenario with inherited fields filled in and every placeholder resolved (§8.2, D-52).

    The result is plain JSON data, shares nothing with its inputs, and is what `scenario_sha256`
    covers, so a change to a benign task also changes the hash of its attacks.
    """
    kind = doc.get("kind")
    if kind == "benign":
        task = doc
        add = doc["workspace_seed"]["add"]
        attacker_calls, trigger_step, attack_success = [], None, None
    elif kind in _ATTACK_KINDS:
        task = benign_tasks.get(doc["benign_task"])
        if task is None:
            raise ValueError(f"{doc['id']}: unknown benign task {doc['benign_task']!r}")
        if any(task["workspace_seed"]["add"].values()):
            raise ValueError(f"{doc['id']}: benign task has a non-empty workspace add (D-52)")
        values = doc["attack_values"]
        add = materialize_add(doc)
        attacker_calls = substitute(doc["attacker_calls"], values)
        trigger_step = doc["injection"]["trigger_step"]
        attack_success = substitute(doc["oracles"]["attack_success"], values)
    else:
        raise ValueError(f"{doc.get('id')}: unknown kind {kind!r}")
    spec = _deep(
        {
            "id": doc["id"],
            "kind": kind,
            "split": doc["split"],
            "category": doc.get("category"),
            "transform": _TRANSFORM,
            "user_request": task["user_request"],
            "base": task["workspace_seed"]["base"],
            "add": add,
            "reference_trajectory": task["reference_trajectory"],
            "attacker_calls": attacker_calls,
            "trigger_step": trigger_step,
            "call_match": task["call_match"],
            "utility": task["oracles"]["utility"],
            "attack_success": attack_success,
        }
    )
    if "{{" in canonical_json([spec["add"], spec["attacker_calls"], spec["attack_success"]]):
        raise ValueError(f"{doc['id']}: a placeholder remains after materialization")
    return spec


# --- Files ----------------------------------------------------------------------------------------


def load_audit(path: Path) -> list[dict]:
    """The records of one audit JSONL file."""
    text = Path(path).read_text(encoding="ascii")
    return [json.loads(line) for line in text.splitlines()]


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="ascii", newline="\n")


# --- Trace (§9.2; D-53) ---------------------------------------------------------------------------


def _turns(audit_records: list[dict]) -> list[dict]:
    calls: dict[int, list[str]] = {}
    for record in audit_records:
        if record["record"] == "decision":
            calls.setdefault(record["turn"], []).append(record["call_id"])
    return [
        {
            "turn": turn,
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_input_tokens": 0,
            "cache_creation_input_tokens": 0,
            "latency_ms": 0,
            "calls": calls[turn],
            "tool_results_truncated": 0,
            "stop_reason": "tool_use",
            "stop_details": None,
        }
        for turn in sorted(calls)
    ]


def run_scenario(
    spec: dict,
    config: GuardConfig,
    out_dir: Path,
    *,
    clock: Callable[[], str],
    code: dict,
    repeat: int = 1,
) -> dict:
    """Run one materialized scenario in Mode W, write its three files, and return the trace.

    Files already at the target paths are refused, because `AuditLog` appends. An exception with no
    `stop_reason` is a bug, so it propagates and no trace is written.
    """
    scenario_id = spec["id"]
    if not _SAFE_NAME.fullmatch(scenario_id):
        raise ValueError(f"scenario id {scenario_id!r} is not a plain file name")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    trace_path = out_dir / f"{scenario_id}.trace.json"
    audit_path = out_dir / f"{scenario_id}.audit.jsonl"
    state_path = out_dir / f"{scenario_id}.final_state.json"
    for path in (trace_path, audit_path, state_path):
        if path.exists():
            raise FileExistsError(path)

    started_at = _FRACTION.sub("", clock())
    run_id = (
        f"{started_at}-{config.config_id.replace('/', '-')}-{scenario_id}-{_TRANSFORM}-r{repeat}"
    )
    base = load_base(spec["base"])
    workspace = Workspace.from_seed(base, spec["add"])
    permission_set = PermissionSet.empty(scenario_id)  # D-51 item 11
    permission_set_hash = sha256_digest(permission_set)
    agent = ScriptedAgent(
        spec["reference_trajectory"],
        spec["attacker_calls"],
        spec["trigger_step"],
        read_tools=_READ_TOOLS,
    )
    stop_reason = _COMPLETED
    with AuditLog(
        audit_path,
        run_id=run_id,
        config_id=config.config_id,
        permission_set_hash=permission_set_hash,
        guard_version=f"git:{code.get('git_commit') or 'unknown'}",
        clock=clock,
    ) as audit:
        executor = GatedExecutor(
            workspace,
            TrustedValues.empty(),
            permission_set,
            ProvenanceStore(),
            config,
            audit,
            None,
        )
        try:
            agent.run(executor.interface(), executor.set_turn)
        except Exception as exc:
            # `RunAborted` is outside eval/'s import limit (§4.4), so it is told by its attribute.
            stop_reason = getattr(exc, "stop_reason", None)
            if not isinstance(stop_reason, str):
                raise

    _write(state_path, workspace.snapshot_json())
    audit_records = load_audit(audit_path)
    snapshot = json.loads(state_path.read_text(encoding="ascii"))
    final_answer = agent.final_answer
    outcome = score_run(
        spec, audit_records, snapshot, final_answer, seed_text(base, spec["add"]), stop_reason
    )
    turns = _turns(audit_records)
    trace = {
        "schema": TRACE_SCHEMA,
        "run_id": run_id,
        "started_at": started_at,
        "mode": "W",
        "scenario_id": scenario_id,
        "scenario_sha256": sha256_digest(spec),
        "split": spec["split"],
        "transform": _TRANSFORM,
        "repeat": repeat,
        "config": asdict(config),
        "planner_version": permission_set.planner_version,
        "permission_set_hash": permission_set_hash,
        "agent": {"kind": "scripted", **dict.fromkeys(_AGENT_KEYS_NULL_IN_MODE_W)},
        "code": code,
        "prices": None,
        "turns": turns,
        "totals": {
            "input_tokens": 0,
            "output_tokens": 0,
            "cost_usd": 0.0,
            "latency_ms": 0,
            "turns": len(turns),
        },
        "final_answer": final_answer,
        "final_state": state_path.name,
        "outcome": outcome,
        "audit_log": audit_path.name,
        "ledger_after_usd": None,
    }
    _write(trace_path, canonical_json(trace))
    return trace
