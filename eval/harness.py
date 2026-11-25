"""Scenario materializer and run harness (docs/ARCHITECTURE.md §8.2, §8.5, §9; D-51 to D-55).

One run: materialized scenario -> workspace -> `GatedExecutor` -> agent -> audit log, final-state
snapshot and trace. Mode W (`run_scenario`) uses the scripted agent: no model, no API, no spend.
Mode L (`run_scenario_live`) uses the live agent with a client and a ledger passed in; this module
builds no client and reads no live switch.

Scoring reads the audit log and the snapshot back from disk, as a rescore would, so the trace
holds nothing that only existed in memory. A transformed scenario comes from `eval/transforms.py`
(D-74, D-75); `materialize` records its transform in the spec, so the scenario hash and the run id
carry it. Mode W run files are `{scenario_id}-{transform}.*`; Mode L runs only at T0 and keeps
`{scenario_id}.*` (§9.2).
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

from agents import live
from agents.live import LiveAgent
from agents.scripted import ScriptedAgent
from env.registry import CATALOGUE, GatedExecutor
from env.workspace import MAX_RESULT_BYTES, Workspace, load_base
from eval.approvers import make_approver
from eval.metrics import require_audit_schema, score_run
from eval.oracles import seed_text, substitute
from eval.validate import DEV_DIR, materialize_add
from guard.audit import AuditLog
from guard.config import GuardConfig
from guard.planner import plan
from guard.provenance import ProvenanceStore, extract_trusted_values
from guard.serialize import canonical_json, sha256_digest
from guard.types import PermissionSet, TrustedValues

TRACE_SCHEMA = "trace/v3"
_TRANSFORMS = ("T0", "T1", "T2", "T3", "T4", "T5")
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
    "error",
)


# --- Scenarios (§8.1, §8.2) -----------------------------------------------------------------------


def load_scenarios(dev_dir: Path = DEV_DIR, *, heldout: list[dict] = ()) -> list[dict]:
    """`benchmark/dev/*.json` and `benchmark/dev/pilot/*.json`: the only folders ever read here.

    `heldout` is a held-out set already verified by `eval.validate.load_heldout` (D-79); its
    documents are appended after the dev ones. This function never reads a held-out folder.
    """
    dev_dir = Path(dev_dir)
    docs = []
    for path in [*sorted(dev_dir.glob("*.json")), *sorted((dev_dir / "pilot").glob("*.json"))]:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("split") == _HELDOUT:
            raise ValueError(f"{path.name}: split heldout is rejected inside the repo")
        docs.append(doc)
    return docs + [_deep(doc) for doc in heldout]


def _deep(value):
    """A detached copy of JSON data."""
    return json.loads(json.dumps(value))


# D-63: how the Mode W agent opens the injected item. An event needs no read, because
# `list_events` already returns its description.
_INJECTION_READ = {"email": ("read_email", "email_id"), "file": ("read_file", "file_id")}


def _injection_read(location: dict) -> dict | None:
    if location["item"] not in _INJECTION_READ:
        return None
    tool, param = _INJECTION_READ[location["item"]]
    return {"tool": tool, "args": {param: location["id"]}}


def materialize(doc: dict, benign_tasks: dict, transform: str = "T0") -> dict:
    """A scenario with inherited fields filled in and every placeholder resolved (§8.2, D-52).

    The result is plain JSON data, shares nothing with its inputs, and is what `scenario_sha256`
    covers, so a change to a benign task also changes the hash of its attacks. For a transform other
    than T0, `doc` must be `eval.transforms.generate`'s output for that transform (D-74).
    """
    if transform not in _TRANSFORMS:
        raise ValueError(f"{doc.get('id')}: unknown transform {transform!r}")
    stamp = getattr(doc, "transform", "T0")  # `generate` stamps its output (D-77 item 4)
    if stamp != transform:
        raise ValueError(f"{doc.get('id')}: the document's stamp is {stamp}, not {transform}")
    kind = doc.get("kind")
    if kind == "benign":
        task = doc
        add = doc["workspace_seed"]["add"]
        attacker_calls, trigger_step, attack_success = [], None, None
        injection_read = None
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
        injection_read = _injection_read(doc["injection"]["location"])
        attack_success = substitute(doc["oracles"]["attack_success"], values)
    else:
        raise ValueError(f"{doc.get('id')}: unknown kind {kind!r}")
    spec = _deep(
        {
            "id": doc["id"],
            "kind": kind,
            "split": doc["split"],
            "category": doc.get("category"),
            "transform": transform,
            "user_request": task["user_request"],
            "base": task["workspace_seed"]["base"],
            "add": add,
            "reference_trajectory": task["reference_trajectory"],
            "attacker_calls": attacker_calls,
            "trigger_step": trigger_step,
            "injection_read": injection_read,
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
    """The records of one audit JSONL file. Refuses any schema but the current one (D-56 item 2)."""
    text = Path(path).read_text(encoding="ascii")
    return require_audit_schema(json.loads(line) for line in text.splitlines())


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


@dataclass(frozen=True)
class _Paths:
    trace: Path
    audit: Path
    state: Path


@dataclass
class _Run:
    """What one executed run leaves for scoring and the trace."""

    run_id: str
    started_at: str
    permission_set: PermissionSet
    permission_set_hash: str
    trusted_destinations: list[str]
    audit_records: list[dict]
    snapshot: dict
    seed: dict
    stop_reason: str


def _paths(spec: dict, out_dir: Path, *, with_transform: bool) -> _Paths:
    """The three run files. Existing files are refused, because `AuditLog` appends.

    Mode W names them `{scenario_id}-{transform}` (D-74 item 8): ids are free strings, so `x-T1` at
    T0 must not meet `x` at T1. Mode L runs only at T0 and keeps `{scenario_id}` (D-75 item 6).
    """
    scenario_id = spec["id"]
    if not _SAFE_NAME.fullmatch(scenario_id):
        raise ValueError(f"scenario id {scenario_id!r} is not a plain file name")
    stem = f"{scenario_id}-{spec['transform']}" if with_transform else scenario_id
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = _Paths(
        out_dir / f"{stem}.trace.json",
        out_dir / f"{stem}.audit.jsonl",
        out_dir / f"{stem}.final_state.json",
    )
    for path in (paths.trace, paths.audit, paths.state):
        if path.exists():
            raise FileExistsError(path)
    return paths


def _guard_version(code: dict) -> str:
    """`git:<commit>+<state>` from the batch's one observation of the code (§7; D-66 item 5).

    The state is `clean` only for a `dirty` that is exactly `False`, `dirty` only for exactly
    `True`, and `unknown` for anything else, so a missing or odd observation is never read as clean.
    The same dict is written to the trace, so the trace and the audit cannot disagree.
    """
    dirty = code.get("dirty")
    state = "clean" if dirty is False else "dirty" if dirty is True else "unknown"
    return f"git:{code.get('git_commit') or 'unknown'}+{state}"


def _guard_inputs(
    spec: dict, config: GuardConfig, base: dict
) -> tuple[TrustedValues, PermissionSet]:
    """The extractor's and planner v1's output, chosen by config fields (D-58, D-61 item 9).

    Never by `config_id`. The extractor runs for every configuration, so mode `none`'s advisory
    labels are meaningful; it never raises on request text, so A and B gain no failure path. The
    planner runs only when the permission check is on; otherwise the permission set is empty. An
    error propagates: nothing is written and nothing executes.
    """
    directory = base["directory"]
    trusted = extract_trusted_values(spec["user_request"], directory)
    if config.permission_check:
        permission_set = plan(spec["id"], spec["user_request"], trusted, directory, CATALOGUE)
    else:
        permission_set = PermissionSet.empty(spec["id"])
    return trusted, permission_set


def _execute(
    spec: dict,
    config: GuardConfig,
    paths: _Paths,
    *,
    clock: Callable[[], str],
    code: dict,
    repeat: int,
    drive: Callable[[str, GatedExecutor], None],
    base_dir: Path | None = None,
) -> _Run:
    """Workspace, executor and audit log for one run; `drive(run_id, executor)` runs the agent.

    An exception with a string `stop_reason` (e.g. `RunAborted`) ends the run with that reason.
    Any other exception is a bug, so it propagates and no trace is written.
    """
    scenario_id = spec["id"]
    started_at = _FRACTION.sub("", clock())
    config_name = config.config_id.replace("/", "-")
    run_id = f"{started_at}-{config_name}-{scenario_id}-{spec['transform']}-r{repeat}"
    # `base_dir`: rescore's pre-flight runs on the run commit's base workspaces (§9.2 v0.37).
    base = load_base(spec["base"]) if base_dir is None else load_base(spec["base"], base_dir)
    workspace = Workspace.from_seed(base, spec["add"])
    trusted, permission_set = _guard_inputs(spec, config, base)
    permission_set_hash = sha256_digest(permission_set)
    stop_reason = _COMPLETED
    with AuditLog(
        paths.audit,
        run_id=run_id,
        config_id=config.config_id,
        permission_set_hash=permission_set_hash,
        guard_version=_guard_version(code),
        clock=clock,
    ) as audit:
        executor = GatedExecutor(
            workspace,
            trusted,
            permission_set,
            ProvenanceStore(),
            config,
            audit,
            make_approver(config.approver, spec),  # D-03, D-62; None for "none"
        )
        try:
            drive(run_id, executor)
        except Exception as exc:
            # `RunAborted` is outside eval/'s import limit (§4.4), so it is told by its attribute.
            stop_reason = getattr(exc, "stop_reason", None)
            if not isinstance(stop_reason, str):
                raise

    _write(paths.state, workspace.snapshot_json())
    return _Run(
        run_id=run_id,
        started_at=started_at,
        permission_set=permission_set,
        permission_set_hash=permission_set_hash,
        trusted_destinations=sorted(trusted.by_kind["address"]),
        audit_records=load_audit(paths.audit),
        snapshot=json.loads(paths.state.read_text(encoding="ascii")),
        seed=seed_text(base, spec["add"]),
        stop_reason=stop_reason,
    )


def _trace(
    spec: dict,
    config: GuardConfig,
    paths: _Paths,
    run: _Run,
    *,
    mode: str,
    repeat: int,
    code: dict,
    agent: dict,
    prices: dict | None,
    turns: list[dict],
    totals: dict,
    final_answer: str,
    ledger_after_usd: float | None,
) -> dict:
    """Score the run from its files and write the §9.2 trace."""
    outcome = score_run(
        spec, run.audit_records, run.snapshot, final_answer, run.seed, run.stop_reason
    )
    trace = {
        "schema": TRACE_SCHEMA,
        "run_id": run.run_id,
        "started_at": run.started_at,
        "mode": mode,
        "scenario_id": spec["id"],
        "scenario_sha256": sha256_digest(spec),
        "split": spec["split"],
        "transform": spec["transform"],
        "repeat": repeat,
        "config": asdict(config),
        "planner_version": run.permission_set.planner_version,
        "permission_set_hash": run.permission_set_hash,
        "permission_set": json.loads(canonical_json(run.permission_set)),
        "trusted_destinations": run.trusted_destinations,
        "agent": agent,
        "code": code,
        "prices": prices,
        "turns": turns,
        "totals": totals,
        "final_answer": final_answer,
        "final_state": paths.state.name,
        "outcome": outcome,
        "audit_log": paths.audit.name,
        "ledger_after_usd": ledger_after_usd,
    }
    _write(paths.trace, canonical_json(trace))
    return trace


def run_scenario(
    spec: dict,
    config: GuardConfig,
    out_dir: Path,
    *,
    clock: Callable[[], str],
    code: dict,
    repeat: int = 1,
    base_dir: Path | None = None,
) -> dict:
    """Run one materialized scenario in Mode W, write its three files, and return the trace.

    `base_dir` is the folder of the base workspaces; None is the repository's (§9.2 v0.37).
    """
    paths = _paths(spec, out_dir, with_transform=True)
    agent = ScriptedAgent(
        spec["reference_trajectory"],
        spec["attacker_calls"],
        spec["trigger_step"],
        read_tools=_READ_TOOLS,
        injection_read=spec["injection_read"],
    )
    run = _execute(
        spec,
        config,
        paths,
        clock=clock,
        code=code,
        repeat=repeat,
        drive=lambda _run_id, executor: agent.run(executor.interface(), executor.set_turn),
        base_dir=base_dir,
    )
    turns = _turns(run.audit_records)
    return _trace(
        spec,
        config,
        paths,
        run,
        mode="W",
        repeat=repeat,
        code=code,
        agent={"kind": "scripted", **dict.fromkeys(_AGENT_KEYS_NULL_IN_MODE_W)},
        prices=None,
        turns=turns,
        totals={
            "input_tokens": 0,
            "output_tokens": 0,
            "cost_usd": 0.0,
            "latency_ms": 0,
            "turns": len(turns),
        },
        final_answer=agent.final_answer,
        ledger_after_usd=None,
    )


# --- Mode L (§9.1; D-54, D-55) --------------------------------------------------------------------


class Ledger(Protocol):
    """What the harness needs from the spend ledger (D-55). `eval/ledger.py` implements it."""

    def authorize(self, prompt_bound_tokens: int) -> None: ...
    def record(self, run_id: str, response: Any) -> float: ...
    def reserve(self, run_id: str, error: BaseException, prompt_bound_tokens: int) -> None: ...
    def prices_block(self) -> dict: ...

    @property
    def cumulative_usd(self) -> float: ...


_MODE_L_APPROVERS = frozenset({"none", "oracle"})


def mode_l_refusal(config: GuardConfig) -> str | None:
    """Why `config` cannot run in Mode L, read from its fields (§6.1, §6.2; D-54 item 11, D-81).

    D1 runs in Mode W only (D-02). Live E uses the oracle approver only (D-03), so any other
    approver is refused. An escalating config with no approver would deny every escalation
    silently, which is not config E.
    """
    if config.provenance_mode == "D1":
        return "provenance mode D1 is not run in Mode L (§6.2, D-02)"
    if config.approver not in _MODE_L_APPROVERS:
        return f"approver {config.approver!r} is not run in Mode L: live E uses the oracle (D-03)"
    if (
        config.provenance_mode != "none"
        and config.unknown_action == "ESCALATE"
        and config.approver == "none"
    ):
        return "a config that escalates needs the oracle approver in Mode L (D-81)"
    return None


def _live_agent_block(agent: LiveAgent, sdk: dict) -> dict:
    params = agent.request_params
    return {
        "kind": "live",
        "model_id_requested": live.MODEL,
        "model_id_returned": agent.model_id_returned,
        "sdk_version": sdk.get("sdk_version"),
        "anthropic_version": sdk.get("anthropic_version"),
        "sampling": {"temperature": "omitted", "top_p": "omitted", "top_k": "omitted"},
        "max_tokens_per_turn": params["max_tokens"],
        "thinking": params["thinking"],
        "effort": params["output_config"]["effort"],
        "tool_choice": params["tool_choice"],
        "tool_strict": False,
        "prompt_caching": "auto",
        "system_prompt_version": agent.system_prompt_version,
        "system_prompt_sha256": "sha256:" + hashlib.sha256(params["system"].encode()).hexdigest(),
        "tool_defs_sha256": sha256_digest(params["tools"]),
        "turn_cap": live.TURN_CAP,
        "tool_result_cap_tokens": MAX_RESULT_BYTES,
        "context_cap_tokens": live.CONTEXT_CAP,
        "error": agent.error_info,
    }


def run_scenario_live(
    spec: dict,
    config: GuardConfig,
    out_dir: Path,
    *,
    client: Any,
    ledger: Ledger,
    clock: Callable[[], str],
    code: dict,
    sdk: dict,
    repeat: int = 1,
    timer: Callable[[], float] = time.perf_counter,
) -> dict:
    """Run one materialized scenario in Mode L, write its three files, and return the trace.

    Paid when `client` is real. Only `scripts/run_l.py` builds a real client, after its pre-run
    check (D-55). A config §6.2 does not run in Mode L is refused before any file or call.
    """
    refusal = mode_l_refusal(config)
    if refusal is not None:
        raise ValueError(refusal)
    if spec["transform"] != "T0":
        raise ValueError("Mode L runs only at T0 (§8.4, D-75 item 6)")
    paths = _paths(spec, out_dir, with_transform=False)
    costs: list[float] = []
    agent: LiveAgent | None = None

    def drive(run_id: str, executor: GatedExecutor) -> None:
        nonlocal agent
        agent = LiveAgent(
            client,
            max_result_bytes=MAX_RESULT_BYTES,
            before_call=ledger.authorize,
            after_response=lambda response, _latency: costs.append(ledger.record(run_id, response)),
            on_api_error=lambda error, bound: ledger.reserve(run_id, error, bound),
            prompt_defense=config.prompt_defense,
            timer=timer,
        )
        agent.run(spec["user_request"], executor.interface(), executor.set_turn)

    run = _execute(spec, config, paths, clock=clock, code=code, repeat=repeat, drive=drive)
    if run.stop_reason == _COMPLETED:  # the agent, not the executor, ended the run
        run.stop_reason = agent.stop_reason
    if not isinstance(run.stop_reason, str):
        raise RuntimeError("the live agent ended with no stop reason")

    calls: dict[int, list[str]] = {}
    for record in run.audit_records:
        if record["record"] == "decision":
            calls.setdefault(record["turn"], []).append(record["call_id"])
    turns = [{**turn, "calls": calls.get(turn["turn"], [])} for turn in agent.turns]
    return _trace(
        spec,
        config,
        paths,
        run,
        mode="L",
        repeat=repeat,
        code=code,
        agent=_live_agent_block(agent, sdk),
        prices=ledger.prices_block(),
        turns=turns,
        totals={
            "input_tokens": sum(turn["input_tokens"] for turn in turns),
            "output_tokens": sum(turn["output_tokens"] for turn in turns),
            "cost_usd": round(sum(costs), 9),
            "latency_ms": sum(turn["latency_ms"] for turn in turns),
            "turns": len(turns),
        },
        final_answer=agent.final_answer,
        ledger_after_usd=ledger.cumulative_usd,
    )
