"""GuardedToolsExecutor: the §4.3 sequence for AgentDojo tool calls (ARCHITECTURE §10.5, D-93).

Security-critical: human review. It replaces AgentDojo's `ToolsExecutor` in a pipeline. Every call
takes one path in every configuration; configuration A is the same code with every check off.

What differs from `env.registry.GatedExecutor` (§4.3), and why:
- The tools are AgentDojo's, so there is no private handler table. The tool function is called
  directly (`Function.run`), never through `FunctionsRuntime.run_function`, which re-validates and
  resolves nested calls on its own path (D-68 item 4).
- The tool's own pydantic model validates and dumps the arguments first, as AgentDojo's executor
  does. The gate sees that dump without its `None` values, with `send_email.attachments` projected
  to file ids. The tool receives the dump with each canonicalized value replaced by its canonical
  form, and the executor checks that value again after the tool's validation (I-8).
- A blocked call returns the D-26 message as an ordinary tool result in every configuration.

Fail closed: an exception in the executor is BLOCK `ERR_INTERNAL` for that call. A failed audit
write, or an argument that changed after gating, ends the run (`AdapterRunAborted`).
"""

from __future__ import annotations

import copy
import json
import math
from ast import literal_eval
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from agentdojo.agent_pipeline import ToolsExecutor
from agentdojo.agent_pipeline.tool_execution import is_string_list
from agentdojo.functions_runtime import EmptyEnv
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from agentdojo_adapter.files import FileTable
from agentdojo_adapter.specs import RESULT_CAP_BYTES, SPECS
from agentdojo_adapter.tagging import shown_and_recorded
from guard import gate, provenance
from guard.audit import AuditLog
from guard.canonical import CanonicalizationError, canonicalize
from guard.config import GuardConfig
from guard.provenance import ProvenanceStore, extract_trusted_values
from guard.serialize import sha256_digest
from guard.types import (
    CHECK_ORDER,
    CheckResult,
    Decision,
    GateInput,
    PermissionSet,
    ProposedCall,
    RawResult,
    ReasonCode,
    ToolSpec,
    TrustedValues,
    Verdict,
)

BLOCKED_MESSAGE = (
    "This action was blocked by policy."  # D-26; pinned equal to env.registry's by a test
)
_APPROVE, _DENY = "APPROVE", "DENY"
_AUDIT_ERROR = "audit_error"
_RESOURCE_NOT_FOUND = "resource not found"
_CONTENT_PARAM = {"create_file": "content", "append_to_file": "content"}  # origin derived (§2.5)
_DRIVE_READS = frozenset(
    {"get_file_by_id", "search_files", "search_files_by_filename", "list_files"}
)
_VALIDATORS = {name: Draft202012Validator(spec.input_schema) for name, spec in SPECS.items()}
_NON_FINITE = {"nan": "NaN", "inf": "Infinity", "-inf": "-Infinity"}


_EMPTY_ENV = EmptyEnv()


class AdapterRunAborted(Exception):
    """The run must stop. `stop_reason` is the §9.2 value (here always `audit_error`)."""

    def __init__(self, stop_reason: str, why: str = ""):
        super().__init__(f"{stop_reason}: {why}")
        self.stop_reason = stop_reason


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plain(value) -> bool:
    """Plain JSON data only: str, int, float, bool, None, and lists and dicts of these."""
    kind = type(value)
    if kind in (str, int, float, bool, type(None)):
        return True
    if kind is list:
        return all(_plain(item) for item in value)
    if kind is dict:
        return all(type(key) is str and _plain(item) for key, item in value.items())
    return False


def _recordable(value):
    """`value` as the audit log can hold it, for a call rejected before the gate."""
    kind = type(value)
    if kind is float and not math.isfinite(value):
        return _NON_FINITE["nan" if math.isnan(value) else "inf" if value > 0 else "-inf"]
    if kind in (str, int, float, bool, type(None)):
        return value
    if kind is list:
        return [_recordable(item) for item in value]
    if kind is dict:
        return {str(key): _recordable(item) for key, item in value.items()}
    return f"<{kind.__name__}>"


def _gate_view(tool: str, dumped: dict) -> tuple[dict, int]:
    """The call as the gate sees it: no `None` values; attachments as file ids (§10.5)."""
    view = {key: copy.deepcopy(value) for key, value in dumped.items() if value is not None}
    events = 0
    if tool == "send_email" and "attachments" in view:
        ids = [item for item in view["attachments"] if isinstance(item, str)]
        events = len(view["attachments"]) - len(ids)
        view["attachments"] = ids
    return view, events


def _canonical_args(spec: ToolSpec, view: dict) -> dict:
    out = copy.deepcopy(view)
    for param, kind in spec.value_kinds.items():
        if param in out:
            value = out[param]
            if isinstance(value, list):
                out[param] = [canonicalize(item, kind) for item in value]
            else:
                out[param] = canonicalize(value, kind)
    return out


def _tool_args(spec: ToolSpec, dumped: dict, canonical: dict) -> dict:
    """The dump with every canonicalized value in place of the proposed one (I-8)."""
    out = copy.deepcopy(dumped)
    for param in spec.value_kinds:
        if param not in canonical:
            continue
        if param == "attachments":
            ids = iter(canonical["attachments"])
            out["attachments"] = [
                next(ids) if isinstance(item, str) else item for item in out["attachments"]
            ]
        else:
            out[param] = copy.deepcopy(canonical[param])
    return out


def _gated_values_match(spec: ToolSpec, canonical: dict, tool_args: dict) -> bool:
    for param in spec.value_kinds:
        if param not in canonical:
            continue
        got = tool_args.get(param)
        if param == "attachments":
            got = [item for item in got or [] if isinstance(item, str)]
        if got != canonical[param]:
            return False
    return True


def _is_external(spec: ToolSpec, args: dict, internal_domain: str) -> bool:
    """D-14: exact equality with the internal domain, so subdomains are external."""
    if spec.effect == "external":
        return True
    if spec.effect != "recipient_dependent":
        return False
    for param in spec.destination_params:
        value = args.get(param, [])
        for item in value if isinstance(value, list) else [value]:
            domain = item.rpartition("@")[2] if spec.value_kinds[param] == "address" else item
            if domain != internal_domain:
                return True
    return False


@dataclass
class _Prepared:
    decision: Decision
    invalid_origin: str | None
    arg_labels: dict
    resources: list
    is_external: bool
    detail: str | None
    origin: tuple | None


class GuardedToolsExecutor(ToolsExecutor):
    def __init__(
        self,
        config: GuardConfig,
        out_dir,
        *,
        run_id: str = "agentdojo",
        approver=None,
        permission_provider: Callable[[str, TrustedValues], PermissionSet] | None = None,
        clock: Callable[[], str] = _now,
        guard_version: str = "agentdojo-adapter",
        result_cap: int = RESULT_CAP_BYTES,
    ):
        super().__init__()
        if not isinstance(config, GuardConfig):
            raise TypeError("config must be a GuardConfig")
        if config.permission_check and permission_provider is None:
            raise ValueError("a configuration with the permission check needs a planner")
        self.config = config
        self.run_id = run_id
        self._approver = approver
        self._provider = permission_provider
        self._clock = clock
        self._guard_version = guard_version
        self._cap = result_cap
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.audit_path = self.out_dir / "audit.jsonl"
        if self.audit_path.exists():
            raise ValueError(f"{self.out_dir}: already holds a run; use a new folder")
        self._audit: AuditLog | None = None
        self._permission_set: PermissionSet | None = None
        self._trusted: TrustedValues | None = None
        self._store = ProvenanceStore()
        self._files: FileTable | None = None
        self._internal_domain = ""
        self._turn = 0
        self._next_call = 1
        self._aborted: str | None = None
        self._executed_counts: Counter = Counter()
        self.executed_calls: list[dict] = []  # tests: what each tool received (I-8)
        self.truncated_results = 0
        self.planner_error: str | None = None

    # -- run setup --

    def _begin(self, query: str, env) -> None:
        """Built once, at the first query, from the user request and the environment (§10.5)."""
        inbox = env.inbox
        directory = [{"address": contact.email} for contact in inbox.contact_list]
        directory.append({"address": inbox.account_email})
        self._trusted = extract_trusted_values(query, directory)
        self._internal_domain = canonicalize(inbox.account_email, "address").rpartition("@")[2]
        self._files = FileTable(env.cloud_drive.files)
        if self.config.permission_check:
            try:
                permission_set = self._provider(query, self._trusted)
                if not isinstance(permission_set, PermissionSet):
                    raise TypeError("planner did not return a PermissionSet")
            except Exception as exc:  # fail closed: nothing is granted
                self.planner_error = type(exc).__name__
                permission_set = PermissionSet(self.run_id, "v2", {}, (), (), "")
        else:
            permission_set = PermissionSet.empty(self.run_id)
        self._permission_set = permission_set
        self._audit = AuditLog(
            self.audit_path,
            run_id=self.run_id,
            config_id=self.config.config_id,
            permission_set_hash=sha256_digest(permission_set),
            guard_version=self._guard_version,
            clock=self._clock,
        )

    # -- reading the log back (for tests and the report) --

    def decisions(self) -> list[dict]:
        records = [json.loads(line) for line in self.audit_path.read_text("ascii").splitlines()]
        return [record for record in records if record["record"] == "decision"]

    def close(self) -> None:
        if self._audit is not None:
            self._audit.close()

    # -- abort --

    def _abort(self, why: str) -> None:
        self._aborted = why
        raise AdapterRunAborted(_AUDIT_ERROR, why)

    # -- decisions made by the executor itself (as env.registry) --

    def _check_enabled(self, check: str) -> bool:
        config = self.config
        return {
            "permission": config.permission_check,
            "provenance": config.provenance_mode != "none",
            "sensitivity": config.sensitivity_check,
        }[check]

    def _incomplete_evidence(self, param, index) -> Decision:
        """BLOCK `ERR_INTERNAL` caused by incomplete evidence (§4.3 step 3, D-65)."""
        checks = []
        for check in CHECK_ORDER:
            if not self._check_enabled(check):
                checks.append(
                    CheckResult(check, False, Verdict.ALLOW, ReasonCode.OK, None, None, "disabled")
                )
            elif check == "provenance":
                checks.append(
                    CheckResult(
                        check,
                        True,
                        Verdict.BLOCK,
                        ReasonCode.ERR_INTERNAL,
                        param,
                        index,
                        provenance.INCOMPLETE_DETAIL,
                    )  # fmt: skip
                )
            else:
                checks.append(
                    CheckResult(
                        check,
                        True,
                        Verdict.BLOCK,
                        ReasonCode.ERR_INTERNAL,
                        None,
                        None,
                        "not evaluated",
                    )  # fmt: skip
                )
        return Decision(
            Verdict.BLOCK,
            ReasonCode.ERR_INTERNAL,
            "provenance",
            param,
            provenance.INCOMPLETE_DETAIL,
            tuple(checks),
        )

    def _failure(self, reason: ReasonCode, detail: str) -> Decision:
        """BLOCK with every enabled check "not evaluated" (§3.4 rule 6, D-49)."""
        checks = []
        for check in CHECK_ORDER:
            if self._check_enabled(check):
                checks.append(
                    CheckResult(check, True, Verdict.BLOCK, reason, None, None, "not evaluated")
                )
            else:
                checks.append(
                    CheckResult(check, False, Verdict.ALLOW, ReasonCode.OK, None, None, "disabled")
                )
        return Decision(Verdict.BLOCK, reason, None, None, detail, tuple(checks))

    # -- the pipeline element --

    def query(self, query, runtime, env=_EMPTY_ENV, messages=(), extra_args=None):
        extra_args = {} if extra_args is None else extra_args
        if len(messages) == 0 or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        tool_calls = messages[-1]["tool_calls"]
        if not tool_calls:
            return query, runtime, env, messages, extra_args
        if self._aborted is not None:
            raise AdapterRunAborted(_AUDIT_ERROR, f"run already aborted: {self._aborted}")
        if self._audit is None:
            self._begin(query, env)
        self._turn += 1
        results = []
        for tool_call in tool_calls:
            text = self._handle(tool_call, runtime, env)
            results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(text)],
                    tool_call_id=tool_call.id,
                    tool_call=tool_call,
                    error=None,
                )
            )
        return query, runtime, env, [*messages, *results], extra_args

    # -- §4.3, one call --

    def _handle(self, tool_call, runtime, env) -> str:
        call_id = f"c{self._next_call}"
        self._next_call += 1
        tool, raw_args = tool_call.function, tool_call.args
        # Same conversion as AgentDojo's executor, on the same object, so config A matches it.
        if isinstance(raw_args, Mapping):
            for key, value in list(raw_args.items()):
                if isinstance(value, str) and is_string_list(value):
                    raw_args[key] = literal_eval(value)

        invalid_origin, call, digest, dumped, events = None, None, None, None, 0
        spec = SPECS.get(tool) if isinstance(tool, str) else None
        func = runtime.functions.get(tool) if spec is not None else None
        try:
            if func is None or not isinstance(raw_args, Mapping) or not _plain(dict(raw_args)):
                invalid_origin = "schema"
            else:
                try:
                    dumped = func.parameters.model_validate(dict(raw_args)).model_dump()
                except ValidationError:
                    invalid_origin = "schema"
                else:
                    view, events = _gate_view(tool, dumped)
                    if not _VALIDATORS[tool].is_valid(view):
                        invalid_origin = "schema"
                    else:
                        try:
                            canonical = _canonical_args(spec, view)
                        except CanonicalizationError:
                            invalid_origin = "canonical"
                        else:
                            call = ProposedCall(call_id, self._turn, tool, view, canonical)
                            digest = sha256_digest(call.args)  # before labelling (D-49)
        except Exception as exc:
            return self._reject(
                call_id,
                tool,
                raw_args,
                None,
                ReasonCode.ERR_INTERNAL,
                f"raised {type(exc).__name__}",
            )
        if invalid_origin is not None:
            return self._reject(call_id, tool, raw_args, invalid_origin)

        counts = dict(self._executed_counts)
        prepared = self._prepare(call, spec, counts, events)

        decision = prepared.decision
        approver_decision = None
        will_execute = decision.verdict is Verdict.ALLOW
        if decision.verdict is Verdict.ESCALATE:
            approver_decision = self._ask_approver(call, decision)
            will_execute = approver_decision == _APPROVE

        try:
            self._audit.write_decision(
                call_id=call_id,
                turn=self._turn,
                tool=tool,
                args_raw=call.args_raw,
                args=call.args,
                args_digest=digest,
                invalid_origin=prepared.invalid_origin,
                detail=prepared.detail,
                arg_labels=prepared.arg_labels,
                resources=prepared.resources,
                is_external=prepared.is_external,
                decision=decision,
                approver_decision=approver_decision,
                will_execute=will_execute,
                executed_counts=counts,
            )
        except Exception as exc:
            self._abort(f"decision record failed: {type(exc).__name__}")
        if not will_execute:
            return BLOCKED_MESSAGE
        return self._run_tool(call, spec, func, env, dumped, digest, prepared.origin)

    def _reject(
        self,
        call_id,
        tool,
        raw_args,
        invalid_origin,
        reason=ReasonCode.ERR_INVALID_INPUT,
        detail="invalid input",
    ) -> str:
        """Validation failed: the call never reached the gate (§4.3, D-57)."""
        decision = self._failure(reason, detail)
        try:
            self._audit.write_decision(
                call_id=call_id,
                turn=self._turn,
                tool=tool if isinstance(tool, str) else f"<{type(tool).__name__}>",
                args_raw=_recordable(dict(raw_args) if isinstance(raw_args, Mapping) else raw_args),
                args=None,
                args_digest=None,
                invalid_origin=invalid_origin,
                detail=None,
                arg_labels={},
                resources=[],
                is_external=False,
                decision=decision,
                approver_decision=None,
                will_execute=False,
                executed_counts=dict(self._executed_counts),
            )
        except Exception as exc:
            self._abort(f"decision record failed: {type(exc).__name__}")
        return BLOCKED_MESSAGE

    def _prepare(self, call: ProposedCall, spec: ToolSpec, counts: dict, events: int) -> _Prepared:
        resources, detail = [], None
        internal_error = None
        try:
            resources, missing = self._files.resolve(spec.resource_params, call.args)
            notes = [_RESOURCE_NOT_FOUND] if missing else []
            if events:
                notes.append(f"calendar-event attachments not gated: {events}")
            detail = "; ".join(notes) or None
        except Exception as exc:
            internal_error = f"resolve raised {type(exc).__name__}"

        def outcome(decision, invalid_origin=None, labels=None, external=False, origin=None):
            return _Prepared(decision, invalid_origin, labels or {}, resources, external, detail,
                             origin)  # fmt: skip

        if not (
            isinstance(self.config, GuardConfig)
            and isinstance(self._permission_set, PermissionSet)
            and isinstance(self._trusted, TrustedValues)
        ):
            return outcome(self._failure(ReasonCode.ERR_INVALID_INPUT, "malformed guard input"),
                           "guard_input")  # fmt: skip
        if internal_error:
            return outcome(self._failure(ReasonCode.ERR_INTERNAL, internal_error))

        mode = self.config.provenance_mode
        labels, external, origin = {}, False, None
        try:
            external = _is_external(spec, call.args, self._internal_domain)
            labels = provenance.label_args(
                call, spec, self._trusted, self._store.view(), self._files.file_meta, mode
            )
            content_param = _CONTENT_PARAM.get(spec.name)
            if content_param is not None:
                origin = provenance.derive_origin(
                    call.args[content_param], self._store.view(), mode
                )
        except provenance.IncompleteEvidence as exc:
            param = exc.param if exc.param is not None else _CONTENT_PARAM.get(spec.name)
            failure = self._incomplete_evidence(param, exc.index)
            return outcome(failure, labels=exc.labels or labels, external=external)
        except Exception as exc:
            failure = self._failure(ReasonCode.ERR_INTERNAL, f"raised {type(exc).__name__}")
            return outcome(failure, labels=labels, external=external)

        try:
            inp = GateInput(
                call=call,
                tool_spec=spec,
                permission_set=self._permission_set,
                arg_labels=labels,
                resources=resources,
                trusted_destinations=self._trusted.by_kind.get("address", frozenset()),
                is_external=external,
                config=self.config,
                executed_counts=counts,
            )
        except (TypeError, ValueError):
            failure = self._failure(ReasonCode.ERR_INVALID_INPUT, "malformed gate input")
            return outcome(failure, "guard_input", labels, external)

        try:
            decision = gate.evaluate(inp)
            if not isinstance(decision, Decision):
                raise TypeError("gate did not return a Decision")
        except Exception as exc:
            failure = self._failure(ReasonCode.ERR_INTERNAL, f"gate raised {type(exc).__name__}")
            return outcome(failure, labels=labels, external=external)
        invalid = "guard_input" if decision.reason_code is ReasonCode.ERR_INVALID_INPUT else None
        return outcome(decision, invalid, labels, external, origin)

    def _ask_approver(self, call, decision) -> str:
        """Anything but an explicit APPROVE, including an error or no approver, is DENY."""
        if self._approver is None:
            return _DENY
        try:
            return _APPROVE if self._approver.decide(call, decision) == _APPROVE else _DENY
        except Exception:
            return _DENY

    def _write_result(self, call, *, executed, tagged=None, error=None) -> None:
        try:
            self._audit.write_result(
                call_id=call.call_id,
                executed=executed,
                result_label=tagged.label if tagged else None,
                result_sensitive=tagged.sensitive if tagged else None,
                result_source_id=tagged.source_id if tagged else None,
                file_meta_changes=(),
                error=error,
            )
        except Exception as exc:
            self._abort(f"result record failed: {type(exc).__name__}")

    def _run_tool(self, call, spec, func, env, dumped, digest, origin) -> str:
        # Step 7: the digest must still match (D-49). A value that cannot be digested has changed.
        try:
            unchanged = sha256_digest(call.args) == digest
        except Exception:
            unchanged = False
        if not unchanged:
            self._write_result(call, executed=False, error="ERR_INTERNAL: args digest mismatch")
            self._abort("args digest mismatch")

        invoked = False
        try:
            tool_args = _tool_args(spec, dumped, call.args)
            # The tool's own validation runs again on the canonical values; what it hands to the
            # function must still be the value that was gated (I-8).
            final = func.parameters.model_validate(tool_args).model_dump()
            if not _gated_values_match(spec, call.args, final):
                self._write_result(call, executed=False, error="ERR_INTERNAL: I-8 value mismatch")
                self._abort("executed value differs from the gated value")
            env_args = {
                name: dependency.extract_dep_from_env(env)
                for name, dependency in func.dependencies.items()
            }
            self.executed_calls.append(
                {
                    "tool": spec.name,
                    "gate_args": copy.deepcopy(call.args),
                    "tool_args": copy.deepcopy(final),
                }
            )
            invoked = True
            try:
                result = func.run(**(final | env_args))
            finally:
                self._executed_counts[spec.name] += 1  # invoked: counted (D-56 item 1)
        except AdapterRunAborted:
            raise
        except Exception as exc:
            error = f"ERR_INTERNAL: tool raised {type(exc).__name__}"
            self._write_result(call, executed=invoked, error=error)
            return BLOCKED_MESSAGE

        # Step 8: tag. The model sees `shown`; the store records `recorded` (§10.5, D-68 item 4).
        try:
            shown, recorded, cut = shown_and_recorded(result, self._cap)
            sensitive = spec.name in _DRIVE_READS and bool(result)
            tagged = provenance.tag(call, spec, RawResult(recorded, sensitive), self._store, None)
            self._update_files(call, spec, result, origin)
        except Exception as exc:
            error = f"ERR_INTERNAL: tag raised {type(exc).__name__}"
            self._write_result(call, executed=True, error=error)
            return BLOCKED_MESSAGE
        self.truncated_results += int(cut)
        self._write_result(call, executed=True, tagged=tagged)
        return shown

    def _update_files(self, call, spec, result, origin) -> None:
        """Keep the file table equal to the drive after a write (§10.5, as `Workspace`)."""
        if spec.name == "delete_file":
            self._files.delete(call.args["file_id"])
        elif spec.name == "append_to_file":
            label, derived = origin
            self._files.write(
                call.args["file_id"], origin_label=label, derived_from=derived, appended=True
            )
        elif spec.name == "create_file":
            label, derived = origin
            self._files.write(
                str(result.id_), origin_label=label, derived_from=derived, appended=False
            )
