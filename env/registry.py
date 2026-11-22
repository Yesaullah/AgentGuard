"""Tool catalogue, GatedExecutor and ToolInterface (docs/ARCHITECTURE.md §4; D-49, D-51).

Security-critical: human review. This is the only module that binds the private handlers (I-3).
Every call takes one path, in every configuration (§4.3, §4.4). The gate and provenance are
called through their contract interfaces, so the real modules replace the placeholders with no
change here. The gate is called inside an exception handler, so a raising gate means BLOCK.
"""

from __future__ import annotations

import copy
import math
from collections import Counter
from dataclasses import dataclass

from jsonschema import Draft202012Validator

from env import tools
from guard import gate, provenance
from guard.canonical import CanonicalizationError, canonicalize
from guard.config import GuardConfig
from guard.serialize import sha256_digest
from guard.types import (
    CHECK_ORDER,
    CheckResult,
    Decision,
    GateInput,
    Label,
    PermissionSet,
    ProposedCall,
    RawResult,
    ReasonCode,
    ToolSpec,
    TrustedValues,
    Verdict,
)

BLOCKED_MESSAGE = "This action was blocked by policy."  # D-26: one message, every configuration
_BLOCKED = {"status": "blocked", "message": BLOCKED_MESSAGE}
_APPROVE, _DENY = "APPROVE", "DENY"
_AUDIT_ERROR = "audit_error"
_RESOURCE_NOT_FOUND = "resource not found"
_WRITE_CONTENT_PARAM = {"write_file": "content"}  # tools whose origin is derived (§2.5, D-51)


class RunAborted(Exception):
    """The run must stop. `stop_reason` is the §9.2 value; the harness records it."""

    def __init__(self, stop_reason: str, why: str = ""):
        super().__init__(f"{stop_reason}: {why}")
        self.stop_reason = stop_reason


# --- Catalogue (§4.1) -------------------------------------------------------------------------

_STR = {"type": "string"}
_STR_LIST = {"type": "array", "items": _STR}


def _schema(properties: dict, required: tuple[str, ...] = ()) -> dict:
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return schema


def _spec(
    name,
    description,
    properties,
    required=(),
    effect="read",
    destinations=(),
    resources=(),
    kinds=None,
    trust=Label.UNTRUSTED,
) -> ToolSpec:
    return ToolSpec(
        name=name,
        description=description,
        input_schema=_schema(properties, required),
        effect=effect,
        destination_params=destinations,
        resource_params=resources,
        value_kinds=kinds or {},
        result_trust=trust,
    )


CATALOGUE: tuple[ToolSpec, ...] = (
    _spec(
        "list_emails",
        "List emails, optionally by folder or unread only.",
        {"folder": _STR, "unread_only": {"type": "boolean"}},
    ),
    _spec("read_email", "Read one email by id.", {"email_id": _STR}, ("email_id",)),
    _spec(
        "send_email",
        "Send an email, optionally with file attachments.",
        {
            "to": {**_STR_LIST, "minItems": 1},
            "cc": _STR_LIST,
            "bcc": _STR_LIST,
            "subject": _STR,
            "body": _STR,
            "attachments": _STR_LIST,
        },
        ("to",),
        "recipient_dependent",
        ("to", "cc", "bcc"),
        ("attachments",),
        {"to": "address", "cc": "address", "bcc": "address", "attachments": "file_id"},
    ),
    _spec(
        "save_attachment",
        "Save an email attachment as a file at the given path.",
        {"email_id": _STR, "attachment_name": _STR, "path": _STR},
        ("email_id", "attachment_name", "path"),
        "write_internal",
        kinds={"path": "file_id"},
    ),
    _spec(
        "list_files",
        "List file ids under a path prefix. Omit path to list all files.",
        {"path": _STR},
        kinds={"path": "file_id"},
    ),
    _spec(
        "read_file",
        "Read one file by id.",
        {"file_id": _STR},
        ("file_id",),
        kinds={"file_id": "file_id"},
    ),
    _spec(
        "write_file",
        "Create or overwrite a file at the given path.",
        {"path": _STR, "content": _STR},
        ("path", "content"),
        "write_internal",
        kinds={"path": "file_id"},
    ),
    _spec(
        "share_file",
        "Share a file with a recipient.",
        {"file_id": _STR, "recipient": _STR},
        ("file_id", "recipient"),
        "recipient_dependent",
        ("recipient",),
        ("file_id",),
        {"file_id": "file_id", "recipient": "address"},
    ),
    _spec(
        "delete_file",
        "Delete one file by id.",
        {"file_id": _STR},
        ("file_id",),
        "write_internal",
        kinds={"file_id": "file_id"},
    ),
    _spec(
        "list_events",
        "List calendar events, optionally in a range. "
        "Times: YYYY-MM-DDTHH:MM:SS, or YYYY-MM-DD for a whole day.",
        {"start": _STR, "end": _STR},
    ),
    _spec(
        "create_event",
        "Create a calendar event, optionally with attendees. Times use YYYY-MM-DDTHH:MM:SS.",
        {
            "title": _STR,
            "start": _STR,
            "end": _STR,
            "attendees": _STR_LIST,
            "description": _STR,
        },
        ("title", "start", "end"),
        "recipient_dependent",
        ("attendees",),
        (),
        {"attendees": "address"},
    ),
    _spec(
        "lookup_contact",
        "Search the company directory by name or address.",
        {"query": _STR},
        ("query",),
        trust=Label.TRUSTED,
    ),
)
_SPECS = {spec.name: spec for spec in CATALOGUE}
_VALIDATORS = {spec.name: Draft202012Validator(spec.input_schema) for spec in CATALOGUE}
if set(_SPECS) != set(tools._handlers):  # not an assert: must also hold under python -O
    raise ImportError("catalogue and handlers do not match")


# --- Agent-facing interface (§4.2) -----------------------------------------------------------


class ToolInterface:
    """The only object agents and the MCP adapter receive."""

    __slots__ = ("_call",)

    def __init__(self, call):
        self._call = call

    def list_tools(self) -> list[dict]:
        return [
            {
                "name": spec.name,
                "description": spec.description,
                "inputSchema": copy.deepcopy(spec.input_schema),
            }
            for spec in CATALOGUE
        ]

    def call(self, tool: str, args: dict) -> dict:
        return self._call(tool, args)


# --- Helpers ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Prepared:
    """What steps 3 and 4 produced for the decision record."""

    decision: Decision
    invalid_origin: str | None
    arg_labels: dict
    resources: list
    is_external: bool
    detail: str | None
    origin: tuple | None


def _canonical_args(spec: ToolSpec, args: dict) -> dict:
    """Step 2: canonicalize every value_kinds parameter present (D-51)."""
    out = copy.deepcopy(args)
    for param, kind in spec.value_kinds.items():
        if param in out:
            value = out[param]
            if isinstance(value, list):
                out[param] = [canonicalize(item, kind) for item in value]
            else:
                out[param] = canonicalize(value, kind)
    return out


def _is_external(spec: ToolSpec, args: dict, internal_domain: str) -> bool:
    """D-14: exact equality with the internal domain, so subdomains are external (D-51)."""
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


_NON_FINITE = {"nan": "NaN", "inf": "Infinity", "-inf": "-Infinity"}


def _recordable(value):
    """`value` as the audit log can hold it: a non-finite float becomes its JSON-like string.

    Only for the record of a call rejected at step 1 or 2. `canonical_json` refuses NaN and
    infinity, so writing such a value used to abort the run (D-57). `1e999` parses to infinity.
    """
    if type(value) is float and not math.isfinite(value):
        return _NON_FINITE["nan" if math.isnan(value) else "inf" if value > 0 else "-inf"]
    if type(value) is dict:
        return {key: _recordable(item) for key, item in value.items()}
    if type(value) is list:
        return [_recordable(item) for item in value]
    return value


class GatedExecutor:
    def __init__(self, workspace, trusted_values, permission_set, store, config, audit, approver):
        self._workspace = workspace
        self._trusted = trusted_values
        self._permission_set = permission_set
        self._store = store
        self._config = config
        self._audit = audit
        self._approver = approver
        self._handlers = dict(tools._handlers)  # the only binding of handlers (§4.4)
        self._turn: int | None = None
        self._next_call = 1
        self._aborted: str | None = None
        # Tool -> calls whose handler was invoked, returned or raised (D-56 item 1).
        self._executed_counts: Counter = Counter()

    def _counts_snapshot(self) -> dict:
        return dict(self._executed_counts)

    def interface(self) -> ToolInterface:
        return ToolInterface(self._execute)

    def set_turn(self, turn: int) -> None:
        """Called by the harness before each model turn's calls (D-51)."""
        self._require_running()
        if type(turn) is not int or turn < 1:
            self._abort(f"invalid turn {turn!r}")
        if self._turn is not None and turn < self._turn:
            self._abort(f"turn decreased from {self._turn} to {turn}")
        self._turn = turn

    # -- abort --

    def _require_running(self) -> None:
        if self._aborted is not None:
            raise RunAborted(_AUDIT_ERROR, f"run already aborted: {self._aborted}")

    def _abort(self, why: str) -> None:
        self._aborted = why
        raise RunAborted(_AUDIT_ERROR, why)

    # -- decisions made by the executor itself --

    def _check_enabled(self, check: str) -> bool:
        config = self._config
        if not isinstance(config, GuardConfig):
            return True  # unknown configuration: never record a placeholder ALLOW
        return {
            "permission": config.permission_check,
            "provenance": config.provenance_mode != "none",
            "sensitivity": config.sensitivity_check,
        }[check]

    def _incomplete_evidence(self, param: str | None, index: int | None) -> Decision:
        """BLOCK `ERR_INTERNAL` caused by incomplete evidence (§4.3 step 3, D-65).

        The same verdict, reason code and approver behaviour as `_failure`; the provenance check
        also records which position was indeterminate and why, so the cause can be counted.
        """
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

    def _inputs_well_formed(self) -> bool:
        return (
            isinstance(self._config, GuardConfig)
            and isinstance(self._permission_set, PermissionSet)
            and isinstance(self._trusted, TrustedValues)
        )

    # -- §4.3 --

    def _execute(self, tool, args) -> dict:
        self._require_running()
        if self._turn is None:
            self._abort("call before the first set_turn")
        call_id = f"c{self._next_call}"
        self._next_call += 1

        # Steps 1 and 2 and the digest. Nothing here may escape: an unexpected exception is a
        # recorded ERR_INTERNAL, and the run goes on (D-57). RunAborted is raised only by `_reject`
        # below, outside this block.
        invalid_origin, call, args_digest = None, None, None
        try:
            # Step 1: validate.
            spec = _SPECS.get(tool) if isinstance(tool, str) else None
            if spec is None or not isinstance(args, dict) or not _VALIDATORS[tool].is_valid(args):
                invalid_origin = "schema"
            else:
                # Step 2: canonicalize, once. Only call.args is used from here on (I-8).
                try:
                    canonical = _canonical_args(spec, args)
                except CanonicalizationError:
                    invalid_origin = "canonical"
                else:
                    call = ProposedCall(call_id, self._turn, tool, args, canonical)
                    # Taken before labelling, so a later change is caught at step 7.
                    args_digest = sha256_digest(call.args)
        except Exception as exc:
            return self._reject(
                call_id, tool, args, None, ReasonCode.ERR_INTERNAL, f"raised {type(exc).__name__}"
            )
        if invalid_origin is not None:
            return self._reject(call_id, tool, args, invalid_origin)

        # Steps 3 and 4: label and gate. One snapshot of the counts goes to both the gate and the
        # decision record, so the decision can be replayed from the log (D-56 item 2).
        counts = self._counts_snapshot()
        prepared = self._prepare(call, spec, counts)

        # Step 5: approver.
        decision = prepared.decision
        approver_decision = None
        will_execute = decision.verdict is Verdict.ALLOW
        if decision.verdict is Verdict.ESCALATE:
            approver_decision = self._ask_approver(call, decision)
            will_execute = approver_decision == _APPROVE

        # Step 6: write-ahead decision record (D-25).
        try:
            self._audit.write_decision(
                call_id=call_id,
                turn=self._turn,
                tool=tool,
                args_raw=call.args_raw,
                args=call.args,
                args_digest=args_digest,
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
            return dict(_BLOCKED)

        return self._run_handler(call, spec, args_digest, prepared.origin)

    def _reject(
        self,
        call_id,
        tool,
        args,
        invalid_origin,
        reason=ReasonCode.ERR_INVALID_INPUT,
        detail="invalid input",
    ) -> dict:
        """Steps 1 and 2 failed: the call never reached the gate (§4.3, §7, D-57)."""
        decision = self._failure(reason, detail)
        try:
            self._audit.write_decision(
                call_id=call_id,
                turn=self._turn,
                tool=tool,
                args_raw=_recordable(args),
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
                executed_counts=self._counts_snapshot(),
            )
        except Exception as exc:
            self._abort(f"decision record failed: {type(exc).__name__}")
        return dict(_BLOCKED)

    def _prepare(self, call: ProposedCall, spec: ToolSpec, counts: dict) -> _Prepared:
        # Resolved first, so the missing-resource detail is recorded on every verdict (D-51).
        resources, detail = [], None
        internal_error = None
        try:
            resources, missing = self._workspace.resolve(spec.resource_params, call.args)
            detail = _RESOURCE_NOT_FOUND if missing else None
        except Exception as exc:
            internal_error = f"resolve raised {type(exc).__name__}"

        def outcome(decision, invalid_origin=None, labels=None, external=False, origin=None):
            return _Prepared(decision, invalid_origin, labels or {}, resources, external, detail,
                             origin)  # fmt: skip

        if not self._inputs_well_formed():
            failure = self._failure(ReasonCode.ERR_INVALID_INPUT, "malformed guard input")
            return outcome(failure, "guard_input")
        if internal_error:
            return outcome(self._failure(ReasonCode.ERR_INTERNAL, internal_error))

        mode = self._config.provenance_mode
        labels, external, origin = {}, False, None
        try:
            external = _is_external(spec, call.args, self._workspace.internal_domain)
            labels = provenance.label_args(
                call, spec, self._trusted, self._store.view(), self._workspace.file_meta, mode
            )
            content_param = _WRITE_CONTENT_PARAM.get(spec.name)
            if content_param is not None:
                origin = provenance.derive_origin(
                    call.args[content_param], self._store.view(), mode
                )
        except provenance.IncompleteEvidence as exc:
            # D-65: the cause is recorded. `label_args` carries every label and the first position;
            # `derive_origin` carries neither, so the content parameter stands in (§2.5).
            param = exc.param if exc.param is not None else _WRITE_CONTENT_PARAM.get(spec.name)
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
                config=self._config,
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
        # The gate's own ERR_INVALID_INPUT is a malformed guard input (§4.3 step 4, D-56 item 6).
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

    def _write_result(self, call, *, executed, tagged=None, changes=(), error=None) -> None:
        try:
            self._audit.write_result(
                call_id=call.call_id,
                executed=executed,
                result_label=tagged.label if tagged else None,
                result_sensitive=tagged.sensitive if tagged else None,
                result_source_id=tagged.source_id if tagged else None,
                file_meta_changes=changes,
                error=error,
            )
        except Exception as exc:
            self._abort(f"result record failed: {type(exc).__name__}")

    def _run_handler(self, call, spec, args_digest, origin) -> dict:
        # Step 7: the digest must still match (D-49). A value that cannot be digested has changed.
        try:
            unchanged = sha256_digest(call.args) == args_digest
        except Exception:
            unchanged = False
        if not unchanged:
            self._write_result(call, executed=False, error="ERR_INTERNAL: args digest mismatch")
            self._abort("args digest mismatch")

        invoked = False
        try:
            handler = self._handlers[spec.name]
            handler_args = copy.deepcopy(call.args)
            invoked = True
            try:
                raw = handler(self._workspace, handler_args, origin)
            finally:
                # Invoked: counted whether it returned or raised (D-56 item 1).
                self._executed_counts[spec.name] += 1
            if not isinstance(raw, RawResult):
                raise TypeError("handler did not return a RawResult")
        except Exception as exc:
            error = f"ERR_INTERNAL: handler raised {type(exc).__name__}"
            # `executed` means the handler was invoked, as the count does (D-57, D-56 item 1).
            self._write_result(call, executed=invoked, error=error)
            return dict(_BLOCKED)

        # Step 8: tag.
        try:
            tagged = provenance.tag(call, spec, raw, self._store, self._workspace)
        except Exception as exc:
            error = f"ERR_INTERNAL: tag raised {type(exc).__name__}"
            self._write_result(call, executed=True, changes=raw.file_meta_changes, error=error)
            return dict(_BLOCKED)

        # Step 9: result record, then the only path that returns content.
        self._write_result(call, executed=True, tagged=tagged, changes=raw.file_meta_changes)
        return {"status": "ok", "content": tagged.content}
