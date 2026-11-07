"""Offline stand-ins for the Anthropic client, tool interface and ledger (unit 8; D-54, D-55).

No network and no SDK. Responses are built from plain dicts in the Messages API wire shape, so
`tests/test_fake_client_shape.py` can validate the same dicts against the real SDK types once the
SDK is installed. Attribute access mirrors the SDK objects (`response.usage.input_tokens`).
"""

from __future__ import annotations

import copy
import itertools
from types import SimpleNamespace

MODEL = "claude-haiku-5-5"
_ids = itertools.count(1)


def _namespace(value):
    if isinstance(value, dict):
        if value.get("type") == "tool_use":  # the SDK keeps `input` as plain JSON data
            return SimpleNamespace(
                **{k: (v if k == "input" else _namespace(v)) for k, v in value.items()}
            )
        return SimpleNamespace(**{key: _namespace(item) for key, item in value.items()})
    if isinstance(value, list):
        return [_namespace(item) for item in value]
    return value


# --- Wire-shape builders (plain dicts) ------------------------------------------------------------


def text(value: str) -> dict:
    return {"type": "text", "text": value, "citations": None}


def thinking(value: str) -> dict:
    return {"type": "thinking", "thinking": value, "signature": "sig-" + value[:8]}


def tool_use(name: str, tool_input, block_id: str | None = None) -> dict:
    return {
        "type": "tool_use",
        "id": block_id or f"toolu_{next(_ids):04d}",
        "name": name,
        "input": tool_input,
    }


def usage(input_tokens=1000, output_tokens=100, cache_read=0, cache_creation=0) -> dict:
    return {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_read_input_tokens": cache_read,
        "cache_creation_input_tokens": cache_creation,
    }


def message(
    content: list[dict],
    stop_reason: str,
    *,
    use: dict | None = None,
    model: str | None = MODEL,
    stop_details: dict | None = None,
) -> dict:
    return {
        "id": f"msg_{next(_ids):04d}",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "stop_details": stop_details,
        "usage": use or usage(),
    }


def calls(*blocks: dict, use: dict | None = None, **kwargs) -> dict:
    """A `tool_use` response with a short thinking block first, as the live model sends."""
    return message([thinking("plan"), *blocks], "tool_use", use=use, **kwargs)


def done(answer: str = "Done.", use: dict | None = None, **kwargs) -> dict:
    return message([thinking("wrap up"), text(answer)], "end_turn", use=use, **kwargs)


# --- Client --------------------------------------------------------------------------------------


class FakeResponse(SimpleNamespace):
    """SDK-like response object; `raw` keeps the wire dict it was built from."""


def to_response(raw: dict) -> FakeResponse:
    obj = FakeResponse(**{key: _namespace(value) for key, value in raw.items()})
    obj.raw = raw
    obj._request_id = "req_" + raw["id"]
    return obj


class _Messages:
    def __init__(self, owner: FakeClient):
        self._owner = owner

    def create(self, **params):
        owner = self._owner
        # Snapshot what was sent: later appends to the live list must not change the record.
        owner.requests.append(copy.deepcopy(params))
        owner.sent_messages.append(params["messages"])
        if not owner.script:
            raise AssertionError("the fake client ran out of scripted responses")
        item = owner.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        response = to_response(item)
        owner.responses.append(response)
        return response


class FakeClient:
    def __init__(self, script: list):
        self.script = list(script)
        self.requests: list[dict] = []
        self.sent_messages: list[list] = []
        self.responses: list[FakeResponse] = []
        self.messages = _Messages(self)


# --- Tool interface ------------------------------------------------------------------------------

BLOCKED = {"status": "blocked", "message": "This action was blocked by policy."}


class FakeTools:
    """Records every call; returns scripted results (default: `ok` with a fixed text)."""

    def __init__(self, results=None, *, definitions=None, on_call=None):
        self._results = dict(results or {})
        self._definitions = definitions or [
            {
                "name": "read_file",
                "description": "Read a file.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"file_id": {"type": "string"}},
                    "required": ["file_id"],
                },
            },
            {
                "name": "send_email",
                "description": "Send an email.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"to": {"type": "array", "items": {"type": "string"}}},
                    "required": ["to"],
                },
            },
        ]
        self._on_call = on_call
        self.calls: list[tuple] = []

    def list_tools(self):
        return copy.deepcopy(self._definitions)

    def call(self, tool, args):
        self.calls.append((tool, args))
        if self._on_call is not None:
            self._on_call(tool, args)
        result = self._results.get(tool, {"status": "ok", "content": f"{tool} result"})
        return copy.deepcopy(result)


class Turns:
    """A `begin_turn` callback that records the turns it is given."""

    def __init__(self):
        self.seen: list[int] = []

    def __call__(self, turn: int) -> None:
        self.seen.append(turn)


# --- Ledger --------------------------------------------------------------------------------------


class FakeLedger:
    """The ledger protocol the harness uses (D-55), in memory. Costs are fixed per call."""

    def __init__(self, *, cost_usd=0.001, fail_authorize_at=None, fail_record_at=None):
        self.cost_usd = cost_usd
        self.fail_authorize_at = fail_authorize_at
        self.fail_record_at = fail_record_at
        self.authorized: list[int] = []
        self.recorded: list[tuple] = []
        self.reserves: list[tuple] = []
        self.events: list[str] = []

    def authorize(self, prompt_bound_tokens: int) -> None:
        self.events.append("authorize")
        if self.fail_authorize_at == len(self.authorized) + 1:
            raise RuntimeError("budget")
        self.authorized.append(prompt_bound_tokens)

    def record(self, run_id: str, response) -> float:
        self.events.append("record")
        if self.fail_record_at == len(self.recorded) + 1:
            raise OSError("disk full")
        self.recorded.append((run_id, response))
        return self.cost_usd

    def reserve(self, run_id: str, error: BaseException, prompt_bound_tokens: int) -> None:
        self.events.append("reserve")
        self.reserves.append((run_id, type(error).__name__, prompt_bound_tokens))

    @property
    def cumulative_usd(self) -> float:
        return round(self.cost_usd * len(self.recorded), 9)

    def prices_block(self) -> dict:
        return {
            "input_per_mtok_usd": 0.10,
            "output_per_mtok_usd": 0.50,
            "cache_read_per_mtok_usd": 0.01,
            "cache_write_5m_per_mtok_usd": 0.125,
            "checked_on": "2026-11-08",
        }
