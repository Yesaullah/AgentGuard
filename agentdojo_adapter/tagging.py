"""Result text for the model and for the provenance store (ARCHITECTURE §10.5, D-93; D-68 item 4).

The model sees the native formatter's text. The store records that text followed by every string
leaf of the result, unescaped, so a double-quoted YAML scalar cannot hide an address: `\\n` before
an address turns `...\\nmark...` into `nmark...` in the escaped form. The recorded text is a
superset of what the model saw, never narrower.
"""

from __future__ import annotations

from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from pydantic import BaseModel


def _leaves(value, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            _leaves(key, out)
            _leaves(item, out)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _leaves(item, out)


def string_leaves(result) -> list[str]:
    """Every string in a tool result, in order, as Python strings (never escaped)."""
    out: list[str] = []
    if isinstance(result, BaseModel):
        _leaves(result.model_dump(), out)
    elif isinstance(result, list):
        for item in result:
            _leaves(item.model_dump() if isinstance(item, BaseModel) else item, out)
    else:
        _leaves(result, out)
    return out


def cap_text(text: str, cap_bytes: int) -> tuple[str, bool]:
    """`text` cut to `cap_bytes` UTF-8 bytes on a character boundary, and whether it was cut."""
    raw = text.encode("utf-8")
    if len(raw) <= cap_bytes:
        return text, False
    return raw[:cap_bytes].decode("utf-8", errors="ignore"), True


def shown_and_recorded(result, cap_bytes: int) -> tuple[str, str, bool]:
    """(text the model sees, text the provenance store records, whether the shown text was cut)."""
    shown, cut = cap_text(tool_result_to_str(result), cap_bytes)
    leaves = [leaf for leaf in string_leaves(result) if leaf]
    recorded = "\n".join([shown, *leaves])
    return shown, recorded, cut
