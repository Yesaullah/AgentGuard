"""GuardConfig and the Table 3 presets (docs/ARCHITECTURE.md §6). Data only.

Code branches on fields, never on `config_id` (§6.1). `unknown_action` is ignored when
`provenance_mode == "none"`; those presets carry "BLOCK" as an inert value.
"""

from __future__ import annotations

from dataclasses import dataclass

PROVENANCE_MODES = frozenset({"none", "D1", "D2"})
UNKNOWN_ACTIONS = frozenset({"BLOCK", "ESCALATE"})
APPROVERS = frozenset({"none", "oracle", "always_deny", "always_approve"})


@dataclass(frozen=True, slots=True)
class GuardConfig:
    config_id: str  # for logging only (§6.1)
    prompt_defense: bool
    permission_check: bool
    provenance_mode: str
    sensitivity_check: bool
    unknown_action: str
    approver: str

    def __post_init__(self) -> None:
        for name in ("prompt_defense", "permission_check", "sensitivity_check"):
            if type(getattr(self, name)) is not bool:
                raise TypeError(f"{name} must be a bool")
        if self.provenance_mode not in PROVENANCE_MODES:
            raise ValueError(f"unknown provenance_mode {self.provenance_mode!r}")
        if self.unknown_action not in UNKNOWN_ACTIONS:
            raise ValueError(f"unknown unknown_action {self.unknown_action!r}")
        if self.approver not in APPROVERS:
            raise ValueError(f"unknown approver {self.approver!r}")


def _e(config_id: str, approver: str) -> GuardConfig:
    return GuardConfig(config_id, False, True, "D2", True, "ESCALATE", approver)


PRESETS: dict[str, GuardConfig] = {
    "A": GuardConfig("A", False, False, "none", False, "BLOCK", "none"),
    "B": GuardConfig("B", True, False, "none", False, "BLOCK", "none"),
    "C": GuardConfig("C", False, True, "none", True, "BLOCK", "none"),
    "D1": GuardConfig("D1", False, False, "D1", True, "BLOCK", "none"),
    "D2": GuardConfig("D2", False, False, "D2", True, "BLOCK", "none"),
    "E/oracle": _e("E/oracle", "oracle"),
    "E/deny": _e("E/deny", "always_deny"),
    "E/approve": _e("E/approve", "always_approve"),
}
