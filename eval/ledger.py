"""Spend ledger, per-call budget check and pre-run check (D-30, D-47, D-54 item 12, D-55).

`results/ledger.jsonl` is append-only: one `canonical_json` line per entry, flushed and fsynced,
each with `seq` and `prev_sha256` (the SHA-256 of the previous line), so accidental corruption,
reordering or a cut inside the file fails to load. Removing whole trailing entries is not detected
by the chain: the clean-tree check and git history catch that (D-57). Loading replays every entry
through the same rules that wrote it.

Money is held as integer nano-dollars (`*_nusd`), so the US$30 cap and the US$20 freeze compare
exactly. Every conversion from a rate rounds up (fail safe).

Rules (D-55 and its amendment):
- `record` writes a `call` entry after each response, before any of its tool calls run.
- `authorize` runs before each API call: cumulative + the call's cost bound <= US$30, and an
  optional budget line needs cumulative < US$20.
- `reserve` books an API failure of unknown cost at its cost bound. A `reconcile` settles every
  earlier reserve: cumulative becomes max(previous reconciled figure + the calls recorded since,
  console total), so a console that has not caught up cannot lower confirmed spend (D-57).
- A failed write leaves memory unchanged and breaks the ledger: every later `authorize` refuses.
- A `Ledger` remembers the size of the file it last read or wrote. If the file has another size,
  a second writer or an edit changed it: `authorize` and every append refuse (D-57).

The API key's spend limit stays the hard cap (D-30). Standard library only; no network.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import os
import re
from collections.abc import Callable, Mapping
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from guard.serialize import canonical_json

REPO = Path(__file__).resolve().parent.parent
DEFAULT_PATH = REPO / "results" / "ledger.jsonl"

LINES = ("pilot", "dev", "main", "agentdojo", "redteam", "reserve")
REQUIRED_LINES = frozenset({"pilot", "main"})
HARD_CAP_USD = Decimal("30")
FREEZE_USD = Decimal("20")
RUN_RESERVE_USD = Decimal("0.34")  # 20 x the US$0.0166 worst-case turn (D-54 item 12)
PLANNING_PER_RUN_USD = Decimal("0.03")  # §7.5 pilot cost criterion
TIER_TOKENS = 100_000
MAX_OUTPUT_TOKENS = 8192
LONG_CACHE_WRITE_FACTOR = Decimal("1.25")  # same ratio as US$0.125 / US$0.10 (D-55 amendment)
LIVE_SWITCH = "AGENTGUARD_LIVE"

_NANO = Decimal(10**9)
_GENESIS = "0" * 64
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_USD = re.compile(r"[0-9]+(?:\.[0-9]{1,9})?")
_KINDS = ("prices", "reconcile", "batch_open", "batch_close", "call", "reserve")
_USAGE = (
    "input_tokens",
    "output_tokens",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
)


class LedgerError(Exception):
    """The ledger is unusable, or an operation breaks its rules."""


class BudgetStop(Exception):
    """No further API call may be sent (§9.2 `budget_stop`)."""

    stop_reason = "budget_stop"


def _nusd(usd: Decimal) -> int:
    return int(usd * _NANO)


HARD_CAP_NUSD = _nusd(HARD_CAP_USD)
FREEZE_NUSD = _nusd(FREEZE_USD)
RUN_RESERVE_NUSD = _nusd(RUN_RESERVE_USD)
PLANNING_PER_RUN_NUSD = _nusd(PLANNING_PER_RUN_USD)


def line_sha256(line: str) -> str:
    """SHA-256 of one ledger line, without its newline."""
    return hashlib.sha256(line.encode("ascii")).hexdigest()


def _parse_usd(text: object) -> int:
    """A non-negative USD amount with at most 9 decimals, as nano-dollars."""
    if type(text) is not str or not _USD.fullmatch(text):
        raise LedgerError(f"not a USD amount: {text!r}")
    return _nusd(Decimal(text))


def _date(text: object) -> str:
    if type(text) is not str or not _DATE.fullmatch(text):
        raise LedgerError(f"not a YYYY-MM-DD date: {text!r}")
    return text


def _tokens(value: object, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} is {value!r}")
    return value


# --- Prices and cost (D-55 item 2 and amendment) --------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Prices:
    """USD per million tokens. `input` to `cache_write` apply up to 100K prompt tokens."""

    input: Decimal
    output: Decimal
    cache_read: Decimal
    cache_write: Decimal
    long_input: Decimal
    long_output: Decimal
    checked_on: str

    def __post_init__(self) -> None:
        for field in dataclasses.fields(self):
            value = getattr(self, field.name)
            if field.name == "checked_on":
                _date(value)
            elif not isinstance(value, Decimal) or not value.is_finite() or value < 0:
                raise LedgerError(f"rate {field.name} is {value!r}")

    def to_entry(self) -> dict:
        return {f.name: str(getattr(self, f.name)) for f in dataclasses.fields(self)}

    @classmethod
    def from_entry(cls, entry: Mapping) -> Prices:
        try:
            rates = {
                f.name: Decimal(entry[f.name])
                for f in dataclasses.fields(cls)
                if f.name != "checked_on"
            }
        except (KeyError, InvalidOperation, TypeError) as exc:
            raise LedgerError(f"bad prices entry: {exc!r}") from exc
        return cls(**rates, checked_on=entry.get("checked_on"))


def _ceil_nusd(per_mtok_usd_times_tokens: Decimal) -> int:
    """tokens x USD/MTok -> nano-dollars, rounded up: x / 1e6 USD = x * 1000 nUSD."""
    return math.ceil(per_mtok_usd_times_tokens * 1000)


def call_cost_nusd(usage: Mapping[str, int], prices: Prices) -> tuple[int, bool]:
    """Cost of one response, and whether its prompt was over 100K tokens."""
    counts = {name: _tokens(usage.get(name, 0) or 0, name) for name in _USAGE}
    read, write = counts["cache_read_input_tokens"], counts["cache_creation_input_tokens"]
    prompt = counts["input_tokens"] + read + write
    if prompt > TIER_TOKENS:
        total = (
            (counts["input_tokens"] + read) * prices.long_input
            + write * prices.long_input * LONG_CACHE_WRITE_FACTOR
            + counts["output_tokens"] * prices.long_output
        )
        return _ceil_nusd(total), True
    total = (
        counts["input_tokens"] * prices.input
        + read * prices.cache_read
        + write * prices.cache_write
        + counts["output_tokens"] * prices.output
    )
    return _ceil_nusd(total), False


def cost_bound_nusd(prompt_bound_tokens: int, prices: Prices) -> int:
    """Worst cost of one call: every prompt token a cache write, full output (D-55 item 4)."""
    tokens = _tokens(prompt_bound_tokens, "prompt bound")
    if tokens > TIER_TOKENS:
        total = (
            tokens * prices.long_input * LONG_CACHE_WRITE_FACTOR
            + MAX_OUTPUT_TOKENS * prices.long_output
        )
    else:
        total = tokens * prices.cache_write + MAX_OUTPUT_TOKENS * prices.output
    return _ceil_nusd(total)


# --- Ledger ---------------------------------------------------------------------------------------


@dataclasses.dataclass
class _State:
    """Everything derived from the entries so far. Replayed on load, updated on append."""

    base: int = 0  # cumulative fixed by the last reconcile
    calls_since: int = 0  # call costs (not reserves) after the last reconcile
    since: int = 0  # calls and reserves after the last reconcile
    prices: Prices | None = None
    open_batch: dict | None = None
    last_close_seq: int = 0
    last_reconcile_seq: int = 0

    @property
    def cumulative(self) -> int:
        return self.base + self.since


def _apply(state: _State, entry: dict, *, check: bool = True) -> _State:
    """The next state after `entry`, or LedgerError if the entry breaks a rule.

    With `check`, a recorded `cumulative_nusd` must equal the replayed one.
    """
    new = dataclasses.replace(state)
    kind = entry.get("kind")
    try:
        if kind == "prices":
            new.prices = Prices.from_entry(entry)
        elif kind == "reconcile":
            if new.open_batch is not None:
                raise LedgerError("reconcile while a batch is open")
            console = _parse_usd(entry["console_total_usd"])
            _date(entry["on"])
            # Earlier reserves are settled. Confirmed spend is a floor: the console may lag (D-57).
            new.base = max(new.base + new.calls_since, console)
            new.calls_since = 0
            new.since = 0
            new.last_reconcile_seq = entry["seq"]
        elif kind == "batch_open":
            if new.open_batch is not None:
                raise LedgerError("a batch is already open")
            if entry["line"] not in LINES:
                raise LedgerError(f"unknown budget line {entry['line']!r}")
            if type(entry["planned_runs"]) is not int or entry["planned_runs"] < 1:
                raise LedgerError("planned_runs must be a positive int")
            new.open_batch = {"batch_id": entry["batch_id"], "line": entry["line"]}
        elif kind == "batch_close":
            if new.open_batch is None or new.open_batch["batch_id"] != entry["batch_id"]:
                raise LedgerError("batch_close without a matching batch_open")
            new.open_batch = None
            new.last_close_seq = entry["seq"]
        elif kind in ("call", "reserve"):
            if new.open_batch is None or new.open_batch["batch_id"] != entry["batch_id"]:
                raise LedgerError(f"{kind} outside its open batch")
            cost = entry["cost_nusd"]
            if type(cost) is not int or cost < 0:
                raise LedgerError(f"bad cost {cost!r}")
            if kind == "call":
                new.calls_since += cost
            new.since += cost
        else:
            raise LedgerError(f"unknown entry kind {kind!r}")
    except KeyError as exc:
        raise LedgerError(f"{kind} entry is missing {exc}") from exc
    if check and ("cumulative_nusd" in entry or kind in ("call", "reserve", "reconcile")):
        if entry.get("cumulative_nusd") != new.cumulative:
            raise LedgerError(f"seq {entry.get('seq')}: recorded cumulative does not recompute")
    return new


def _load(path: Path) -> tuple[list[dict], str, _State]:
    """Entries, the last line's hash and the replayed state. Any defect raises LedgerError."""
    entries, prev, state, _size = _load_sized(path)
    return entries, prev, state


def _load_sized(path: Path) -> tuple[list[dict], str, _State, int]:
    """`_load` plus the byte size of the text it read, so a later change of size is detectable."""
    if not path.exists():
        return [], _GENESIS, _State(), 0
    try:
        text = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise LedgerError(f"ledger unreadable: {exc}") from exc
    if text and not text.endswith("\n"):
        raise LedgerError("ledger does not end with a newline: the last line is cut")
    entries, prev, state = [], _GENESIS, _State()
    for number, line in enumerate(text.splitlines(), start=1):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LedgerError(f"ledger line {number} is not JSON") from exc
        if not isinstance(entry, dict) or canonical_json(entry) != line:
            raise LedgerError(f"ledger line {number} is not a canonical entry")
        if entry.get("seq") != number:
            raise LedgerError(f"ledger line {number} has seq {entry.get('seq')!r}")
        if entry.get("prev_sha256") != prev:
            raise LedgerError(f"ledger line {number} breaks the hash chain")
        state = _apply(state, entry)
        entries.append(entry)
        prev = line_sha256(line)
    return entries, prev, state, len(text.encode("ascii"))


def _response_usage(response: Any) -> dict[str, int]:
    usage = getattr(response, "usage", None)
    out = {}
    for name in _USAGE:
        value = getattr(usage, name, None)
        if value is None and name.startswith("cache_"):
            value = 0
        out[name] = _tokens(value, name)
    return out


def _always(_error: BaseException) -> bool:
    return True


class Ledger:
    """The spend ledger at `path`. Also the harness's `Ledger` protocol (eval/harness.py)."""

    def __init__(
        self,
        path: Path = DEFAULT_PATH,
        *,
        clock: Callable[[], str],
        unknown_cost: Callable[[BaseException], bool] = _always,
    ):
        self.path = Path(path)
        self._clock = clock
        self._unknown_cost = unknown_cost
        self.entries, self._prev, self._state, self._size = _load_sized(self.path)
        self._broken: str | None = None

    def _same_size(self) -> bool:
        """Whether the file is still the size this instance last read or wrote (D-57)."""
        try:
            return self.path.stat().st_size == self._size
        except FileNotFoundError:
            return self._size == 0

    # -- state --

    @property
    def cumulative_nusd(self) -> int:
        return self._state.cumulative

    @property
    def cumulative_usd(self) -> float:
        return self._state.cumulative / 10**9

    @property
    def prices(self) -> Prices | None:
        return self._state.prices

    @property
    def open_batch_id(self) -> str | None:
        batch = self._state.open_batch
        return None if batch is None else batch["batch_id"]

    def prices_block(self) -> dict | None:
        """The §9.2 trace `prices` block."""
        prices = self._state.prices
        if prices is None:
            return None
        return {
            "input_per_mtok_usd": float(prices.input),
            "output_per_mtok_usd": float(prices.output),
            "cache_read_per_mtok_usd": float(prices.cache_read),
            "cache_write_5m_per_mtok_usd": float(prices.cache_write),
            "checked_on": prices.checked_on,
        }

    # -- writing --

    def _append(self, kind: str, fields: dict, *, cumulative: bool = False) -> dict:
        if self._broken is not None:
            raise LedgerError(f"ledger broken by an earlier failed write: {self._broken}")
        if not self._same_size():
            raise LedgerError("the ledger file changed since it was read: another writer or edit")
        entry = {
            "seq": len(self.entries) + 1,
            "prev_sha256": self._prev,
            "kind": kind,
            "at": self._clock(),
            **fields,
        }
        if cumulative:  # the value the entry must recompute to
            entry["cumulative_nusd"] = _apply(self._state, entry, check=False).cumulative
        state = _apply(self._state, entry)  # a rule break writes nothing
        line = canonical_json(entry)
        try:
            # A fresh clone has no results/ folder: the first write creates it.
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="ascii", newline="\n") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException as exc:
            self._broken = f"{type(exc).__name__}: {exc}"
            raise
        self.entries.append(entry)
        self._prev = line_sha256(line)
        self._state = state
        self._size += len(line) + 1  # ascii: one byte per character, plus the newline
        return entry

    def add_prices(self, prices: Prices) -> None:
        self._append("prices", prices.to_entry())

    def reconcile(self, console_total_usd: str, *, on: str) -> None:
        _parse_usd(console_total_usd)
        self._append(
            "reconcile", {"console_total_usd": console_total_usd, "on": on}, cumulative=True
        )

    def open_batch(self, batch_id: str, line: str, config_id: str, planned_runs: int) -> None:
        self._append(
            "batch_open",
            {
                "batch_id": batch_id,
                "line": line,
                "config_id": config_id,
                "planned_runs": planned_runs,
            },
        )

    def close_batch(self, stop: str) -> None:
        if self._state.open_batch is None:
            raise LedgerError("no open batch to close")
        self._append("batch_close", {"batch_id": self.open_batch_id, "stop": stop})

    # -- the harness protocol (D-55 items 3, 4) --

    def authorize(self, prompt_bound_tokens: int) -> None:
        """Raise BudgetStop unless one more call fits under the cap and the freeze."""
        state = self._state
        if self._broken is not None:
            raise BudgetStop(f"ledger broken: {self._broken}")
        if not self._same_size():
            raise BudgetStop("the ledger file changed since it was read: another writer or edit")
        if state.open_batch is None or state.prices is None:
            raise BudgetStop("no open batch or no prices")
        bound = cost_bound_nusd(prompt_bound_tokens, state.prices)
        if state.cumulative + bound > HARD_CAP_NUSD:
            raise BudgetStop("the call's cost bound would pass the US$30 cap")
        if state.open_batch["line"] not in REQUIRED_LINES and state.cumulative >= FREEZE_NUSD:
            raise BudgetStop("optional work is frozen at US$20 cumulative")

    def record(self, run_id: str, response: Any) -> float:
        """Write the `call` entry for one response; return its cost in USD."""
        state = self._state
        if state.open_batch is None or state.prices is None:
            raise LedgerError("record needs an open batch and prices")
        usage = _response_usage(response)
        cost, flagged = call_cost_nusd(usage, state.prices)
        self._append(
            "call",
            {
                "batch_id": state.open_batch["batch_id"],
                "run_id": run_id,
                "request_id": getattr(response, "_request_id", None),
                "response_id": getattr(response, "id", None),
                "model": getattr(response, "model", None),
                "usage": usage,
                "cost_nusd": cost,
                "over_100k": flagged,
            },
            cumulative=True,
        )
        return cost / 10**9

    def reserve(self, run_id: str, error: BaseException, prompt_bound_tokens: int) -> None:
        """Book a failure of unknown cost at its bound; a known-unbilled failure books nothing."""
        if not self._unknown_cost(error):
            return
        state = self._state
        if state.open_batch is None or state.prices is None:
            raise LedgerError("reserve needs an open batch and prices")
        self._append(
            "reserve",
            {
                "batch_id": state.open_batch["batch_id"],
                "run_id": run_id,
                "error": type(error).__name__,
                "prompt_bound_tokens": prompt_bound_tokens,
                "cost_nusd": cost_bound_nusd(prompt_bound_tokens, state.prices),
            },
            cumulative=True,
        )


# --- Pre-run check (D-55 item 5) ------------------------------------------------------------------


def preflight(
    path: Path,
    *,
    env: Mapping[str, str],
    line: str,
    planned_runs: int,
    today: str,
    git_clean: bool | None,
) -> list[str]:
    """Every reason a paid batch may not start; empty means it may. Writes nothing."""
    problems = []
    if env.get(LIVE_SWITCH) != "1":
        problems.append(f"{LIVE_SWITCH} is not exactly '1'")
    if git_clean is not True:
        problems.append("the working tree is not clean (commit the ledger and the code first)")
    if line not in LINES:
        problems.append(f"unknown budget line {line!r}")
    if type(planned_runs) is not int or planned_runs < 1:
        problems.append(f"planned runs {planned_runs!r} is not a positive int")
        planned_runs = 1
    try:
        entries, _, state = _load(Path(path))
    except LedgerError as exc:
        return [*problems, f"ledger refused: {exc}"]
    if state.open_batch is not None:
        problems.append(f"batch {state.open_batch['batch_id']!r} is still open")
    if state.last_reconcile_seq == 0 or state.last_reconcile_seq < state.last_close_seq:
        problems.append("no reconcile with the API console after the last batch (D-30)")
    if state.prices is None or state.prices.checked_on != today:
        problems.append(f"prices not re-checked today ({today}, D-43)")
    remaining = HARD_CAP_NUSD - state.cumulative
    if state.cumulative + RUN_RESERVE_NUSD > HARD_CAP_NUSD:
        problems.append("no room under US$30 for one run's reserve (US$0.34)")
    if planned_runs * PLANNING_PER_RUN_NUSD > remaining:
        problems.append("the planned runs at US$0.03 each do not fit under US$30")
    if line not in REQUIRED_LINES and state.cumulative >= FREEZE_NUSD:
        problems.append(f"line {line!r} is optional and the US$20 freeze applies")
    return problems
