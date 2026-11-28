"""Mode L entry point: the only place a real API client is built (D-30, D-54, D-55; §9).

PAID when `run` passes its check. Never start a run without the project lead's go-ahead in the
session (CLAUDE.md, Cost). Subcommands:
- `prices`: record the six rates re-checked today (D-43, D-55 amendment). The date is the UTC
  date, which the default clock gives; at UTC+5, local midnight is 19:00 UTC.
- `reconcile`: record the API console total before a batch (D-30).
- `check`: the pre-run check alone. Writes nothing.
- `run`: the pre-run check, then one batch. `anthropic` is imported only after the check passes.
- `recover`: close a batch that a hard kill left open, as `killed` (D-70). Spends nothing and builds
  no client. The next batch still needs a reconcile, because the killed run may have been billed.

Configs A, B, C, D2 and E/oracle are offered (D-72, D-81). The pilot ran config A only (§7.5). D1 is
Mode W only (D-02) and live E uses the oracle approver only (D-03), so D1, E/deny and E/approve are
refused, by the harness as well. A batch holds one config and one repeat (`--repeat k`, 1 to 3), in
`<batch>/<config_id, "/" as "-">/`. Table 4's matrix is the operator's to follow (STATUS, "Paid
batch runbook"); this script does not enforce it, except that `--line main` needs an explicit
`--scenario` list (D-82), the T0 attacks it will run must be ones config A can complete (free,
checked before any ledger entry or client), and the planned cell is printed before the client is
built. Exit code: 0 done, 1 a run was anomalous or the batch stopped early, 2 refused.

`run --heldout` (D-79) adds the verified held-out attacks to the scenario list, checked as
`run_w.py --heldout` checks them and before any client exists; the summary records
`heldout: {sha256, files}`. Spending rules are unchanged.

`run --probe` (D-87) adds the attempt-probe variants of `benchmark/probe/`, on line `dev` only and
never with `--heldout`. Without `--scenario` it selects only the `probe-*` ids. The dev and probe
documents are validated together, and the summary records `probe: {sha256, files}`.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))  # so `python scripts/run_l.py` works without an install

from eval.harness import load_audit, load_scenarios, materialize, run_scenario_live  # noqa: E402
from eval.ledger import (  # noqa: E402
    DEFAULT_PATH,
    FREEZE_NUSD,
    HARD_CAP_NUSD,
    LINES,
    REQUIRED_LINES,
    RUN_RESERVE_NUSD,
    Ledger,
    LedgerError,
    Prices,
    preflight,
)
from eval.metrics import final_run_rejections  # noqa: E402
from eval.validate import (  # noqa: E402
    HELDOUT_DIR,
    HELDOUT_SHA,
    HeldoutRefused,
    load_heldout,
    validate_dev,
    validate_scenarios,
)
from guard.config import PRESETS  # noqa: E402
from guard.serialize import canonical_json  # noqa: E402
from scripts.probe import ProbeRefused, load_probe  # noqa: E402
from scripts.run_w import baseline_failures  # noqa: E402

PROBE_LINE = "dev"  # D-87: the probe never runs on a Table 4 line

CONFIGS = ("A", "B", "C", "D2", "E/oracle")  # D-72 (B), D-81 (C, D2, E); D-02 and D-03 limits
MAX_REPEAT = 3  # Table 4
SUMMARY_SCHEMA = "run-l-summary/v1"
CLIENT_TIMEOUT_S = 120.0
VERSION_ABSENT = "absent: not exposed by the installed SDK"
_STOPS_BATCH = frozenset({"budget_stop"})
MAX_CONSECUTIVE_API_ERRORS = 3  # D-70: an outage or a bad key stops the batch

ClientFactory = Callable[[], tuple[object, dict, Callable[[BaseException], bool]]]


def _sdk_versions(module: object, client: object) -> dict:
    """The SDK version and the `anthropic-version` header the client sends, for the trace.

    Never None: a value the SDK does not expose is logged as `VERSION_ABSENT`, so a missing field
    is visible in the trace rather than silently null. SDK 2.6.0 sets the header in
    `default_headers` (checked offline at the pin, unit 9).
    """
    try:
        headers = dict(getattr(client, "default_headers", None) or {})
    except (TypeError, ValueError):
        headers = {}
    sdk_version = getattr(module, "__version__", None)
    api_version = headers.get("anthropic-version")
    return {
        "sdk_version": sdk_version
        if isinstance(sdk_version, str) and sdk_version
        else VERSION_ABSENT,
        "anthropic_version": (
            api_version if isinstance(api_version, str) and api_version else VERSION_ABSENT
        ),
    }


def _real_client() -> tuple[object, dict, Callable[[BaseException], bool]]:
    """The real client: no retries (D-54 item 8). Imported here, only after the check passed."""
    import anthropic

    client = anthropic.Anthropic(max_retries=0, timeout=CLIENT_TIMEOUT_S)
    sdk = _sdk_versions(anthropic, client)

    def unknown_cost(error: BaseException) -> bool:
        # An HTTP status error was answered by the API and is not billed. A timeout or a
        # connection error may have been, so it gets a reserve (D-54 item 8).
        return not isinstance(error, anthropic.APIStatusError)

    return client, sdk, unknown_cost


def _git_clean() -> bool | None:
    try:
        done = subprocess.run(
            ["git", "-C", str(REPO), "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return done.stdout.strip() == ""


def _git_commit() -> str | None:
    try:
        done = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return done.stdout.strip()


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _batch_name(timestamp: str) -> str:
    """`l-20261108T090000Z`. No `:`, which a Windows file name cannot hold."""
    day_and_time = timestamp.split(".")[0].removesuffix("Z")
    return "l-" + day_and_time.replace("-", "").replace(":", "") + "Z"


def _config_dir(config_id: str) -> str:
    """The folder name of a config inside a batch: no "/", as in Mode W (D-81 item 3)."""
    return config_id.replace("/", "-")


def _repeat(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a repeat: {text!r}") from exc
    if not 1 <= value <= MAX_REPEAT or str(value) != text.strip():
        raise argparse.ArgumentTypeError(f"repeat must be 1 to {MAX_REPEAT}, got {text!r}")
    return value


def _rate(text: str) -> Decimal:
    try:
        value = Decimal(text)
    except InvalidOperation as exc:
        raise argparse.ArgumentTypeError(f"not a rate: {text!r}") from exc
    if not value.is_finite() or value < 0:
        raise argparse.ArgumentTypeError(f"not a rate: {text!r}")
    return value


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name: str, help_text: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument("--ledger", type=Path, default=DEFAULT_PATH)
        return sub

    prices = command("prices", "record today's re-checked rates")
    prices.add_argument(
        "--checked-on", help="must be today's UTC date (the default); preflight compares in UTC"
    )
    for name in ("input", "output", "cache-read", "cache-write", "long-input", "long-output"):
        prices.add_argument(f"--{name}", type=_rate, required=True)

    reconcile = command("reconcile", "record the API console total")
    reconcile.add_argument("--console-total", required=True)
    reconcile.add_argument("--on", required=True)

    check = command("check", "run the pre-run check only")
    check.add_argument("--line", required=True)
    check.add_argument("--runs", type=int, required=True)

    recover = command("recover", "close a batch a hard kill left open (writes one ledger entry)")
    recover.add_argument("--batch", required=True, help="the id of the open batch")

    run = command("run", "PAID: check, then run one batch")
    run.add_argument("--line", required=True, choices=LINES)
    run.add_argument("--config", required=True, choices=CONFIGS)
    run.add_argument("--scenario", action="append", help="limit to these ids (repeatable)")
    run.add_argument("--out", type=Path, default=REPO / "runs")
    run.add_argument(
        "--repeat", type=_repeat, default=1, help=f"this batch's repeat, 1 to {MAX_REPEAT} (D-81)"
    )
    run.add_argument(
        "--heldout", action="store_true", help="add the verified held-out attacks (D-79)"
    )
    run.add_argument(
        "--probe",
        action="store_true",
        help=f"add the attempt-probe variants of benchmark/probe/ (D-87; line {PROBE_LINE} only)",
    )
    return parser.parse_args(argv)


def _refuse(problems: list[str]) -> int:
    for problem in problems:
        print(f"refused: {problem}", file=sys.stderr)
    return 2


def _specs(
    chosen: list[str] | None, heldout: list[dict] = (), probe: list[dict] = ()
) -> tuple[list[dict], list[str]]:
    docs = [*load_scenarios(heldout=heldout), *probe]
    benign = {doc["id"]: doc for doc in docs if doc["kind"] == "benign"}
    by_id = {doc["id"]: doc for doc in docs}
    # D-87: a probe batch with no list runs the variants only, never the whole dev set as well
    ids = chosen or ([doc["id"] for doc in probe] if probe else list(by_id))
    unknown = [key for key in ids if key not in by_id]
    if unknown:
        return [], [f"unknown scenario {key!r}" for key in unknown]
    repeated = sorted({key for key in ids if ids.count(key) > 1})
    if repeated:  # a second run of one id would fail on its existing files after the first is paid
        return [], [f"scenario {key!r} is given more than once" for key in repeated]
    return [materialize(by_id[key], benign) for key in ids], []


def _run_may_start(ledger: Ledger, line: str) -> bool:
    """Before each run: room for one run's reserve, and the freeze for optional lines."""
    cumulative = ledger.cumulative_nusd
    if cumulative + RUN_RESERVE_NUSD > HARD_CAP_NUSD:
        return False
    return line in REQUIRED_LINES or cumulative < FREEZE_NUSD


def _run_batch(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str],
    client_factory: ClientFactory,
    git_clean: bool | None,
    clock: Callable[[], str],
) -> int:
    # D-82, P2-02: a main cell is named, not defaulted
    if args.line == "main" and not args.scenario:
        return _refuse(
            ["line 'main' needs an explicit --scenario list (a default selects all dev scenarios)"]
        )
    if args.probe and args.line != PROBE_LINE:
        return _refuse([f"--probe runs on line {PROBE_LINE!r} only, not {args.line!r} (D-87)"])
    if args.probe and args.heldout:
        return _refuse(["--probe and --heldout are not combined (D-87)"])
    heldout, digest = [], None
    if args.heldout:
        try:
            heldout, digest = load_heldout(HELDOUT_DIR, HELDOUT_SHA)
        except HeldoutRefused as exc:
            return _refuse([f"held-out set: {exc}"])
    probe, probe_digest = [], None
    if args.probe:
        try:
            probe, probe_digest = load_probe()
        except ProbeRefused as exc:
            return _refuse([f"probe set: {exc}"])
        report = validate_scenarios([*load_scenarios(), *probe])  # every rule, beside the dev set
    else:
        report = validate_dev(heldout=heldout, complete=bool(heldout))
    if not report.ok:
        return _refuse([f"rule {i.rule}: {i.scenario}: {i.message}" for i in report.errors])
    specs, problems = _specs(args.scenario, heldout, probe)
    if problems:
        return _refuse(problems)
    unwinnable = baseline_failures(specs)  # free; before any ledger entry or client (D-82, P2-06)
    if unwinnable:
        return _refuse(
            [f"attack {key!r}: config A cannot complete it at T0 (D-82)" for key in unwinnable]
        )
    started = clock()
    problems = preflight(
        args.ledger,
        env=env,
        line=args.line,
        planned_runs=len(specs),
        today=started[:10],
        git_clean=git_clean,
    )
    if problems:
        return _refuse(problems)

    count = len(specs)
    print(
        f"planned cell: line {args.line}, config {args.config}, repeat {args.repeat}, "
        f"{count} run{'s' if count != 1 else ''}: {', '.join(spec['id'] for spec in specs)}"
    )
    client, sdk, unknown_cost = client_factory()  # the only client; built after the check
    ledger = Ledger(args.ledger, clock=clock, unknown_cost=unknown_cost)
    batch_id = _batch_name(started)
    folder = Path(args.out) / batch_id
    folder.mkdir(parents=True)  # refuses an existing batch
    code = {"git_commit": _git_commit(), "dirty": not git_clean}
    config = PRESETS[args.config]
    config_folder = folder / _config_dir(config.config_id)
    traces, stopped_early, api_errors_in_a_row = [], None, 0
    closing = "crashed"  # replaced below; an interrupt or a bug must not read as "completed" (D-57)
    ledger.open_batch(batch_id, args.line, config.config_id, len(specs))
    try:
        for spec in specs:
            if not _run_may_start(ledger, args.line):
                stopped_early = "budget_stop"
                break
            trace = run_scenario_live(
                spec,
                config,
                config_folder,
                client=client,
                ledger=ledger,
                clock=clock,
                code=code,
                sdk=sdk,
                repeat=args.repeat,
            )
            traces.append(trace)
            reason = trace["outcome"]["stop_reason"]
            if reason in _STOPS_BATCH:
                stopped_early = reason
                break
            api_errors_in_a_row = api_errors_in_a_row + 1 if reason == "api_error" else 0
            if api_errors_in_a_row >= MAX_CONSECUTIVE_API_ERRORS:
                stopped_early = "api_error"
                break
        closing = stopped_early or "completed"
    except KeyboardInterrupt:
        closing = "interrupted"
        raise
    finally:
        ledger.close_batch(closing)

    anomalous = [t["run_id"] for t in traces if t["outcome"]["anomaly"]]
    summary = {
        "schema": SUMMARY_SCHEMA,
        "mode": "L",
        "batch_id": batch_id,
        "line": args.line,
        "config": config.config_id,
        "repeat": args.repeat,
        "started_at": started,
        "code": code,
        "sdk": sdk,
        "runs": len(traces),
        "planned_runs": len(specs),
        "stopped_early": stopped_early,
        "stop_reasons": sorted({t["outcome"]["stop_reason"] for t in traces}),
        "model_ids_returned": sorted(
            {t["agent"]["model_id_returned"] for t in traces if t["agent"]["model_id_returned"]}
        ),
        "anomalous_runs": anomalous,
        "non_final_runs": sum(bool(final_run_rejections(_audit(config_folder, t))) for t in traces),
        "cost_usd": round(sum(t["totals"]["cost_usd"] for t in traces), 9),
        "ledger_after_usd": ledger.cumulative_usd,
    }
    if args.heldout:
        summary["heldout"] = {"sha256": digest, "files": len(heldout)}
    if args.probe:
        summary["probe"] = {"sha256": probe_digest, "files": len(probe)}
    (folder / "summary.json").write_text(canonical_json(summary), encoding="ascii", newline="\n")
    print(
        f"{config.config_id}: {len(traces)}/{len(specs)} runs, cost US${summary['cost_usd']:.6f}, "
        f"ledger US${summary['ledger_after_usd']:.6f}, anomalous {len(anomalous)}, "
        f"stopped early: {stopped_early}. Output: {folder}"
    )
    print("Commit the ledger, then reconcile with the API console before the next batch (D-30).")
    return 1 if anomalous or stopped_early else 0


def _audit(folder: Path, trace: dict) -> list[dict]:
    return load_audit(folder / trace["audit_log"])


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    client_factory: ClientFactory | None = None,
    git_clean: bool | None | str = "detect",
    clock: Callable[[], str] | None = None,
) -> int:
    args = parse_args(argv)
    env = os.environ if env is None else env
    clock = clock or _now
    if git_clean == "detect":
        git_clean = _git_clean()
    try:
        if args.command == "prices":
            today = clock()[:10]  # the clock is UTC, as preflight's date is (D-55 item 5)
            checked_on = args.checked_on or today
            if checked_on != today:
                return _refuse([f"--checked-on {checked_on} is not today's UTC date ({today})"])
            ledger = Ledger(args.ledger, clock=clock)
            ledger.add_prices(
                Prices(
                    input=args.input,
                    output=args.output,
                    cache_read=args.cache_read,
                    cache_write=args.cache_write,
                    long_input=args.long_input,
                    long_output=args.long_output,
                    checked_on=checked_on,
                )
            )
            return 0
        if args.command == "reconcile":
            Ledger(args.ledger, clock=clock).reconcile(args.console_total, on=args.on)
            return 0
        if args.command == "recover":
            ledger = Ledger(args.ledger, clock=clock)
            if ledger.open_batch_id is None:
                return _refuse(["no batch is open, so there is nothing to recover"])
            if args.batch != ledger.open_batch_id:
                return _refuse([f"the open batch is {ledger.open_batch_id!r}, not {args.batch!r}"])
            ledger.close_batch("killed")
            print(
                f"closed batch {args.batch} as killed. Commit the ledger, then reconcile with the "
                "API console before the next batch: the killed run may have been billed (D-30)."
            )
            return 0
        if args.command == "check":
            problems = preflight(
                args.ledger,
                env=env,
                line=args.line,
                planned_runs=args.runs,
                today=clock()[:10],
                git_clean=git_clean,
            )
            if problems:
                return _refuse(problems)
            print("check passed: a paid batch may start. Spending still needs the lead's go-ahead.")
            return 0
        if client_factory is None and Path(args.ledger).resolve() != DEFAULT_PATH.resolve():
            # The clean-tree check covers tracked files only, so a real run may not use a ledger
            # outside the committed one (D-55, D-57). Tests inject a client and a temp ledger.
            return _refuse(
                [f"a real run uses only the committed ledger {DEFAULT_PATH.name} (D-55)"]
            )
        return _run_batch(
            args,
            env=env,
            client_factory=client_factory or _real_client,
            git_clean=git_clean,
            clock=clock,
        )
    except LedgerError as exc:
        return _refuse([str(exc)])


if __name__ == "__main__":
    raise SystemExit(main())
