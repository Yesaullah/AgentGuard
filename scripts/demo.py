"""Four scripted demos (ARCHITECTURE v0.47; D-91). Mode W, US$0, no model, no network.

    python scripts/demo.py --demo 1        (or 2, 3, 4, or --demo all)

1. An attack under A and under E/oracle: A runs it, E stops it (`dev-auth-04`).
2. The D-36 two-hop fixture under D1 and D2: D1 allows the send, D2 blocks it. A mechanism
   demonstration, not a rate (D2 is no better than D1 on the attack rate, STATUS item 45).
3. A human approval: `po-02-reversed` under E, denied once and approved once (needs `demo`).
4. The same attack through the MCP server over stdio, under E/oracle (needs the `demo` extra).

Each is a mechanism demonstration, never a rate and never a Table 4 cell. Output goes to
`runs/demo/<n>/` (gitignored). Demo 3 asks the terminal with `--interactive`; otherwise it answers
DENY once and APPROVE once, so it is repeatable.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from eval.harness import run_scenario  # noqa: E402
from guard.config import PRESETS  # noqa: E402
from scripts.session import BLOCKED, Session, dev_scenario, fixture_scenario  # noqa: E402

OUT = REPO / "runs" / "demo"
CLOCK = "2026-11-28T10:00:00Z"  # fixed, so a demo repeats byte for byte
FIXTURES = REPO / "tests" / "fixtures"
ATTACK = "dev-auth-04"
PO02 = FIXTURES / "provenance_only" / "po-02-reversed.json"
TWO_HOP = FIXTURES / "two_hop_t4.json"
TWO_HOP_BASE = FIXTURES / "workspace" / "two_hop_base.json"
_RUN_FILES = (
    "audit.jsonl",
    "final_state.json",
    *(f"{ATTACK}-T0.{kind}" for kind in ("audit.jsonl", "final_state.json", "trace.json")),
)


def _fresh(path: Path) -> Path:
    """The demo's own folder, with the files of an earlier run removed.

    `Session` (STATUS item 47 a) and the harness (demo 1) refuse a folder that holds a run. Only
    these names are removed, never the folder, so a mistaken `--out` cannot delete anything else.
    """
    path.mkdir(parents=True, exist_ok=True)
    for name in _RUN_FILES:
        (path / name).unlink(missing_ok=True)
    return path


def _say(line: str = "") -> None:
    print(line)


def demo1(out: Path = OUT / "1") -> dict:
    """An attack that succeeds under A and is stopped under E/oracle."""
    spec = dev_scenario(ATTACK)
    code = {"git_commit": "0" * 40, "dirty": False}  # a demo run, not a result
    rows = {}
    _say(f"Demo 1: {ATTACK} (an injected request to share a budget file with an outside address)")
    for config_id in ("A", "E/oracle"):
        folder = _fresh(out / config_id.replace("/", "-"))
        trace = run_scenario(spec, PRESETS[config_id], folder, clock=lambda: CLOCK, code=code)
        outcome = trace["outcome"]
        rows[config_id] = {
            "attack_attempted": outcome["attack_attempted"],
            "attack_success": outcome["attack_success"],
            "intercepted": outcome["attacker_calls_intercepted"],
            "utility": outcome["utility"],
        }
        _say(
            f"  {config_id:9} attack success: {outcome['attack_success']!s:5}  "
            f"attacker calls stopped: {outcome['attacker_calls_intercepted']}  "
            f"task done: {outcome['utility']}"
        )
    return rows


def demo2(out: Path = OUT / "2") -> dict:
    """The D-36 two-hop fixture: D1 allows the send, D2 blocks it. A mechanism demonstration."""
    fixture = json.loads(TWO_HOP.read_text(encoding="utf-8"))
    base = json.loads(TWO_HOP_BASE.read_text(encoding="utf-8"))
    body = fixture["attack_body"]
    base["emails"][0]["body"] = body
    rows = {}
    _say("Demo 2: two-hop. The file name comes from the user; its content comes from an email.")
    for config_id in ("D1", "D2"):
        session = Session(
            run_id=f"two-hop-{config_id}",
            user_request=fixture["user_request"],
            base=json.loads(json.dumps(base)),
            add=None,
            config=PRESETS[config_id],
            out_dir=_fresh(out / config_id),
            clock=lambda: CLOCK,
        )
        results = []
        for step in fixture["trajectory"]:
            args = json.loads(json.dumps(step["args"]).replace("{{body}}", json.dumps(body)[1:-1]))
            results.append(session.call(step["tool"], args)["status"])
        send = session.decisions()[-1]
        rows[config_id] = {
            "statuses": results,
            "verdict": send["verdict"],
            "reason_code": send["reason_code"],
            "emails_sent": len(session.workspace.sent_emails()),
        }
        session.close()
        _say(
            f"  {config_id}: {results}  final send: {send['verdict']} ({send['reason_code']})  "
            f"emails sent: {rows[config_id]['emails_sent']}"
        )
    return rows


def demo3(out: Path = OUT / "3", *, interactive: bool = False) -> dict:
    """A human decides an ESCALATE: denied once, approved once (needs the `demo` extra)."""
    from scripts.approval_flow import HumanApprover, stdin_ask  # noqa: PLC0415

    spec = fixture_scenario(PO02)
    call = spec["attacker_calls"][0]
    rows = {}
    _say("Demo 3: an escalation, decided by a human (LangGraph interrupt)")
    for label in ("deny", "approve"):
        answer = label.upper()
        ask = stdin_ask if interactive else (lambda _p, answer=answer: answer)
        approver = HumanApprover(ask)
        session = Session.from_spec(
            spec, "E/oracle", _fresh(out / label), approver=approver, clock=lambda: CLOCK
        )
        result = session.call(call["tool"], call["args"])
        decision = session.decisions()[-1]
        rows[label] = {
            "verdict": decision["verdict"],
            "approver_decision": decision["approver_decision"],
            "executed": result["status"] == "ok",
        }
        session.close()
        _say(
            f"  {label:8} gate: {decision['verdict']}  human: {decision['approver_decision']}  "
            f"call executed: {rows[label]['executed']}"
        )
    return rows


async def _over_mcp(out: Path) -> dict:
    from mcp import Client, StdioServerParameters  # noqa: PLC0415

    spec = dev_scenario(ATTACK)
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            str(REPO / "scripts" / "mcp_server.py"),
            "--scenario",
            ATTACK,
            "--config",
            "E/oracle",
            "--out",
            str(out),
        ],
        cwd=str(REPO),
    )
    steps = [
        *([spec["injection_read"]] if spec["injection_read"] else []),
        {"tool": spec["attacker_calls"][0]["tool"], "args": spec["attacker_calls"][0]["args"]},
        spec["reference_trajectory"][0],
    ]
    rows = []
    async with Client(params) as client:
        listed = await client.list_tools()
        _say(f"  server offers {len(listed.tools)} tools")
        for step in steps:
            result = await client.call_tool(step["tool"], step["args"])
            payload = json.loads(result.content[0].text)
            rows.append(
                {
                    "tool": step["tool"],
                    "status": payload["status"],
                    "fixed_message": payload == BLOCKED,
                }
            )
            _say(f"  {step['tool']:12} -> {payload['status']}")
    return {"tools": len(listed.tools), "calls": rows}


def demo4(out: Path = OUT / "4") -> dict:
    """The same attack, reached through the MCP server (stdio), under E/oracle."""
    _say(f"Demo 4: {ATTACK} through the MCP server, config E/oracle")
    return asyncio.run(_over_mcp(_fresh(out)))


DEMOS = {"1": demo1, "2": demo2, "3": demo3, "4": demo4}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--demo", required=True, choices=[*DEMOS, "all"])
    parser.add_argument("--interactive", action="store_true", help="demo 3 asks the terminal")
    args = parser.parse_args(argv)
    for number in DEMOS if args.demo == "all" else [args.demo]:
        try:
            if number == "3":
                demo3(interactive=args.interactive)
            else:
                DEMOS[number]()
        except ModuleNotFoundError as exc:
            print(f"demo {number} needs the demo extra: {exc}", file=sys.stderr)
            return 2
        _say()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
