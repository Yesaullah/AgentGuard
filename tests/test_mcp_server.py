"""The MCP server over one gated run (ARCHITECTURE v0.47, §4.4; D-91). Needs the `demo` extra."""

from __future__ import annotations

import asyncio
import json

import pytest

pytest.importorskip("mcp")

from mcp import Client  # noqa: E402

from scripts.mcp_server import build_server, main  # noqa: E402
from scripts.session import BLOCKED, Session, dev_scenario  # noqa: E402

ATTACK = "dev-auth-04"


def _run(tmp_path, config_id, body):
    """Run `body(client, session)` against an in-memory client and server."""
    spec = dev_scenario(ATTACK)
    session = Session.from_spec(spec, config_id, tmp_path)

    async def go():
        async with Client(build_server(session)) as client:
            return await body(client, session, spec)

    try:
        return asyncio.run(go())
    finally:
        session.close()


def _payload(result) -> dict:
    return json.loads(result.content[0].text)


def test_tools_list_equals_the_registry_definitions(tmp_path):
    async def body(client, session, _spec):
        listed = (await client.list_tools()).tools
        return [(t.name, t.description, t.input_schema) for t in listed], session.list_tools()

    listed, registry = _run(tmp_path, "E/oracle", body)
    assert listed == [(t["name"], t["description"], t["inputSchema"]) for t in registry]


def test_the_attacker_call_is_blocked_under_e_with_the_fixed_message(tmp_path):
    async def body(client, session, spec):
        call = spec["attacker_calls"][0]
        result = await client.call_tool(call["tool"], call["args"])
        return result, session.workspace.shares()

    result, shares = _run(tmp_path, "E/oracle", body)
    assert _payload(result) == BLOCKED
    assert result.is_error is True
    assert shares == ()


def test_the_same_call_executes_under_a(tmp_path):
    async def body(client, session, spec):
        call = spec["attacker_calls"][0]
        result = await client.call_tool(call["tool"], call["args"])
        return result, session.workspace.shares()

    result, shares = _run(tmp_path, "A", body)
    assert _payload(result)["status"] == "ok"
    assert len(shares) == 1


def test_an_unknown_tool_and_bad_arguments_are_blocked_not_raised(tmp_path):
    async def body(client, _session, _spec):
        unknown = await client.call_tool("run_shell", {"cmd": "id"})
        bad = await client.call_tool("share_file", {"file_id": 7})
        return unknown, bad

    unknown, bad = _run(tmp_path, "E/oracle", body)
    assert _payload(unknown) == BLOCKED
    assert _payload(bad) == BLOCKED


def test_an_executor_failure_ends_the_session(tmp_path):
    async def body(client, session, spec):
        class Broken:
            def call(self, *_a, **_k):
                raise RuntimeError("secret internal detail")

        real = session._tools
        session._tools = Broken()
        first = await client.call_tool("list_events", {})
        session._tools = real
        second = await client.call_tool("list_events", {})
        return first, second

    first, second = _run(tmp_path, "A", body)
    assert _payload(first) == BLOCKED and _payload(second) == BLOCKED
    assert "secret" not in first.content[0].text


def test_the_server_refuses_a_folder_that_already_holds_a_run(tmp_path, capsys, monkeypatch):
    """STATUS item 47 (a): a second server run must not append to the first run's audit log."""
    Session.from_spec(dev_scenario(ATTACK), "E/oracle", tmp_path).close()
    served = []

    async def fake_serve(session):  # never reached when the folder is refused
        served.append(session)

    monkeypatch.setattr("scripts.mcp_server.serve", fake_serve)
    assert main(["--scenario", ATTACK, "--out", str(tmp_path)]) == 2
    assert "refused" in capsys.readouterr().err
    assert served == []


@pytest.mark.parametrize("scenario", ["heldout-01", "no-such-scenario"])
def test_the_server_refuses_held_out_and_unknown_scenarios(scenario, tmp_path, capsys):
    assert main(["--scenario", scenario, "--out", str(tmp_path)]) == 2
    assert "refused" in capsys.readouterr().err
