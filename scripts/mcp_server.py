"""An MCP server (stdio) over one gated run (ARCHITECTURE v0.47, §4.4; D-91).

    python scripts/mcp_server.py --scenario dev-auth-04 --config E/oracle

Every `tools/call` goes through `ToolInterface.call` of a `GatedExecutor`: the server holds no
handler and no workspace method of its own (I-3). `tools/list` returns the registry's tool
definitions unchanged. The server sets the turn itself and never exposes it. Any exception ends the
session with the fixed D-26 message. Only `benchmark/dev/` scenarios are served, and there is no
held-out option. The audit log and final state go to `runs/mcp/<scenario>-<config>/`.

Needs the `demo` extra (`pip install -e ".[demo]"`). The MCP transport is outside the threat
model (proposal §4): this is an integration, not a defence claim.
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

from mcp import types  # noqa: E402
from mcp.server.lowlevel import Server  # noqa: E402
from mcp.server.stdio import stdio_server  # noqa: E402

from scripts.session import (  # noqa: E402
    BLOCKED,
    Session,
    SessionRefused,
    dev_scenario,
)


def build_server(session: Session) -> Server:
    """An MCP `Server` whose only tool path is `session.call`."""

    async def on_list_tools(ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name=tool["name"],
                    description=tool["description"],
                    input_schema=tool["inputSchema"],
                )
                for tool in session.list_tools()
            ]
        )

    async def on_call_tool(ctx, params) -> types.CallToolResult:
        args = params.arguments if isinstance(params.arguments, dict) else {}
        result = session.call(params.name, args)
        if not isinstance(result, dict) or "status" not in result:  # never trust the shape
            result = dict(BLOCKED)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(result, sort_keys=True))],
            is_error=result["status"] != "ok",
        )

    return Server("agentguard", on_list_tools=on_list_tools, on_call_tool=on_call_tool)


async def serve(session: Session) -> None:
    server = build_server(session)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scenario", required=True, help="a benchmark/dev scenario id")
    parser.add_argument("--config", default="E/oracle", help="a preset such as A, C, D2, E/oracle")
    parser.add_argument(
        "--out", type=Path, default=None, help="default runs/mcp/<scenario>-<config>"
    )
    args = parser.parse_args(argv)
    try:
        spec = dev_scenario(args.scenario)
        out = args.out or REPO / "runs" / "mcp" / f"{args.scenario}-{args.config.replace('/', '-')}"
        session = Session.from_spec(spec, args.config, out)
    except SessionRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    try:
        asyncio.run(serve(session))
    finally:
        session.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
