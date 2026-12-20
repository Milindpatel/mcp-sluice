"""Expose a slice of the demo world as a stdio server: ``python -m sluice.demo.server mail``"""

from __future__ import annotations

import sys

from mcp.server.mcpserver import MCPServer

from .world import TOOL_NAMES, World


def build(slice_name: str, world: World | None = None) -> MCPServer:
    world = world or World()
    server = MCPServer(f"demo-{slice_name}")
    for qualified in TOOL_NAMES:
        prefix, name = qualified.split("__", 1)
        if prefix == slice_name:
            server.add_tool(getattr(world, qualified), name=name, structured_output=False)
    return server


if __name__ == "__main__":
    build(sys.argv[1]).run("stdio")
