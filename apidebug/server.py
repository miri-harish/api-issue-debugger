"""MCP server, so AI agents such as Claude Code can use the debugger as a tool.

By default it sends only GET, HEAD and OPTIONS to public addresses. The person who starts the
server can widen that with --allow-unsafe and --allow-private; the AI cannot.
"""
import sys

from mcp.server import MCPServer

from .diagnose import diagnose, json_error
from .request import parse_curl, send

mcp = MCPServer("api-issue-debugger")
ALLOW = {"allow_unsafe": "--allow-unsafe" in sys.argv, "allow_private": "--allow-private" in sys.argv}


@mcp.tool()
def debug_request(curl_command: str, timeout_seconds: float = 10) -> dict:
    """Send the request in a curl command once and explain what is wrong, with evidence and a fix.
    If this server may not send it, the request itself is still checked."""
    try:
        req = parse_curl(curl_command)
    except ValueError as e:
        return {"error": str(e)}
    try:
        return diagnose(req, send(req, min(max(timeout_seconds, 1), 30), **ALLOW))
    except (PermissionError, ValueError) as e:
        return {**diagnose(req), "not_sent_because": str(e)}


@mcp.tool()
def check_json(text: str) -> dict:
    """Check whether text is valid JSON and say how to fix it if not."""
    err = json_error(text)
    return {"valid": err is None, **({"problem": err[0], "fix": err[1]} if err else {})}


if __name__ == "__main__":
    mcp.run()
