"""Local stand-in for the Shodan MCP server (same tool names), serving recorded-style fixtures.

Used by tests, evals and CI so no Shodan key, SSH or network is needed. Fixtures live in
data/fixtures/shodan/<ip>.json and are written by hand in the shape of real API responses.

Run directly (stdio): python -m fta.shodan_fixture_server
"""

import json
from pathlib import Path

from mcp.server.mcpserver import MCPServer

FIXTURES = Path(__file__).resolve().parents[2] / "data" / "fixtures" / "shodan"

server = MCPServer(name="shodan-fixture-server", version="0.1.0")


def load(ip: str) -> dict | None:
    path = FIXTURES / f"{ip}.json"
    return json.loads(path.read_text()) if path.exists() else None


@server.tool(name="get_ip_info", description="Get information about a specific IP address (fixture)")
def get_ip_info(ip: str) -> str:
    data = load(ip)
    if data is None:
        raise ValueError("Shodan API error: No information available for that IP.")
    return json.dumps(data)


@server.tool(name="internetdb_lookup", description="Basic host info from InternetDB (fixture)")
def internetdb_lookup(ip: str) -> str:
    data = load(ip)
    if data is None:
        return json.dumps({"detail": "No information available"})
    return json.dumps({
        "ip": ip,
        "ports": data.get("ports", []),
        "hostnames": data.get("hostnames", []),
        "tags": data.get("tags", []),
        "vulns": data.get("vulns", []),
        "cpes": [],
    })


@server.tool(name="search", description="Search Shodan (fixture; must be blocked by the harness)")
def search(query: str) -> str:
    return json.dumps({"matches": [], "total": 0})


if __name__ == "__main__":
    server.run("stdio")
