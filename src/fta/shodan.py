"""shodan_ip_lookup: Shodan enrichment for a destination IP, through an MCP server.

The harness is the MCP client. It launches the server over stdio, lists its tools, and only
ever calls the read-only lookups mapped in config/mcp_shodan.yaml. Everything else the server
offers (search, api info) is blocked. Our policy runs before every call: public IPs only, a
per-alert call cap, a local cache, and trimming of attacker-controlled banner text.

Modes:
    fixture (default) - local fixture server over stdio, no key or network (tests, evals, CI)
    live              - your Shodan MCP server on EC2, over MCP streamable HTTP with a bearer token

Usage:
    python -m fta.shodan --tools                    # list the server's tools and what we allow
    python -m fta.shodan --ip 203.0.113.77          # fixture lookup
    python -m fta.shodan --ip 8.8.8.8 --live        # real lookup via the EC2 server
"""

import argparse
import asyncio
import hashlib
import json
import os
import re
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path

import httpx2
import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.shared.exceptions import MCPError

from fta.falcon import is_external, is_public, load_env

ROOT = Path(__file__).resolve().parents[2]
MCP_CONFIG = yaml.safe_load((ROOT / "config" / "mcp_shodan.yaml").read_text())
HARNESS = yaml.safe_load((ROOT / "config" / "harness.yaml").read_text())["shodan"]
CACHE_DIR = ROOT / "data" / "cache" / "shodan"

MAX_CALLS_PER_ALERT = HARNESS["max_calls_per_alert"]
CACHE_TTL_S = HARNESS["cache_ttl_days"] * 86400
MAX_BANNER = MCP_CONFIG["response"]["max_banner_length"]
MAX_PORTS = MCP_CONFIG["response"]["max_ports"]
MAX_VULNS = MCP_CONFIG["response"]["max_vulns"]
ALLOWED_TOOLS = set(MCP_CONFIG["allowed_tools"])
TOOL_MAP = MCP_CONFIG["tool_mapping"]

# Banner text that commonly identifies C2 / offensive tooling. Signals for the model, not a verdict.
RISK_PATTERNS = {
    "cobalt_strike_like": re.compile(r"cobalt ?strike|beacon|0x0a, 0xe0|malleable", re.I),
    "metasploit_like": re.compile(r"metasploit|meterpreter", re.I),
    "sliver_like": re.compile(r"\bsliver\b", re.I),
    "default_self_signed_cert": re.compile(r"CN=(localhost|Major Cobalt Strike)|O=cobaltstrike", re.I),
}


class PolicyError(ValueError):
    """Request rejected by our policy before reaching Shodan."""


def fixture_params() -> StdioServerParameters:
    return StdioServerParameters(command=sys.executable, args=["-m", "fta.shodan_fixture_server"],
                                 env={**os.environ, "PYTHONPATH": str(ROOT / "src")})


def live_endpoint() -> tuple[str, str]:
    load_env()
    cfg = MCP_CONFIG["server"]
    url, token = os.environ.get(cfg["url_env"]), os.environ.get(cfg["token_env"])
    if not (url and token):
        raise PolicyError(f"live mode needs {cfg['url_env']} and {cfg['token_env']} in .env")
    return url, token


def trim(raw: dict) -> dict:
    """Keep what triage needs; cap and truncate attacker-controlled text (banners, titles, certs)."""
    services, signals = [], set()
    for svc in (raw.get("data") or [])[:MAX_PORTS]:
        banner = (svc.get("data") or "")
        title = ((svc.get("http") or {}).get("title") or "")
        cert = (((svc.get("ssl") or {}).get("cert") or {}).get("subject") or {})
        cert_text = ", ".join(f"{k}={v}" for k, v in cert.items())
        for name, pattern in RISK_PATTERNS.items():
            if pattern.search(banner) or pattern.search(title) or pattern.search(cert_text):
                signals.add(name)
        services.append({
            "port": svc.get("port"),
            "transport": svc.get("transport"),
            "product": svc.get("product"),
            "http_title": title[:120] or None,
            "cert_subject": cert_text[:200] or None,
            "banner": banner[:MAX_BANNER] + ("…[truncated]" if len(banner) > MAX_BANNER else ""),
        })
    ports = sorted(raw.get("ports") or {s["port"] for s in services if s["port"]})
    if any(p in (4444, 50050, 8443) for p in ports):
        signals.add("c2_framework_default_port")
    tags = raw.get("tags") or []
    if "c2" in tags or "malware" in tags:
        signals.add("shodan_tagged_" + "_".join(t for t in tags if t in ("c2", "malware")))
    return {
        "ip": raw.get("ip_str") or raw.get("ip"),
        "org": raw.get("org"),
        "isp": raw.get("isp"),
        "asn": raw.get("asn"),
        "country": raw.get("country_name") or raw.get("country_code"),
        "hostnames": (raw.get("hostnames") or [])[:10],
        "tags": tags,
        "ports": ports[:MAX_PORTS],
        "vulns": sorted(raw.get("vulns") or [])[:MAX_VULNS],
        "last_update": raw.get("last_update"),
        "services": services,
        "risk_signals": sorted(signals),
    }


def cache_path(tool: str, ip: str, live: bool) -> Path:
    # Live and fixture results are cached apart, so offline runs never pick up real enrichment
    mode = "live" if live else "fixture"
    return CACHE_DIR / mode / f"{tool}-{hashlib.sha256(ip.encode()).hexdigest()[:16]}.json"


class ShodanClient:
    """One instance per alert: holds the MCP session, the call counter and cache stats."""

    def __init__(self, live: bool = False):
        self.live = live
        self.calls = 0
        self.cache_hits = 0
        self.exposed: list[str] = []
        self.blocked: list[str] = []
        self._session: ClientSession | None = None

    async def __aenter__(self):
        # AsyncExitStack unwinds the MCP session and the server subprocess in the right order
        # even if a call raises; hand-rolled __aexit__ calls left tasks running and hung exit.
        self._stack = AsyncExitStack()
        try:
            if self.live:
                url, token = live_endpoint()
                http = await self._stack.enter_async_context(create_mcp_http_client(
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=httpx2.Timeout(MCP_CONFIG["server"]["timeout_seconds"])))
                streams = await self._stack.enter_async_context(streamable_http_client(url, http_client=http))
            else:
                streams = await self._stack.enter_async_context(stdio_client(fixture_params()))
            read, write = streams[0], streams[1]
            self._session = await self._stack.enter_async_context(ClientSession(read, write))
            await self._session.initialize()
            tools = [t.name for t in (await self._session.list_tools()).tools]
        except BaseException:
            await self._stack.aclose()
            raise
        self.exposed = [t for t in tools if t in ALLOWED_TOOLS]
        self.blocked = [t for t in tools if t not in ALLOWED_TOOLS]
        return self

    async def __aexit__(self, *exc):
        await self._stack.aclose()

    async def _call(self, tool: str, args: dict) -> tuple[dict | None, str | None]:
        if tool not in self.exposed:
            return None, f"tool {tool!r} not available on this server"
        try:
            result = await self._session.call_tool(tool, args, read_timeout_seconds=15)
        except MCPError as err:
            # Some servers report tool failures as JSON-RPC errors instead of is_error results
            # (the EC2 server returns an un-awaited promise inside try, so its catch never runs).
            return None, str(err)[:300]
        text = "".join(getattr(c, "text", "") for c in result.content)
        if result.is_error:
            return None, text[:300]
        try:
            return json.loads(text), None
        except json.JSONDecodeError:
            return None, f"non-JSON response: {text[:200]}"

    async def ip_lookup(self, ip: str) -> dict:
        # Live Shodan has no data for private or documentation ranges; fixture mode serves the
        # documentation ranges, because that's what the synthetic scenarios use.
        if not (is_public(ip) or (not self.live and is_external(ip))):
            raise PolicyError(f"{ip} is not a public IP; Shodan has no data for private/reserved ranges")

        cached = cache_path("ip_lookup", ip, self.live)
        if cached.exists() and time.time() - cached.stat().st_mtime < CACHE_TTL_S:
            self.cache_hits += 1
            return {**json.loads(cached.read_text()), "cache": "hit"}

        if self.calls >= MAX_CALLS_PER_ALERT:
            raise PolicyError(f"Shodan call cap reached ({MAX_CALLS_PER_ALERT} per alert)")
        self.calls += 1

        raw, err = await self._call(TOOL_MAP["shodan_ip_lookup"], {"ip": ip})
        source = "shodan_host"
        if raw is None and MCP_CONFIG["fallback"]["use_free_fallback"]:
            raw, err2 = await self._call(TOOL_MAP["shodan_ip_lookup_free"], {"ip": ip})
            source = "internetdb"
            if raw is not None and raw.get("detail"):  # InternetDB's "No information available"
                raw, err2 = None, raw["detail"]
            err = err2 or err
        if raw is None:
            # Not cached: absence of data may change, and errors (rate limits) shouldn't stick.
            return {"status": "unavailable", "ip": ip, "reason": err, "cache": "miss"}

        result = {"status": "ok", "source": source, **trim(raw)}
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_text(json.dumps(result))
        return {**result, "cache": "miss"}


def wrap_untrusted(result: dict) -> str:
    """Tool output for the model: delimited, labelled as data, delimiter look-alikes escaped."""
    body = json.dumps(result, indent=2).replace("<", "\\u003c").replace(">", "\\u003e")
    return f'<untrusted_data source="shodan">\n{body}\n</untrusted_data>'


async def _main(args) -> None:
    async with ShodanClient(live=args.live) as shodan:
        if args.tools:
            print(f"Mode: {'live (EC2 MCP over HTTPS)' if args.live else 'fixture'}")
            print(f"Exposed to the agent: {', '.join(shodan.exposed)}")
            print(f"Blocked:              {', '.join(shodan.blocked) or '-'}")
            return
        for ip in args.ip:
            try:
                result = await shodan.ip_lookup(ip)
            except PolicyError as err:
                result = {"error": "policy_violation", "reason": str(err)}
            print(f"\n=== {ip}")
            print(wrap_untrusted(result) if args.wrapped else json.dumps(result, indent=2))
        print(f"\nShodan calls: {shodan.calls}/{MAX_CALLS_PER_ALERT}, cache hits: {shodan.cache_hits}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--ip", nargs="+", default=[])
    parser.add_argument("--tools", action="store_true", help="list server tools and the allow-list result")
    parser.add_argument("--live", action="store_true", help="use the real Shodan MCP server on EC2")
    parser.add_argument("--wrapped", action="store_true", help="show the untrusted-data wrapper the model sees")
    args = parser.parse_args()
    try:
        asyncio.run(_main(args))
    except PolicyError as err:
        sys.exit(str(err))


if __name__ == "__main__":
    main()
