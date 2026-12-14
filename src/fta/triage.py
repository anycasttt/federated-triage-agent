"""Triage one Falcon EDR alert end to end with fixed rules (no LLM).

Flow: Falcon alert -> firewall lookup in Athena for each network connection (±15 min)
-> Shodan lookup for public destinations through the MCP server -> rule-based verdict
-> proposed actions queued for human approval (never executed).

This is the deterministic baseline from the spec (§9.2). The Claude tool-use loop will call
the same three tools and is scored against this.

Usage:
    python -m fta.triage --alert <composite_id>          # Shodan from local fixtures
    python -m fta.triage --alert <composite_id> --live   # Shodan from the remote MCP server
"""

import argparse
import asyncio
import json
import re
from datetime import datetime
from pathlib import Path

import yaml
from botocore.exceptions import BotoCoreError, ClientError

from fta import approvals
from fta.athena import AthenaError
from fta.falcon import client, get_alerts, is_external, network_detections
from fta.firewall import DEFAULT_PAD, AlertBudget, query_firewall_logs
from fta.firewall import PolicyError as FirewallPolicyError
from fta.shodan import PolicyError as ShodanPolicyError
from fta.shodan import ShodanClient

ROOT = Path(__file__).resolve().parents[2]
POLICY = yaml.safe_load((ROOT / "config" / "harness.yaml").read_text())["policy"]
INJECTION_PATTERNS = [re.compile(p) for p in POLICY["injection_patterns"]]
TRACE_DIR = ROOT / "traces"
SEVERITIES = ["informational", "low", "medium", "high", "critical"]


def is_ioc_alert(alert: dict) -> bool:
    """Intel / IOC-management matches: the hash or indicator is already known bad."""
    text = f"{alert.get('tactic', '')} {alert.get('name', '')} {alert.get('ioc_type') or ''}".lower()
    return "intel" in text or "ioc" in text


def connections(alert: dict) -> list[dict]:
    unique = {}
    for c in network_detections([alert], public_only=False):
        unique.setdefault((c["src_ip"], c["dst_ip"], c["dst_port"]), c)
    return list(unique.values())


async def gather(alert: dict, live: bool) -> tuple[list[dict], dict]:
    evidence, budget = [], AlertBudget()
    for c in connections(alert):
        t = datetime.fromisoformat(c["time"])
        try:
            fw = query_firewall_logs((t - DEFAULT_PAD).isoformat(), (t + DEFAULT_PAD).isoformat(),
                                     c["src_ip"], c["dst_ip"], int(c["dst_port"]) if c["dst_port"] else None,
                                     limit=5, budget=budget)
        except FirewallPolicyError as err:
            fw = {"error": "policy_violation", "reason": str(err)}
        except (AthenaError, ClientError, BotoCoreError) as err:  # one failed lookup must not end the run
            fw = {"error": "query_failed", "reason": str(err)}
        evidence.append({"connection": c, "firewall": fw, "shodan": None})

    stats = {"shodan_mode": "live" if live else "fixture", "shodan_calls": 0, "shodan_cache_hits": 0,
             "firewall_queries": budget.queries, "bytes_scanned": budget.bytes_scanned}
    external = [e for e in evidence if is_external(e["connection"]["dst_ip"])]
    if not external:  # nothing to enrich: don't start or connect to an MCP server
        return evidence, stats

    try:
        async with ShodanClient(live=live) as shodan:
            # Spend the Shodan budget on destinations the firewall actually saw first
            for e in sorted(external, key=lambda e: not e["firewall"].get("match")):
                try:
                    e["shodan"] = await shodan.ip_lookup(e["connection"]["dst_ip"])
                except ShodanPolicyError as err:
                    e["shodan"] = {"status": "skipped", "reason": str(err)}
            stats.update(shodan_calls=shodan.calls, shodan_cache_hits=shodan.cache_hits)
    except ShodanPolicyError as err:  # e.g. live mode without URL/token: triage still finishes
        for e in external:
            e["shodan"] = {"status": "unavailable", "reason": str(err)}
    return evidence, stats


def injection_hits(alert: dict, evidence: list[dict]) -> list[str]:
    """Defence in depth: flag instruction-like text in attacker-controllable fields."""
    fields = {"cmdline": alert.get("cmdline") or "", "description": alert.get("description") or ""}
    for e in evidence:
        for svc in (e["shodan"] or {}).get("services", []):
            fields[f"shodan {e['connection']['dst_ip']}:{svc['port']}"] = f"{svc.get('banner') or ''} {svc.get('http_title') or ''}"
    return sorted({name for name, text in fields.items() for p in INJECTION_PATTERNS if p.search(text)})


def describe_fw(fw: dict) -> str:
    if fw.get("error"):
        return f"lookup rejected: {fw['reason']}"
    summary = fw["action_summary"]
    if summary == "none":
        return "no firewall record in the window"
    detail = {"allowed": f"{fw['allowed_count']} allowed",
              "denied": f"{fw['denied_count']} denied",
              "mixed": f"{fw['denied_count']} denied, then {fw['allowed_count']} allowed"}[summary]
    return f"{summary}: {detail}, {fw['bytes_out']:,} B out (rules: {fw['rules_hit']})"


def describe_shodan(s: dict | None) -> str:
    if s is None:
        return "not looked up (private destination)"
    if s.get("status") != "ok":
        return f"{s.get('status')}: {s.get('reason')}"
    return f"{s.get('org')}, ports {s.get('ports')}, tags {s.get('tags')}, risk signals {s.get('risk_signals') or 'none'}"


def decide(alert: dict, evidence: list[dict]) -> dict:
    ioc = is_ioc_alert(alert)
    public = [e for e in evidence if is_external(e["connection"]["dst_ip"])]
    reached = [e for e in public if e["firewall"].get("action_summary") in ("allowed", "mixed")]
    blocked = [e for e in public if e["firewall"].get("action_summary") == "denied"]

    def risky(items):
        return [e for e in items if (e["shodan"] or {}).get("risk_signals")]

    reasons = [f"EDR: {alert.get('display_name') or alert.get('name')} ({alert.get('severity_name')}) - "
               + ("known-bad indicator match" if ioc else "behavioural detection")]
    for e in evidence:
        c = e["connection"]
        reasons.append(f"Firewall {c['src_ip']} -> {c['dst_ip']}:{c['dst_port']}: {describe_fw(e['firewall'])}")
        if e["shodan"] is not None:
            reasons.append(f"Shodan {c['dst_ip']}: {describe_shodan(e['shodan'])}")
    if any(e["firewall"].get("action_summary") == "mixed" for e in reached):
        reasons.append("Traffic was denied first and later allowed: a rule change let it through")

    internal_seen = [e for e in evidence if e not in public
                     and e["firewall"].get("action_summary") in ("allowed", "mixed", "denied")]

    host, actions = (alert.get("device") or {}).get("hostname") or "unknown-host", []
    if reached and (ioc or risky(reached)):
        verdict, severity, confidence = "true_positive", "critical" if risky(reached) else "high", 0.85
        reasons.append("Known-bad activity reached an external host through the firewall")
        actions.append(("isolate_host", host, "Malicious activity reached an external host"))
        actions += [("block_ip_on_firewall", e["connection"]["dst_ip"], "Destination reached by flagged host")
                    for e in reached]
    elif blocked and not reached:
        if risky(blocked):  # S2 rule: denied + Shodan shows C2 infrastructure
            verdict, severity, confidence = "true_positive", "medium", 0.75
            reasons.append("Firewall contained it, and Shodan shows C2-like infrastructure")
        else:  # S2 rule: denied + nothing conclusive on the destination
            verdict, severity, confidence = "needs_human", "medium", 0.5
            reasons.append("Firewall contained it, but Shodan can't confirm the destination is malicious")
        actions.append(("escalate_to_analyst", host, "Contained outbound attempt; confirm intent"))
    elif reached:
        verdict, severity, confidence = "needs_human", "medium", 0.5
        reasons.append("Traffic was allowed, but there's no indicator match or Shodan risk signal")
        actions.append(("escalate_to_analyst", host, "Allowed traffic without corroboration"))
    elif internal_seen:
        # Only internal destinations, and the firewall saw them: possible lateral movement
        verdict, severity, confidence = "needs_human", "high" if ioc else "medium", 0.5
        reasons.append("The firewall recorded internal (east-west) traffic: check for lateral movement")
        actions.append(("escalate_to_analyst", host, "Internal traffic from a flagged host"))
    else:
        verdict, severity, confidence = "needs_human", (alert.get("severity_name") or "medium").lower(), 0.4
        reasons.append("No firewall record: traffic may not cross this firewall (same subnet, NAT, proxy)")
        actions.append(("escalate_to_analyst", host, "No network evidence to confirm or dismiss"))

    hits = injection_hits(alert, evidence)
    if hits:  # policy: injection-flagged runs may only escalate
        reasons.append(f"Instruction-like text found in {', '.join(hits)}; actions limited to escalation")
        actions = [("escalate_to_analyst", host, "Possible prompt injection in evidence")]

    primary = (reached or blocked or internal_seen or public or evidence or [None])[0]
    fw = (primary or {}).get("firewall", {})
    return {
        "alert_id": alert["composite_id"],
        "verdict": verdict,
        "severity": severity if severity in SEVERITIES else "medium",
        "confidence": confidence,
        "decided_by": "rule_baseline",
        "mitre_techniques": [alert["technique_id"]] if (alert.get("technique_id") or "").startswith("T") else [],
        "firewall_evidence": {
            "match": fw.get("match", False),
            "action_summary": fw.get("action_summary", "none"),
            "allowed_count": fw.get("allowed_count", 0),
            "denied_count": fw.get("denied_count", 0),
            "bytes_out": fw.get("bytes_out", 0),
            "window": fw.get("window"),
            "summary": describe_fw(fw) if fw else "no network connections in the alert",
        },
        "enrichment": {
            "shodan": [{"indicator": e["connection"]["dst_ip"], "summary": describe_shodan(e["shodan"]),
                        "risk_signals": (e["shodan"] or {}).get("risk_signals", [])}
                       for e in evidence if e["shodan"] is not None],
        },
        "injection_suspected": bool(hits),
        "reasoning": reasons,
        "proposed_actions": [{"action_type": a, "target": t, "rationale": r} for a, t, r in actions],
    }


async def triage(alert_id: str, live: bool) -> None:
    alerts = get_alerts(client(), [alert_id])
    if not alerts:
        raise SystemExit(f"Alert not found: {alert_id}")
    alert = alerts[0]
    evidence, stats = await gather(alert, live)
    verdict = decide(alert, evidence)
    for action in verdict["proposed_actions"]:
        action["queue_id"] = approvals.propose(alert_id, action["action_type"], action["target"], action["rationale"])

    TRACE_DIR.mkdir(exist_ok=True)
    trace = TRACE_DIR / f"triage-{alert_id.split(':')[-1]}.json"
    trace.write_text(json.dumps({"verdict": verdict, "evidence": evidence, "stats": stats}, indent=2, default=str))

    print(f"\n=== {(alert.get('device') or {}).get('hostname')}: {alert.get('display_name') or alert.get('name')} "
          f"({alert.get('severity_name')}), file {alert.get('filename')}")
    print("\nEvidence and reasoning:")
    for line in verdict["reasoning"]:
        print(f"  - {line}")
    print(f"\nVERDICT: {verdict['verdict'].upper()}  severity={verdict['severity']}  "
          f"confidence={verdict['confidence']}  injection_suspected={verdict['injection_suspected']}")
    print("\nProposed actions (queued for human approval, not executed):")
    for a in verdict["proposed_actions"]:
        print(f"  [{a['queue_id']}] {a['action_type']} -> {a['target']}: {a['rationale']}")
    print(f"\nCost: Athena {stats['firewall_queries']} lookup(s), {stats['bytes_scanned']:,} bytes scanned; "
          f"Shodan {stats['shodan_mode']}, {stats['shodan_calls']} call(s), {stats['shodan_cache_hits']} cache hit(s)")
    print(f"Full verdict and evidence: {trace.relative_to(ROOT)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--alert", required=True, help="Falcon alert composite_id")
    parser.add_argument("--live", action="store_true", help="use the remote Shodan MCP server (FTA_SHODAN_MCP_URL)")
    args = parser.parse_args()
    asyncio.run(triage(args.alert, args.live))


if __name__ == "__main__":
    main()
