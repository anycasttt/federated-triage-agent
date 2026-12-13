"""Fetch EDR alerts from the Falcon Alerts API.

Usage:
    python -m fta.falcon --schema     # print field names/types of the latest alert (no values)
    python -m fta.falcon --list 5     # list the latest N alerts (id, time, severity, name)
    python -m fta.falcon --network    # alerts with network destinations (dst IP, port, public?)
"""

import argparse
import ipaddress
import os
import re
import sys
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from falconpy import Alerts

ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


def load_env(path: Path = ENV_FILE) -> None:
    """Load KEY=VALUE lines from .env into os.environ (no extra dependency).

    A '#' starts a comment only at the start of a line or after whitespace, so secrets and
    URLs that contain '#' survive. Matching surrounding quotes are removed.
    """
    if not path.exists():
        return
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].rstrip()
        os.environ.setdefault(key.strip(), value)


def client() -> Alerts:
    load_env()
    client_id = os.environ.get("FALCON_CLIENT_ID")
    client_secret = os.environ.get("FALCON_CLIENT_SECRET")
    if not client_id or not client_secret:
        sys.exit("Set FALCON_CLIENT_ID and FALCON_CLIENT_SECRET in .env")
    cloud = os.environ.get("FALCON_CLOUD", "auto")
    kwargs = {} if cloud == "auto" else {"base_url": cloud}
    return Alerts(client_id=client_id, client_secret=client_secret, **kwargs)


EDR_FILTER = "product:'epp'"  # endpoint detections only (excludes Recon, Identity, etc.)


def latest_alert_ids(falcon: Alerts, limit: int) -> list[str]:
    resp = falcon.query_alerts_v2(limit=limit, sort="created_timestamp.desc", filter=EDR_FILTER)
    if resp["status_code"] != 200:
        sys.exit(f"Query failed ({resp['status_code']}): {resp['body'].get('errors')}")
    return resp["body"]["resources"]


def get_alerts(falcon: Alerts, ids: list[str]) -> list[dict]:
    alerts = []
    for i in range(0, len(ids), 100):  # fetch details in batches
        resp = falcon.get_alerts_v2(composite_ids=ids[i : i + 100])
        if resp["status_code"] != 200:
            sys.exit(f"Get failed ({resp['status_code']}): {resp['body'].get('errors')}")
        alerts.extend(resp["body"]["resources"])
    return alerts


def is_public(ip: str) -> bool:
    """True for internet-routable IPs (the only ones Shodan can enrich)."""
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_global and not addr.is_multicast  # is_global alone lets 224.0.0.0/4 through
    except ValueError:
        return False


# RFC 5737 documentation ranges stand in for internet hosts in the synthetic data
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def is_external(ip: str) -> bool:
    """Outside the organisation: public IPs plus the documentation ranges used as stand-ins."""
    try:
        return is_public(ip) or any(ipaddress.ip_address(ip) in net for net in DOC_NETS)
    except ValueError:
        return False


def to_utc(ts: str | None) -> str:
    """Falcon returns access_timestamp as epoch seconds and created_timestamp as ISO 8601."""
    if not ts:
        return ""
    if ts.isdigit():
        return datetime.fromtimestamp(int(ts), tz=UTC).strftime("%Y-%m-%dT%H:%M:%S")
    return ts[:19]


def network_detections(alerts: list[dict], public_only: bool) -> list[dict]:
    """Flatten alerts into one row per network destination.

    Multicast and unparseable addresses are dropped here: they never cross a firewall as a
    session and can't be enriched, so no caller should look them up.
    """
    rows = []
    for alert in alerts:
        device = alert.get("device") or {}
        for net in alert.get("network_accesses") or []:
            dst = net.get("remote_address", "")
            try:
                if ipaddress.ip_address(dst).is_multicast:
                    continue
            except ValueError:
                continue
            if public_only and not is_public(dst):
                continue
            rows.append({
                "alert_id": alert.get("composite_id"),
                "time": to_utc(net.get("access_timestamp") or alert.get("created_timestamp")),
                "severity": alert.get("severity_name"),
                "name": alert.get("display_name") or alert.get("name"),
                "host": device.get("hostname"),
                "src_ip": net.get("local_address") or device.get("local_ip"),
                "dst_ip": dst,
                "dst_port": net.get("remote_port"),
                "protocol": net.get("protocol"),
                "direction": net.get("connection_direction"),
                "public": is_public(dst),
            })
    return rows


def print_by_destination(rows: list[dict], scanned: int) -> None:
    """One line per destination IP:port - the pivot keys for firewall and Shodan lookups."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        groups[(r["dst_ip"], r["dst_port"])].append(r)

    header = f"{'DST IP:PORT':22}  {'PUBLIC':6}  {'ALERTS':6}  {'HOSTS':24}  {'FIRST SEEN (UTC)':19}  {'LAST SEEN (UTC)':19}  DETECTIONS"
    print(header)
    print("-" * len(header))
    for (ip, port), items in sorted(groups.items(), key=lambda kv: (not kv[1][0]["public"], -len(kv[1]))):
        hosts = ", ".join(sorted({str(r["host"]) for r in items}))
        names = ", ".join(sorted({str(r["name"]) for r in items}))
        times = sorted(r["time"] for r in items if r["time"])
        print(f"{f'{ip}:{port}':22}  {'yes' if items[0]['public'] else 'no':6}  "
              f"{len({r['alert_id'] for r in items}):<6}  {hosts[:24]:24}  "
              f"{times[0] if times else '':19}  {times[-1] if times else '':19}  {names}")

    public_ips = sorted({r["dst_ip"] for r in rows if r["public"]})
    print(f"\nScanned {scanned} EDR alerts: {len({r['alert_id'] for r in rows})} with network destinations, "
          f"{len(groups)} unique destinations, {len(public_ips)} public IPs (Shodan candidates)")


def print_network(rows: list[dict], scanned: int) -> None:
    header = f"{'TIME (UTC)':19}  {'SEV':8}  {'DETECTION':28}  {'HOST':18}  {'SRC IP':15}  {'DST IP:PORT':22}  {'PROTO':5}  {'DIR':8}  PUBLIC"
    print(header)
    print("-" * len(header))
    for r in rows:
        dst = f"{r['dst_ip']}:{r['dst_port']}"
        print(f"{r['time']:19}  {str(r['severity']):8}  {str(r['name'])[:28]:28}  {str(r['host'])[:18]:18}  "
              f"{str(r['src_ip']):15}  {dst:22}  {str(r['protocol']):5}  {str(r['direction']):8}  {'yes' if r['public'] else 'no'}")
    alerts_with_net = len({r["alert_id"] for r in rows})
    public_ips = sorted({r["dst_ip"] for r in rows if r["public"]})
    print(f"\nScanned {scanned} EDR alerts: {alerts_with_net} with network destinations, "
          f"{len(rows)} connections, {len(public_ips)} unique public destination IPs")


def print_schema(obj, prefix: str = "") -> None:
    """Print field paths and types only, so no real tenant data is shown."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            print_schema(value, f"{prefix}.{key}" if prefix else key)
    elif isinstance(obj, list):
        print(f"{prefix}[]  list({len(obj)})")
        if obj and isinstance(obj[0], dict):
            print_schema(obj[0], f"{prefix}[0]")
    else:
        print(f"{prefix}  {type(obj).__name__}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--schema", action="store_true", help="show field structure of the latest alert")
    parser.add_argument("--list", type=int, metavar="N", help="list the latest N alerts")
    parser.add_argument("--network", action="store_true", help="show alerts with network destination IPs")
    parser.add_argument("--scan", type=int, default=500, help="how many recent alerts to scan (default 500)")
    parser.add_argument("--public-only", action="store_true", help="only show public (Shodan-able) destinations")
    parser.add_argument("--detail", action="store_true", help="with --network: one row per connection instead of per destination")
    args = parser.parse_args()

    falcon = client()
    if args.network:
        ids = latest_alert_ids(falcon, args.scan)
        alerts = get_alerts(falcon, ids) if ids else []
        rows = network_detections(alerts, args.public_only)
        (print_network if args.detail else print_by_destination)(rows, len(alerts))
    elif args.schema:
        ids = latest_alert_ids(falcon, 1)
        if not ids:
            sys.exit("Authenticated OK, but no EDR alerts found in this tenant.")
        print_schema(get_alerts(falcon, ids)[0])
    elif args.list:
        ids = latest_alert_ids(falcon, args.list)
        for alert in get_alerts(falcon, ids) if ids else []:
            print(alert.get("created_timestamp"), alert.get("severity_name"), alert.get("display_name") or alert.get("name"))
        print(f"{len(ids)} alert(s)")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
