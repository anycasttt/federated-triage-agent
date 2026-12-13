"""query_firewall_logs: bounded firewall lookup against Athena.

The model never writes SQL. It supplies a time window and IP/port filters; this module
validates them, enforces the window and scan caps from config/harness.yaml, adds dt/hour
partition predicates so Athena only reads the hours in the window, and returns a summary.

Usage:
    python -m fta.firewall --alert <composite_id>        # pivot from a Falcon EDR alert (±15 min)
    python -m fta.firewall --src 10.20.1.14 --dst 203.0.113.77 --port 8080 \\
        --start 2026-12-09T11:30:00 --end 2026-12-09T12:00:00
"""

import argparse
import ipaddress
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import yaml
from botocore.exceptions import BotoCoreError, ClientError

from fta.athena import AthenaError, firewall_location, run_query, settings
from fta.falcon import is_public, load_env

CONFIG = yaml.safe_load((Path(__file__).resolve().parents[2] / "config" / "harness.yaml").read_text())["query"]
MAX_WINDOW = timedelta(hours=CONFIG["max_window_hours"])
DEFAULT_PAD = timedelta(minutes=CONFIG["default_window_minutes"])
MAX_BYTES_PER_QUERY = CONFIG["max_bytes_per_query"]
MAX_BYTES_PER_ALERT = CONFIG["max_bytes_per_alert"]
MAX_QUERIES_PER_ALERT = CONFIG["max_queries_per_alert"]
MAX_SAMPLE_ROWS = 50
DEFAULT_SAMPLE_ROWS = 20


class PolicyError(ValueError):
    """Raised when a request breaks a query bound; returned to the model as a structured error."""


def parse_utc(value: str) -> datetime:
    """ISO 8601 -> naive UTC. Logs are stored in UTC, so an offset is converted, not dropped."""
    t = datetime.fromisoformat(value.strip().removesuffix("Z").removesuffix("z"))
    return t.astimezone(UTC).replace(tzinfo=None) if t.tzinfo else t


def validate(start: str, end: str, src_ip: str | None, dst_ip: str | None,
             dst_port: int | None, limit: int) -> tuple[datetime, datetime]:
    try:
        t0, t1 = parse_utc(start), parse_utc(end)
    except (ValueError, AttributeError) as err:
        raise PolicyError(f"start/end must be ISO 8601 timestamps: {err}") from None
    if t1 <= t0:
        raise PolicyError("end must be after start")
    if t1 - t0 > MAX_WINDOW:
        raise PolicyError(f"window {t1 - t0} exceeds the {MAX_WINDOW} maximum")
    if not (src_ip or dst_ip):
        raise PolicyError("at least one of src_ip or dst_ip is required")
    for ip in (src_ip, dst_ip):
        if ip:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                raise PolicyError(f"not a valid IP address: {ip!r}") from None
    if dst_port is not None and not 0 < dst_port < 65536:
        raise PolicyError(f"dst_port out of range: {dst_port}")
    if not 0 < limit <= MAX_SAMPLE_ROWS:
        raise PolicyError(f"limit must be 1..{MAX_SAMPLE_ROWS}")
    return t0, t1


def partitions(t0: datetime, t1: datetime) -> list[tuple[str, str]]:
    hour = t0.replace(minute=0, second=0, microsecond=0)
    out = []
    while hour <= t1:
        out.append((f"{hour:%Y-%m-%d}", f"{hour:%H}"))
        hour += timedelta(hours=1)
    return out


def estimate_bytes(parts: list[tuple[str, str]], cfg: dict) -> int:
    """Size of the Parquet files in the touched partitions: the most one query can read."""
    s3 = boto3.client("s3", region_name=cfg["region"])
    bucket, prefix = firewall_location()  # same normalisation as the uploader, so the budget can't be dodged
    return sum(obj["Size"]
               for dt, hour in parts
               for obj in s3.list_objects_v2(Bucket=bucket, Prefix=f"{prefix}/dt={dt}/hour={hour}/").get("Contents", []))


class AlertBudget:
    """Per-alert caps from harness.yaml: number of lookups and total bytes scanned."""

    def __init__(self):
        self.queries = 0
        self.bytes_scanned = 0

    def check(self, estimate: int) -> None:
        if self.queries >= MAX_QUERIES_PER_ALERT:
            raise PolicyError(f"query cap reached ({MAX_QUERIES_PER_ALERT} firewall lookups per alert)")
        if self.bytes_scanned + estimate > MAX_BYTES_PER_ALERT:
            raise PolicyError(f"lookup could take this alert past its {MAX_BYTES_PER_ALERT:,}-byte scan budget "
                              f"({self.bytes_scanned:,} used, up to {estimate:,} more)")

    def record(self, scanned: int) -> None:
        self.queries += 1
        self.bytes_scanned += scanned


def query_firewall_logs(start_time: str, end_time: str, src_ip: str | None = None,
                        dst_ip: str | None = None, dst_port: int | None = None,
                        limit: int = DEFAULT_SAMPLE_ROWS, budget: AlertBudget | None = None) -> dict:
    t0, t1 = validate(start_time, end_time, src_ip, dst_ip, dst_port, limit)
    cfg = settings()
    table = os.environ.get("FTA_ATHENA_TABLE", "fta_firewall_traffic")
    parts = partitions(t0, t1)

    estimate = estimate_bytes(parts, cfg)
    if estimate > MAX_BYTES_PER_QUERY:
        raise PolicyError(f"query would read ~{estimate:,} bytes, over the {MAX_BYTES_PER_QUERY:,} per-query budget")
    if budget:
        budget.check(2 * estimate)  # each lookup runs an aggregate and a sample query

    # Every value is validated above (IPs parsed, port is int, times parsed) and passed as an
    # Athena execution parameter, never pasted into the SQL text.
    by_day: dict[str, list[str]] = {}
    for dt, hour in parts:
        by_day.setdefault(dt, []).append(hour)
    partition_sql = " OR ".join(f"(dt = '{dt}' AND hour IN ({', '.join(repr(h) for h in hours)}))"
                                for dt, hours in by_day.items())  # dt/hour come from our own datetimes
    where = [f"({partition_sql})", "time_generated BETWEEN CAST(? AS timestamp) AND CAST(? AS timestamp)"]
    params = [f"'{t0:%Y-%m-%d %H:%M:%S}'", f"'{t1:%Y-%m-%d %H:%M:%S}'"]
    for column, value in (("source_address", src_ip), ("destination_address", dst_ip)):
        if value:
            where.append(f"{column} = ?")
            params.append(f"'{value}'")
    if dst_port is not None:
        where.append("destination_port = ?")
        params.append(str(int(dst_port)))
    where_sql = " AND ".join(where)

    agg, scanned_agg = run_query(f"""
SELECT count(*) FILTER (WHERE action = 'allow'),
       count(*) FILTER (WHERE action <> 'allow'),
       coalesce(sum(bytes_sent), 0), coalesce(sum(bytes_received), 0),
       min(time_generated), max(time_generated),
       array_join(array_agg(DISTINCT rule_name), ', ')
FROM "{table}" WHERE {where_sql}""", cfg, params=params)
    samples, scanned_samples = run_query(f"""
SELECT time_generated, source_address, destination_address, destination_port, action,
       rule_name, application, bytes_sent, bytes_received, session_end_reason
FROM "{table}" WHERE {where_sql} ORDER BY time_generated LIMIT {int(limit)}""", cfg, params=params)

    allowed, denied, sent, received, first, last, rules = agg[1]
    allowed, denied = int(allowed), int(denied)
    if budget:
        budget.record(scanned_agg + scanned_samples)
    summary = "none" if allowed + denied == 0 else "allowed" if denied == 0 else "denied" if allowed == 0 else "mixed"
    header, *rows = samples
    return {
        "match": allowed + denied > 0,
        "action_summary": summary,
        "allowed_count": allowed,
        "denied_count": denied,
        "bytes_out": int(sent),
        "bytes_in": int(received),
        "first_seen": first or None,
        "last_seen": last or None,
        "rules_hit": rules or None,
        "window": {"start": t0.isoformat(), "end": t1.isoformat()},
        "sample_rows": [dict(zip(header, r, strict=True)) for r in rows],
        "partitions_read": len(parts),
        "bytes_scanned": scanned_agg + scanned_samples,  # summed over both queries (aggregate + samples)
        "partition_bytes": estimate,  # Parquet size of the touched partitions; caps each query, not the sum
    }


def pivot_from_alert(alert_id: str) -> list[dict]:
    """One firewall lookup per network connection in the alert, ±default window around it."""
    from fta.falcon import client, get_alerts, network_detections

    alerts = get_alerts(client(), [alert_id])
    if not alerts:
        sys.exit(f"Alert not found: {alert_id}")
    lookups = []
    for conn in network_detections(alerts, public_only=False):
        t = datetime.fromisoformat(conn["time"])
        lookups.append({**conn, "start": (t - DEFAULT_PAD).isoformat(), "end": (t + DEFAULT_PAD).isoformat()})
    return lookups


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--alert", help="Falcon alert composite_id to pivot from")
    parser.add_argument("--src")
    parser.add_argument("--dst")
    parser.add_argument("--port", type=int)
    parser.add_argument("--start")
    parser.add_argument("--end")
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()
    load_env()

    if args.alert:
        lookups = pivot_from_alert(args.alert)
    elif args.start and args.end:
        lookups = [{"src_ip": args.src, "dst_ip": args.dst, "dst_port": args.port,
                    "start": args.start, "end": args.end}]
    else:
        parser.print_help()
        return

    budget = AlertBudget()
    for lk in lookups:
        print(f"\n=== {lk.get('host', '')} {lk['src_ip']} -> {lk['dst_ip']}:{lk['dst_port']}  "
              f"window {lk['start']} .. {lk['end']}  (public dst: {is_public(lk['dst_ip'] or '')})")
        try:
            result = query_firewall_logs(lk["start"], lk["end"], lk["src_ip"], lk["dst_ip"],
                                         int(lk["dst_port"]) if lk["dst_port"] else None, args.limit, budget)
        except PolicyError as err:
            print(json.dumps({"error": "policy_violation", "reason": str(err)}, indent=2))
            continue
        except (AthenaError, ClientError, BotoCoreError) as err:
            print(json.dumps({"error": "query_failed", "reason": str(err)}, indent=2))
            continue
        print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
