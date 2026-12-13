"""Generate synthetic Palo Alto-style firewall traffic logs and load them into S3 + Athena.

Background traffic is always synthetic (RFC 1918 hosts -> RFC 5737 destinations). With
--from-falcon, the generator also plants firewall sessions that line up with real EDR network
alerts (same host IP, destination, port and time), so the triage agent can be validated end to
end. Planted ground truth is written to data/generated/ (gitignored, contains tenant data).

Usage:
    python -m fta.firewall_gen --from-falcon            # write Parquet to data/lake/firewall/
    python -m fta.firewall_gen --from-falcon --upload   # ...then upload to S3 and create the Athena table
"""

import argparse
import ipaddress
import json
import os
import random
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from itertools import cycle
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[2]
LAKE_DIR = ROOT / "data" / "lake" / "firewall"
TRUTH_FILE = ROOT / "data" / "generated" / "firewall_planted.jsonl"
TABLE = "fta_firewall_traffic"

# Palo Alto traffic log fields (snake_case), trimmed to what triage needs
SCHEMA = pa.schema([
    ("time_generated", pa.timestamp("ms")),
    ("source_address", pa.string()),
    ("source_port", pa.int32()),
    ("destination_address", pa.string()),
    ("destination_port", pa.int32()),
    ("protocol", pa.string()),
    ("application", pa.string()),
    ("action", pa.string()),  # allow / deny / drop / reset-both
    ("rule_name", pa.string()),
    ("source_zone", pa.string()),
    ("destination_zone", pa.string()),
    ("nat_source_address", pa.string()),
    ("bytes_sent", pa.int64()),
    ("bytes_received", pa.int64()),
    ("packets", pa.int64()),
    ("session_end_reason", pa.string()),
    ("device_name", pa.string()),
])

FIREWALL_PUBLIC_IP = "203.0.113.10"  # egress NAT address: source IP is rewritten after the firewall
WEB_DESTINATIONS = [f"192.0.2.{i}" for i in (10, 20, 30, 40, 50)] + [f"198.51.100.{i}" for i in (5, 15, 25)]
BLOCKED_DESTINATIONS = [f"203.0.113.{i}" for i in (66, 99, 150, 201)]
INTERNAL_DNS, FILE_SERVER = "10.20.0.53", "10.20.5.10"

# Expected firewall verdict per planted scenario
SCENARIO_ACTION = {
    "allowed_download": "allowed",
    "allowed_beacon": "allowed",
    "internal_allowed": "allowed",
    "denied": "denied",
    "denied_then_allowed": "mixed",
    "no_record": "none",
}
C2_SCENARIOS = ["allowed_beacon", "denied", "denied_then_allowed", "no_record"]


def session(rng, ts, src, dst, dport, *, action="allow", app="ssl", rule="allow-outbound-web",
            proto="tcp", sent=None, received=None, internal=False) -> dict:
    denied = action != "allow"
    return {
        "time_generated": ts,
        "source_address": src,
        "source_port": rng.randint(49152, 65535),
        "destination_address": dst,
        "destination_port": dport,
        "protocol": proto,
        "application": "not-applicable" if denied else app,
        "action": action,
        "rule_name": rule,
        "source_zone": "trust",
        "destination_zone": "servers" if internal else "untrust",
        "nat_source_address": "" if internal or denied else FIREWALL_PUBLIC_IP,
        "bytes_sent": 74 if denied else (sent if sent is not None else rng.randint(500, 8000)),
        "bytes_received": 0 if denied else (received if received is not None else rng.randint(2000, 90000)),
        "packets": 1 if denied else rng.randint(6, 120),
        "session_end_reason": "policy-deny" if denied else rng.choice(["tcp-fin", "tcp-fin", "aged-out"]),
        "device_name": "fw-core-01" if internal else "fw-edge-01",
    }


def background_hour(rng, hosts: list[str], hour_start: datetime) -> list[dict]:
    """Normal traffic for one hour: web/SaaS, DNS, file shares, and some blocked attempts."""
    busy = 8 <= hour_start.hour < 18
    rows = []
    for host in hosts:
        for _ in range(rng.randint(10, 40) if busy else rng.randint(2, 8)):
            ts = hour_start + timedelta(seconds=rng.randint(0, 3599))
            kind = rng.random()
            if kind < 0.70:
                rows.append(session(rng, ts, host, rng.choice(WEB_DESTINATIONS), 443))
            elif kind < 0.85:
                rows.append(session(rng, ts, host, INTERNAL_DNS, 53, app="dns", proto="udp",
                                    rule="allow-internal-dns", sent=80, received=160, internal=True))
            elif kind < 0.95:
                rows.append(session(rng, ts, host, FILE_SERVER, 445, app="ms-ds-smb",
                                    rule="allow-internal-fileshare", internal=True))
            else:
                rows.append(session(rng, ts, host, rng.choice(BLOCKED_DESTINATIONS),
                                    rng.choice([8080, 4444, 6667, 23]), action="deny",
                                    rule="block-nonstandard-ports"))
    return rows


def planted_sessions(rng, scenario: str, src: str, dst: str, dport: int, t: datetime) -> list[dict]:
    """Firewall sessions for one EDR network event at time t."""
    every_150s = lambda start, end: [t + timedelta(seconds=s + rng.randint(-10, 10))  # noqa: E731
                                     for s in range(start, end, 150)]
    if scenario == "allowed_download":
        return [session(rng, t + timedelta(seconds=rng.randint(0, 3)), src, dst, dport,
                        sent=rng.randint(800, 2000), received=rng.randint(50_000, 2_000_000))]
    if scenario == "internal_allowed":
        return [session(rng, t, src, dst, dport, app="ldap" if dport == 389 else "msrpc",
                        rule="allow-internal-ad", internal=True)]
    if scenario == "allowed_beacon":  # regular small check-ins through an over-permissive rule
        return [session(rng, ts, src, dst, dport, app="unknown-tcp", rule="allow-outbound-any",
                        sent=rng.randint(300, 600), received=rng.randint(200, 1500))
                for ts in [t, *every_150s(-2700, 2700)]]
    if scenario == "denied":
        return [session(rng, ts, src, dst, dport, action="deny", rule="block-nonstandard-ports")
                for ts in [t, *every_150s(-1800, 1800)]]
    if scenario == "denied_then_allowed":  # blocked first, then a policy change lets it through
        denied = [session(rng, ts, src, dst, dport, action="deny", rule="block-nonstandard-ports")
                  for ts in every_150s(-3600, -600)]
        allowed = [session(rng, ts, src, dst, dport, app="unknown-tcp", rule="temp-allow-tcp-8080",
                           sent=rng.randint(300, 600), received=rng.randint(200, 1500))
                   for ts in [t, *every_150s(-600, 2700)]]
        return denied + allowed
    return []  # no_record: traffic never crossed this firewall


def edr_events() -> list[dict]:
    """Real EDR network events from Falcon (one row per alert connection)."""
    from fta.falcon import client, get_alerts, latest_alert_ids, network_detections

    falcon = client()
    rows = network_detections(get_alerts(falcon, latest_alert_ids(falcon, 500)), public_only=False)
    return [r for r in rows if not ipaddress.ip_address(r["dst_ip"]).is_multicast]


def same_subnet(a: str, b: str, prefix: int = 24) -> bool:
    return ipaddress.ip_address(b) in ipaddress.ip_network(f"{a}/{prefix}", strict=False)


def plan_scenarios(rng, events: list[dict]) -> list[dict]:
    """Group events by (host, destination) and give each group one firewall scenario."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in events:
        groups[(e["src_ip"], e["dst_ip"], int(e["dst_port"]))].append(e)

    c2 = C2_SCENARIOS[:]
    rng.shuffle(c2)
    c2_cycle = cycle(c2)
    plans = []
    for (src, dst, dport), items in sorted(groups.items()):
        if same_subnet(src, dst):
            scenario = "no_record"  # same-subnet traffic is switched locally and never crosses the firewall
        elif ipaddress.ip_address(dst).is_private:
            scenario = "internal_allowed"
        elif dport == 443:
            scenario = "allowed_download"
        else:
            scenario = next(c2_cycle)  # non-standard ports (8080, 4444): the interesting C2 cases
        times = sorted({datetime.fromisoformat(i["time"]) for i in items})
        # one anchor per distinct hour, so repeated alerts don't stack duplicate beacons
        anchors = sorted({t.replace(minute=0, second=0): t for t in times}.values())
        plans.append({
            "src_ip": src, "dst_ip": dst, "dst_port": dport, "scenario": scenario,
            "expected_action": SCENARIO_ACTION[scenario],
            "host": items[0]["host"], "alert_ids": sorted({i["alert_id"] for i in items}),
            "anchors": anchors,
        })
    return plans


def generate(seed: int, from_falcon: bool) -> dict:
    rng = random.Random(seed)
    events = edr_events() if from_falcon else []
    plans = plan_scenarios(rng, events)

    planted: dict[tuple, list[dict]] = defaultdict(list)
    for plan in plans:
        plan["planted_rows"] = 0
        for t in plan["anchors"]:
            for row in planted_sessions(rng, plan["scenario"], plan["src_ip"], plan["dst_ip"],
                                        plan["dst_port"], t):
                planted[(row["time_generated"].date(), row["time_generated"].hour)].append(row)
                plan["planted_rows"] += 1

    if planted:
        first, last = min(planted)[0], max(planted)[0]
    else:
        last = datetime(2026, 12, 1).date()
        first = last - timedelta(days=6)
    first -= timedelta(days=1)
    last += timedelta(days=1)

    hosts = sorted({p["src_ip"] for p in plans} | {f"10.20.1.{i}" for i in range(10, 35)})
    total_rows = raw_bytes = parquet_bytes = partitions = 0
    day = first
    while day <= last:
        for hour in range(24):
            hour_start = datetime(day.year, day.month, day.day, hour)
            rows = background_hour(rng, hosts, hour_start) + planted.get((day, hour), [])
            rows.sort(key=lambda r: r["time_generated"])  # sorted rows give tighter row-group stats
            path = LAKE_DIR / f"dt={day:%Y-%m-%d}" / f"hour={hour:02d}" / "part-0.parquet"
            path.parent.mkdir(parents=True, exist_ok=True)
            pq.write_table(pa.Table.from_pylist(rows, schema=SCHEMA), path, compression="snappy")
            total_rows += len(rows)
            raw_bytes += sum(len(json.dumps(r, default=str)) + 1 for r in rows)  # JSONL equivalent
            parquet_bytes += path.stat().st_size
            partitions += 1
        day += timedelta(days=1)

    TRUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    with TRUTH_FILE.open("w") as f:
        for plan in plans:
            f.write(json.dumps({**plan, "anchors": [a.isoformat() for a in plan["anchors"]]}) + "\n")

    days = (last - first).days + 1
    print(f"Wrote {total_rows:,} rows in {partitions} partitions ({first} .. {last}) to {LAKE_DIR}")
    print(f"Raw JSONL {raw_bytes / 1e6:.1f} MB -> Parquet {parquet_bytes / 1e6:.1f} MB "
          f"(compression {raw_bytes / parquet_bytes:.1f}x, {parquet_bytes / days / 1e6:.2f} MB/day)")
    if plans:
        counts = defaultdict(int)
        for p in plans:
            counts[p["scenario"]] += 1
        print(f"Planted {len(plans)} EDR-matched destinations: " +
              ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        print(f"Ground truth: {TRUTH_FILE}")
    return {"first": first, "last": last}


def upload_and_create_table() -> None:
    import boto3

    from fta.athena import run_query, settings

    cfg = settings()
    bucket = os.environ.get("FTA_S3_BUCKET") or sys.exit("Set FTA_S3_BUCKET in .env")
    prefix = os.environ.get("FTA_FIREWALL_PREFIX", "firewall").strip("/")

    s3 = boto3.client("s3", region_name=cfg["region"])
    files = sorted(LAKE_DIR.rglob("*.parquet"))
    for i, path in enumerate(files, 1):
        s3.upload_file(str(path), bucket, f"{prefix}/{path.relative_to(LAKE_DIR).as_posix()}")
        if i % 100 == 0 or i == len(files):
            print(f"  uploaded {i}/{len(files)}")

    run_query(table_ddl(cfg["database"], bucket, prefix), cfg)
    print(f"Athena table ready: {cfg['database']}.{TABLE} -> s3://{bucket}/{prefix}/")


def table_ddl(database: str, bucket: str, prefix: str) -> str:
    location = f"s3://{bucket}/{prefix}/"
    columns = ",\n  ".join(f"`{f.name}` {athena_type(f.type)}" for f in SCHEMA)
    # Partition projection: Athena computes partitions from the path template, so no
    # MSCK REPAIR / crawler is needed and WHERE dt/hour predicates prune S3 reads.
    return f"""CREATE EXTERNAL TABLE IF NOT EXISTS `{database}`.`{TABLE}` (
  {columns}
)
PARTITIONED BY (`dt` string, `hour` string)
STORED AS PARQUET
LOCATION '{location}'
TBLPROPERTIES (
  'projection.enabled'='true',
  'projection.dt.type'='date',
  'projection.dt.format'='yyyy-MM-dd',
  'projection.dt.range'='2026-01-01,NOW',
  'projection.hour.type'='integer',
  'projection.hour.range'='0,23',
  'projection.hour.digits'='2',
  'storage.location.template'='{location}dt=${{dt}}/hour=${{hour}}/'
);"""


def athena_type(t: pa.DataType) -> str:
    return {pa.timestamp("ms"): "timestamp", pa.int32(): "int", pa.int64(): "bigint"}.get(t, "string")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--from-falcon", action="store_true", help="plant sessions matching real EDR alerts")
    parser.add_argument("--upload", action="store_true", help="upload to S3 and create the Athena table")
    parser.add_argument("--print-ddl", action="store_true", help="print the Athena CREATE TABLE (for manual setup)")
    args = parser.parse_args()

    from fta.falcon import load_env
    load_env()
    if args.print_ddl:
        print(table_ddl(os.environ["FTA_ATHENA_DATABASE"], os.environ["FTA_S3_BUCKET"],
                        os.environ.get("FTA_FIREWALL_PREFIX", "firewall").strip("/")))
        return
    generate(args.seed, args.from_falcon)
    if args.upload:
        upload_and_create_table()


if __name__ == "__main__":
    main()
