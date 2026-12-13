"""Query firewall logs in S3 through AWS Athena.

Usage:
    python -m fta.athena --check            # verify credentials and list tables
    python -m fta.athena --describe TABLE   # show columns, partitions and storage format
"""

import argparse
import os
import sys
import time

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from fta.falcon import load_env


class AthenaError(RuntimeError):
    """A query failed, was cancelled or timed out. Raised (not exited) so one bad lookup
    doesn't end a whole triage run."""


def firewall_location() -> tuple[str, str]:
    """(bucket, prefix) of the firewall logs, normalised the same way for upload and lookup."""
    load_env()
    bucket = os.environ.get("FTA_S3_BUCKET")
    if not bucket:
        sys.exit("Set FTA_S3_BUCKET in .env first")
    return bucket, (os.environ.get("FTA_FIREWALL_PREFIX") or "firewall").strip("/")


def settings() -> dict:
    load_env()
    missing = [k for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "FTA_ATHENA_DATABASE",
                           "FTA_ATHENA_WORKGROUP", "FTA_ATHENA_OUTPUT") if not os.environ.get(k)]
    if missing:
        sys.exit(f"Set these in .env first: {', '.join(missing)}")
    return {
        "region": os.environ.get("AWS_REGION") or "us-east-1",  # .env.example ships it blank
        "database": os.environ["FTA_ATHENA_DATABASE"],
        "workgroup": os.environ["FTA_ATHENA_WORKGROUP"],
        "output": os.environ["FTA_ATHENA_OUTPUT"],
    }


def run_query(sql: str, cfg: dict, timeout_s: int = 60,
              params: list[str] | None = None) -> tuple[list[list[str]], int]:
    """Run one Athena query; return (rows, bytes_scanned). First row is the header for SELECTs.

    params fill the ? placeholders in order (Athena execution parameters).
    """
    athena = boto3.client("athena", region_name=cfg["region"])
    request = {
        "QueryString": sql,
        "QueryExecutionContext": {"Database": cfg["database"]},
        "WorkGroup": cfg["workgroup"],
        "ResultConfiguration": {"OutputLocation": cfg["output"]},
    }
    if params:
        request["ExecutionParameters"] = params
    qid = athena.start_query_execution(**request)["QueryExecutionId"]

    deadline = time.time() + timeout_s
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        state = execution["Status"]["State"]
        if state in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        if time.time() > deadline:
            athena.stop_query_execution(QueryExecutionId=qid)
            raise AthenaError(f"Query timed out after {timeout_s}s and was cancelled")
        time.sleep(1)

    if state != "SUCCEEDED":
        raise AthenaError(f"Query {state}: {execution['Status'].get('StateChangeReason')}")

    rows = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        for row in page["ResultSet"]["Rows"]:
            rows.append([col.get("VarCharValue", "") for col in row["Data"]])
    return rows, execution["Statistics"].get("DataScannedInBytes", 0)


def check(cfg: dict) -> None:
    identity = boto3.client("sts", region_name=cfg["region"]).get_caller_identity()
    print(f"Authenticated as: {identity['Arn']}")
    rows, _ = run_query(f"SHOW TABLES IN `{cfg['database']}`", cfg)
    print(f"Tables in {cfg['database']}:")
    for row in rows:
        print(f"  {row[0]}")


def describe(cfg: dict, table: str) -> None:
    rows, _ = run_query(f"SHOW CREATE TABLE `{cfg['database']}`.`{table}`", cfg)
    print("\n".join(row[0] for row in rows))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--check", action="store_true", help="verify credentials and list tables")
    parser.add_argument("--describe", metavar="TABLE", help="show a table's columns and partitions")
    args = parser.parse_args()

    cfg = settings()
    try:
        if args.check:
            check(cfg)
        elif args.describe:
            describe(cfg, args.describe)
        else:
            parser.print_help()
    except (ClientError, BotoCoreError, AthenaError) as err:
        sys.exit(f"AWS error: {err}")


if __name__ == "__main__":
    main()
