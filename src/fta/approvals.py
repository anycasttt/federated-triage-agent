"""Human approval queue. Proposed actions are recorded here and never executed.

Usage:
    python -m fta.approvals list
    python -m fta.approvals approve <id>
    python -m fta.approvals reject <id>
"""

import argparse
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
QUEUE = ROOT / "data" / "approvals" / "queue.jsonl"
ALLOWED_ACTIONS = set(yaml.safe_load((ROOT / "config" / "harness.yaml").read_text())["policy"]["allowed_actions"])


def load() -> list[dict]:
    if not QUEUE.exists():
        return []
    return [json.loads(line) for line in QUEUE.read_text().splitlines() if line.strip()]


def save(entries: list[dict]) -> None:
    QUEUE.parent.mkdir(parents=True, exist_ok=True)
    QUEUE.write_text("".join(json.dumps(e) + "\n" for e in entries))


def propose(alert_id: str, action_type: str, target: str, rationale: str) -> str:
    """Queue one proposed action and return its ID. There is no code path that executes it."""
    if action_type not in ALLOWED_ACTIONS:
        raise ValueError(f"action {action_type!r} is not on the allow-list")
    if not target:
        raise ValueError("a proposed action needs a target")
    entries = load()
    for e in entries:  # re-running triage must not stack duplicate proposals
        if (e["alert_id"], e["action_type"], e["target"], e["status"]) == (alert_id, action_type, target, "pending"):
            return e["id"]
    entry = {
        "id": uuid.uuid4().hex[:8],
        "alert_id": alert_id,
        "action_type": action_type,
        "target": target,
        "rationale": rationale,
        "status": "pending",
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    save(entries + [entry])
    return entry["id"]


def decide(entry_id: str, status: str) -> None:
    entries = load()
    for e in entries:
        if e["id"] == entry_id:
            e["status"] = status
            e["decided_at"] = datetime.now(UTC).isoformat(timespec="seconds")
            save(entries)
            print(f"{entry_id}: {status} (recorded only; nothing was executed)")
            return
    raise SystemExit(f"No proposal with id {entry_id}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("command", choices=["list", "approve", "reject"])
    parser.add_argument("id", nargs="?")
    args = parser.parse_args()

    if args.command == "list":
        entries = load()
        for e in entries:
            print(f"{e['id']}  {e['status']:8}  {e['action_type']:22} {e['target'] or '-':18} "
                  f"{(e['rationale'] or '')[:70]}")
        print(f"{sum(e['status'] == 'pending' for e in entries)} pending, {len(entries)} total")
    elif not args.id:
        parser.error(f"{args.command} needs an id")
    else:
        decide(args.id, "approved" if args.command == "approve" else "rejected")


if __name__ == "__main__":
    main()
