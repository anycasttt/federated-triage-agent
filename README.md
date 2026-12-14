# Federated Triage Agent

[![CI](https://github.com/anycasttt/federated-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/anycasttt/federated-triage-agent/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Triage EDR alerts against firewall logs that never went into the SIEM.

SIEM licences are priced by ingest volume, so high-volume telemetry like firewall traffic logs
is often dropped. This project keeps those logs in cheap object storage (S3, as partitioned
Parquet) and queries them **only when an alert needs them**, through Athena, inside a tight
time window. For each EDR alert it answers: *did this connection cross the firewall, and was it
allowed or denied?* It then asks Shodan what the destination is, reaches a verdict, and queues
any containment action for a human. Nothing is ever executed automatically.

## Why I built this

SIEM tools charge by how much data you send them. Firewall logs are huge, so many teams don't send them at all. But when an alert fires, those logs answer a key question: did the connection get out, and did the firewall allow it or block it?

So I kept the firewall logs in cheap cloud storage and only search them when an alert needs it. Today an analyst does this by hand: open the alert, find the IP, search the firewall logs, then look up the destination. An agent can do these steps for them.

The hard part was making it safe. The agent can't write its own queries or search unlimited data. It can only ask for a small, time-limited lookup. It checks the destination with Shodan, but with a limit on calls. It treats text from the internet as data, not instructions. And it never takes action by itself: it only suggests actions for a person to approve. I tested it on real systems, but everything in this repo is made-up data.

## How it works

```mermaid
flowchart LR
    EDR["EDR alert<br/>(connector: Falcon Alerts API)"] --> T["Triage<br/>Claude agent or rules"]
    T -- "src/dst IP, port, ±15 min" --> FW["query_firewall_logs<br/>(bounded, parameterised)"]
    FW --> ATH["Athena"] --> S3[("S3: firewall/dt=/hour=/<br/>Parquet")]
    T -- "public destination IP" --> SH["Shodan MCP client<br/>(allow-list, cap, cache)"]
    SH --> MCP["Shodan MCP server"]
    T --> V["Verdict<br/>true_positive · benign · needs_human"]
    T --> Q["Approval queue<br/>(never executes)"]
```

1. **Alert:** fetch the EDR alert and pull out every network connection (host IP, destination,
   port, time).
2. **Firewall:** for each connection, query Athena for a ±15-minute window. Result: `allowed`,
   `denied`, `mixed` (denied, then allowed) or `none`, with counts, bytes and rule names.
3. **Shodan:** look up public destinations through an MCP server: open ports, banners,
   organisation, tags, and risk signals such as C2-framework-like certificates.
4. **Verdict:** combine the evidence into a structured verdict with reasoning. Two deciders use
   the same bounded tools:
   - **`make agent`**: a Claude tool-use loop. Claude chooses the lookups and weighs the
     evidence; it returns the verdict through a `submit_verdict` tool with a strict schema.
   - **`make triage`**: fixed rules. No model, and it serves as the baseline for comparison.
5. **Actions:** containment proposals (isolate host, block IP) go to a queue that only records
   a human's decision.

### Example output

An IOC alert whose connection was blocked at first, then let through by a temporary rule.
This is real output from the rule-based decider (`make triage`), run on synthetic inputs
(documentation-range IPs and a hand-written Shodan fixture):

```text
=== wkstn-014: IntelExecuteHigh (High), file invoice_viewer.exe

Evidence and reasoning:
  - EDR: IntelExecuteHigh (High) - known-bad indicator match
  - Firewall 10.20.1.14 -> 203.0.113.48:4444: mixed: 2 denied, then 11 allowed, 5,001 B out
    (rules: block-nonstandard-ports, temp-allow-tcp-4444)
  - Shodan 203.0.113.48: Amazon.com, Inc., ports [22, 4444], tags ['cloud'],
    risk signals ['c2_framework_default_port', 'metasploit_like']
  - Traffic was denied first and later allowed: a rule change let it through
  - Known-bad activity reached an external host through the firewall

VERDICT: TRUE_POSITIVE  severity=critical  confidence=0.85  injection_suspected=False

Proposed actions (queued for human approval, not executed):
  isolate_host -> wkstn-014: Malicious activity reached an external host
  block_ip_on_firewall -> 203.0.113.48: Destination reached by flagged host
```

A live run also prints a queue ID for each action and the cost: Athena lookups, bytes scanned,
and Shodan calls and cache hits. The full verdict is also written as JSON (verdict, severity,
confidence, firewall evidence, Shodan enrichment, reasoning, proposed actions) to `traces/`.

## Design choices

| Choice | Why |
|---|---|
| **No free-form SQL.** The caller passes a window and IP/port; code builds the query and sends values as Athena execution parameters | A model or attacker can't scan the whole bucket or inject SQL |
| **Hard bounds before any query runs:** max 6-hour window, at least one IP filter, per-query byte budget | Cold-storage queries are billed by bytes scanned |
| **`dt=`/`hour=` partitions with Athena partition projection** | A 1-hour lookup scanned 26.7 KB; the same query over the whole table scanned 6.9 MB (257x) |
| **Shodan through MCP, with our own policy in front:** read-only tools only (`search` blocked), public IPs only, 3 calls per alert, 7-day cache | Shodan credits are limited, and the server offers tools the agent shouldn't use |
| **Untrusted-data wrapping.** Banners, titles and command lines are truncated, delimited and escaped | Whoever runs the remote host controls that text, so it is a prompt-injection channel |
| **Actions are only ever proposed** | Containment decisions stay with a person |
| **Safety lives in code, not in the prompt.** Strict tool schemas, re-validated arguments, an injection detector the model can't override, escalation-only actions once injection is seen | A prompt can be talked out of a rule; code can't |
| **The agent stops instead of guessing.** Caps on model turns (12) and cost ($0.50 per alert); hitting one returns `needs_human` | A runaway loop or a stuck model hands the alert to a person |

**The denied-traffic rule (S2):** a denied C2 attempt is a `true_positive` (contained) when
Shodan shows C2-like infrastructure, and `needs_human` when Shodan can't confirm it.

## Status

| Part | State |
|---|---|
| EDR alerts from the Falcon Alerts API | Working |
| Synthetic firewall log generator, S3/Athena table | Working |
| Bounded firewall lookup with partition pruning | Working |
| Shodan MCP client (live server and offline fixtures) | Working |
| Rule-based verdict + approval queue | Working |
| CI: lint and tests on Python 3.11–3.13, secret scan | Working |
| Claude tool-use loop (`make agent`): harness tested offline with a scripted model | Built; not yet run against the live API |
| Offline `make demo` (sample alert, local query engine) | Next |
| Labelled eval set, Claude vs rule baseline | Next |

## Requirements

- **Python 3.11 or newer.** `make setup` picks the newest `python3.11`+ on your PATH; override
  with `make setup PYTHON=/path/to/python3`.
- **Nothing else for the offline steps.** Tests and data generation need no accounts or network.
- **For live triage:** an EDR alert source, firewall logs in S3 with Athena, and optionally a
  Shodan MCP server reachable over HTTPS. The included EDR connector reads the CrowdStrike Falcon
  Alerts API (`src/fta/falcon.py`); another EDR needs a connector that returns the same fields.
- **For the Claude agent:** an Anthropic API key (`ANTHROPIC_API_KEY`). The rule-based
  `make triage` doesn't need one.

## Quick start (offline, no credentials)

```bash
make setup
make test      # 55 tests, incl. the agent loop against a scripted model (no API key needed)
make data      # synthetic firewall logs -> data/lake/firewall/
```

## Running against real systems

1. Copy `.env.example` to `.env` and fill in the EDR connector, AWS, Shodan MCP and (for the
   agent) Anthropic settings.
2. Generate logs and upload `data/lake/firewall/` to `s3://<bucket>/firewall/`.
3. Create the Athena table with the SQL from `make upload-ddl`.
4. Triage one alert:

```bash
make agent  ALERT=<alert id> LIVE=1        # Claude decides (needs ANTHROPIC_API_KEY)
make triage ALERT=<alert id> LIVE=1        # fixed rules, no model
make approvals                             # review the queued actions
```

Use a **read-only** AWS identity: Athena query permissions on one workgroup, Glue read on one
database, S3 read on the log prefix, and write on the Athena results prefix only.

## Configuration

| File | Controls |
|---|---|
| `config/harness.yaml` | Firewall lookup bounds and budgets, Shodan call cap and cache, allowed actions, injection patterns |
| `config/mcp_shodan.yaml` | Shodan MCP connection, tool-name mapping, tool allow-list, response trimming |
| `config/models.yaml` | Claude model IDs and prices, and the agent's turn, cost and token caps |
| `.env` | Credentials and resource names (see `.env.example`) |

`docs/design.md` is the original design. Its first table lists what was built differently.

## Data

All data in this repository is synthetic. Internal hosts use RFC 1918 addresses, and external
hosts use the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`). The Shodan responses in `data/fixtures/shodan/` are hand-written in the shape
of real responses. Anything produced at runtime (generated logs, traces, the approval queue,
the Shodan cache) is gitignored.

This is an independent project. It is not affiliated with or endorsed by CrowdStrike, AWS or
Shodan.

## Licence

MIT

---

*Enrichment data from [Shodan](https://www.shodan.io).*
