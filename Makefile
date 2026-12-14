.PHONY: setup test lint data upload-ddl triage agent approvals clean

PY ?= .venv/bin/python
SEED ?= 42
export PYTHONPATH := src

# Use the newest python3.x on PATH that is 3.11+, or set PYTHON=/path/to/python3
PYTHON ?= $(shell for p in python3.13 python3.12 python3.11 python3; do \
	command -v $$p >/dev/null 2>&1 && $$p -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null \
	&& { echo $$p; break; }; done)

setup:
	@test -n "$(PYTHON)" || { echo "Python 3.11 or newer is required (set PYTHON=/path/to/python3)"; exit 1; }
	$(PYTHON) -m venv .venv
	$(PY) -m pip install -e ".[dev]"

test:
	$(PY) -m pytest -q

lint:
	$(PY) -m ruff check src tests

# Synthetic firewall logs (background only) -> data/lake/firewall/
data:
	$(PY) -m fta.firewall_gen --seed $(SEED)

# Print the Athena CREATE TABLE for the uploaded logs
upload-ddl:
	$(PY) -m fta.firewall_gen --print-ddl

# make triage ALERT=<falcon composite_id> [LIVE=1]
triage:
	@test -n "$(ALERT)" || { echo "Usage: make triage ALERT=<falcon composite_id> [LIVE=1]"; exit 1; }
	$(PY) -m fta.triage --alert $(ALERT) $(if $(LIVE),--live,)

# make agent ALERT=<falcon composite_id> [LIVE=1] [MODEL=opus|sonnet|haiku]  (needs ANTHROPIC_API_KEY)
agent:
	@test -n "$(ALERT)" || { echo "Usage: make agent ALERT=<falcon composite_id> [LIVE=1] [MODEL=opus]"; exit 1; }
	$(PY) -m fta.agent --alert $(ALERT) $(if $(LIVE),--live,) $(if $(MODEL),--model $(MODEL),)

approvals:
	$(PY) -m fta.approvals list

clean:
	rm -rf data/lake data/generated data/cache traces .pytest_cache .ruff_cache
