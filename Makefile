.PHONY: setup test lint data upload-ddl triage approvals clean

PY ?= .venv/bin/python
SEED ?= 42
export PYTHONPATH := src

setup:
	python3.11 -m venv .venv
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
	$(PY) -m fta.triage --alert $(ALERT) $(if $(LIVE),--live,)

approvals:
	$(PY) -m fta.approvals list

clean:
	rm -rf data/lake data/generated data/cache traces .pytest_cache .ruff_cache
