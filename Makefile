.PHONY: sync lint test leaks ci

sync:
	uv sync --all-groups --locked

lint:
	uv run --locked python -m compileall -q mail_agent tests scripts
	uv run --locked mail-agent-policy
	node --check mail_agent/static/casella.js
	node --check scripts/hover-check.mjs

test:
	uv run --locked pytest -q -o addopts=

leaks:
	python3 scripts/check_leaks.py

ci: sync lint test leaks
