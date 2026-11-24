# TraceCopilot canonical commands. `make verify` is the definition of "done" (see SKILL.md section 3).
PY := uv run --frozen --all-extras

.PHONY: setup lint format typecheck layers contracts secrets test test-golden live-smoke verify run

setup:
	uv sync --frozen --all-extras

lint:
	$(PY) ruff check .
	$(PY) ruff format --check .

format:
	$(PY) ruff format .
	$(PY) ruff check --fix .

typecheck:
	$(PY) mypy tracecopilot

layers:
	$(PY) lint-imports

contracts:
	$(PY) python scripts/check_contracts.py

secrets:
	$(PY) python scripts/check_secrets.py

test:
	$(PY) pytest -m "not live" --cov=tracecopilot --cov-report=term-missing:skip-covered --cov-fail-under=80

test-golden:
	$(PY) pytest -m golden

live-smoke:
	@echo "Manual only: needs real API keys. Never run in CI, and never by an agent unless a human asks."
	$(PY) pytest -m live -x

verify: lint typecheck layers contracts secrets test
	@echo "verify: OK"

run:
	$(PY) streamlit run tracecopilot/ui/app.py
