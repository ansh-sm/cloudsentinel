.PHONY: help setup lab-up lab-down scan demo test lint typecheck spike

PYTHON := uv run

help:
	@echo "CloudSentinel targets:"
	@echo "  make setup      - Install dependencies with uv"
	@echo "  make lab-up     - Start LocalStack and apply intentionally insecure /lab stack"
	@echo "  make lab-down   - Tear down LocalStack"
	@echo "  make spike      - Run LocalStack Community capability spike"
	@echo "  make scan       - Run CloudSentinel scan against LocalStack"
	@echo "  make demo       - Run end-to-end before/after demo against /lab"
	@echo "  make test       - Run unit + property + snapshot tests"
	@echo "  make lint       - Run ruff lint and format check"
	@echo "  make typecheck  - Run mypy strict typechecking"

setup:
	uv sync --extra dev

lab-up:
	docker compose up -d localstack

lab-down:
	docker compose down -v

spike:
	$(PYTHON) python scripts/localstack_spike.py

scan:
	$(PYTHON) sentinel scan --localstack

demo:
	$(PYTHON) python scripts/demo_before_after.py

test:
	$(PYTHON) pytest

lint:
	$(PYTHON) ruff check src tests scripts
	$(PYTHON) ruff format --check src tests scripts

typecheck:
	$(PYTHON) mypy src
