.PHONY: help setup lab-up lab-down scan demo test lint typecheck spike docs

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
	@echo "  make docs       - Regenerate docs/CHECKS.md from built-in checks"

setup:
	uv sync --extra dev

lab-up:
	docker compose up -d --wait localstack
	docker compose --profile tools run --rm terraform -chdir=lab init
	docker compose --profile tools run --rm terraform -chdir=lab apply -auto-approve -var="localstack_endpoint=http://localstack:4566"
	$(PYTHON) python lab/enable_lab_mfa.py

lab-down:
	docker compose down -v

spike:
	AWS_ENDPOINT_URL=http://localhost.localstack.cloud:4566 $(PYTHON) python scripts/localstack_spike.py

scan:
	$(PYTHON) sentinel scan --localstack

demo:
	$(PYTHON) python scripts/demo_before_after.py

test:
	$(PYTHON) pytest -m "not integration"

lint:
	$(PYTHON) ruff check src tests scripts lab examples
	$(PYTHON) ruff format --check src tests scripts lab examples

typecheck:
	$(PYTHON) mypy src

docs:
	$(PYTHON) python scripts/generate_check_catalog.py
