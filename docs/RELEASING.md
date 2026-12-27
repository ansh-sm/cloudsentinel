# Releasing & Publishing CloudSentinel

This document describes how CloudSentinel builds, verifies, and publishes packages via **OIDC Trusted Publishing** (zero long-lived PyPI tokens).

> **Safety Gate**: External publishing in `.github/workflows/publish.yml` is **disabled by default**. It only runs when triggered manually via `workflow_dispatch` with `confirm_external_publish=true` **and** repository variable `ENABLE_EXTERNAL_PUBLISH == 'true'`.

---

## 1. Package Name & Typosquat Check

- Target package name: **`cloudsentinel`**
- Verified availability on **2026-12-25**:
  - `https://pypi.org/pypi/cloudsentinel/json` -> `HTTP 404` (available)
  - `https://test.pypi.org/pypi/cloudsentinel/json` -> `HTTP 404` (available)
- Look-alike / typosquat variants to document and avoid confusion with: `cloud-sentinel`, `cloudsentinel-aws`, `pycloudsentinel` (re-verify `pypi.org/pypi/<name>/json` immediately prior to enabling `.github/workflows/publish.yml`).
- Entry point / CLI binary: `sentinel` (defined in `pyproject.toml` `[project.scripts]`).

---

## 2. One-Time OIDC Trusted Publisher Setup (Maintainer)

Configure Trusted Publishers in **TestPyPI first**, then **PyPI** (no API tokens stored in GitHub Secrets):

1. **TestPyPI** (`https://test.pypi.org/manage/account/publishing/`):
   - Project name: `cloudsentinel`
   - Owner: `ansh-sm`
   - Repository: `cloudsentinel`
   - Workflow name: `publish.yml`
   - Environment name: `testpypi`
2. **PyPI** (`https://pypi.org/manage/account/publishing/`):
   - Same owner/repo/workflow (`publish.yml`), Environment name: `pypi`.
3. Create matching GitHub Environments (`testpypi` and `pypi`) under **Settings -> Environments** with required reviewers enabled for `pypi`.

---

## 3. Local Preflight Verification Checklist

Run these checks locally before enabling `ENABLE_EXTERNAL_PUBLISH`:

```bash
# 1. Build wheel and source distribution with uv / hatchling
uv build

# 2. Verify README.md & package metadata render cleanly on PyPI
uvx twine check dist/*

# 3. Install the built wheel in a brand-new isolated venv and run a smoke test
python -m venv /tmp/cs-clean-venv
/tmp/cs-clean-venv/bin/pip install dist/cloudsentinel-*.whl
/tmp/cs-clean-venv/bin/sentinel version
/tmp/cs-clean-venv/bin/sentinel scan --provider gcp --snapshot lab/gcp/vulnerable.json --format json
```

---

## 4. Publishing Order

1. **TestPyPI dry-run**: Trigger `Publish Distribution` (`workflow_dispatch`) with `target_repository=testpypi` and `confirm_external_publish=true`. Verify installation via `pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/ cloudsentinel`.
2. **Production PyPI & GHCR**: Re-run `Publish Distribution` with `target_repository=pypi`, `release_ref=vX.Y.Z`, and `confirm_external_publish=true` (signed via keyless Sigstore Cosign + SLSA build provenance).
