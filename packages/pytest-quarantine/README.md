# `pytest-quarantine`

Native **Tier 1 Pytest plugin** for the Quarantine Platform (zero third-party runtime dependencies beyond `pytest>=7.4`).

## Architectural Invariants Enforced

- **Platform Owns State (Invariant #6)**: Pure raw observation reporting during execution—never decides quarantine locally and never caches quarantine state across runs. Obeys the server's authoritative `ci_verdict` (`pass` | `fail`) from `POST /api/v1/ingest/runs`.
- **True Discovery-Time `skip` Mode**: Fetches `GET /api/v1/repos/{id}/quarantine-manifest?mode=skip` before collection and removes matching specs via `pytest_collection_modifyitems` + `pytest_deselected`—producing **zero native `skipped` rows** in Pytest console output or `--junitxml` reports while reporting exact `skipped_by_manifest` observations with `manifest_version`.
- **CI Fail-Open Safety (Invariant #11)**: If the Quarantine Platform API times out (>3s), returns `5xx`, or is unconfigured, the plugin leaves Pytest's native exit status untouched and prints a concise fail-open warning to `stderr`.
- **Transport & Artifact Security (Invariant #23)**: Enforces `https://` endpoints (plain `http://` only for loopback hosts with `--quarantine-allow-insecure-loopback`), blocks HTTP redirects before attaching secrets, rejects symlinks (`lstat` + `O_NOFOLLOW`), enforces a safe MIME allowlist (blocking HTML/SVG/JS), and uploads failure artifacts only for failing tests (or `--quarantine-run-type=diagnose`).

## Quick Start

```bash
pip install -e packages/pytest-quarantine

export QUARANTINE_API_URL="https://api.quarantine.example"
export QUARANTINE_API_KEY="qtk_live_..."
export QUARANTINE_REPO_ID="<repo-uuid>"

pytest --quarantine --quarantine-suite=pytest-backend
```

## Attaching Failure Evidence

Use the built-in `quarantine_attach` fixture in any test or fixture:

```python
def test_charge_customer(quarantine_attach, tmp_path):
    log = tmp_path / "gateway-response.log"
    log.write_text("HTTP 503 upstream timeout")
    quarantine_attach("gateway-log", log)
    quarantine_attach(
        "payload",
        body='{"status": 503}',
        filename="payload.json",
        content_type="application/json",
    )
    assert False
```

Artifacts are uploaded via presigned S3/R2 URLs **only when the test fails** (or when `--quarantine-run-type=diagnose`).
