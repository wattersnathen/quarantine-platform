# Quarantine Guard GitHub Action (`packages/gha-action`)

Drop-in zero-friction CI wrapper for Playwright and JUnit test suites backed by the Quarantine Platform.

## 6-Line Playwright Setup (Zero Test Code Changes)

```yaml
permissions:
  contents: read
  checks: write # optional: enables Quarantine Guard Check Run annotations

jobs:
  e2e:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Playwright Tests with Quarantine Guard
        uses: ./packages/gha-action
        with:
          quarantine-api-url: ${{ vars.QUARANTINE_API_URL }}
          quarantine-api-key: ${{ secrets.QUARANTINE_API_KEY }}
          repo-id: ${{ vars.QUARANTINE_REPO_ID }}
          report-format: playwright-json
          report-path: test-results/results.json
          suite: web-e2e
          command: npx playwright test --reporter=json
          # External repos without Go pre-installed can pin a Linux release binary:
          qctl-download-url: ${{ vars.QCTL_DOWNLOAD_URL }}
          qctl-sha256: ${{ vars.QCTL_SHA256 }}
```

## How It Works
- **Platform Owns State**: `qctl` never caches quarantine state locally or decides CI exit codes client-side. It uploads raw normalized observations to `POST /api/v1/ingest/runs` and strictly obeys the server's authoritative `ci_verdict` (`pass` | `fail`).
- **Discovery-Time `skip` Exclusion**: When specs are quarantined in `skip` mode, `qctl` fetches the server-issued manifest (`?mode=skip`), injects Playwright `--grep-invert` so native Playwright reports are not flooded with `skipped` rows, and reports `skipped_by_manifest` + `manifest_version` back to `/ingest/runs`.
- **Clean `soft_fail` Signal Separation**: Terminal output, GitHub Step Summary, and GitHub Check Runs highlight blocking failures prominently while collapsing masked `soft_fail` known flakes inside `<details>`.
- **Fail-Open Safety**: If the Quarantine Platform API times out (`> 3s`), returns 5xx, or the test runner crashes before producing a report, `qctl` preserves the test runner's native exit code so platform downtime never breaks CI.
