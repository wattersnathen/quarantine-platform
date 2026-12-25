# `@quarantine/playwright-reporter`

Playwright Tier 1 plugin for the Quarantine Platform:
- **Pure Observation Reporter** (`QuarantinePlaywrightReporter`): Captures raw Playwright observations (project/browser variant, retries, tags, annotations, normalized errors & locators), uploads `trace.zip` and failure screenshots via tenant-scoped presigned S3/R2 URLs **only for failing specs** (or `diagnose` runs), submits raw observations to `POST /api/v1/ingest/runs`, obeys authoritative `ci_verdict`, and renders muted `[QUARANTINED]` console output for `soft_fail` failures.
- **Discovery-Time Per-Project Skip Helper** (`withQuarantineSkip` / `applyQuarantineSkip`): Fetches the live server-issued `skip` manifest pre-run (3s timeout, fail-open, zero cross-run local caching) and attaches per-project `grepInvert` regexes so skipped specs are excluded before execution—keeping native Playwright HTML/JSON reports free of `skipped` clutter while still reporting `skipped_by_manifest` + `manifest_version` to the platform.

## Usage (`playwright.config.ts`)

```ts
import { defineConfig, devices } from '@playwright/test';
import { withQuarantineSkip } from '@quarantine/playwright-reporter';

export default defineConfig(
  withQuarantineSkip(
    {
      testDir: './tests',
      use: {
        trace: 'retain-on-failure',
        screenshot: 'only-on-failure',
      },
      reporter: [
        [
          '@quarantine/playwright-reporter',
          {
            apiUrl: process.env.QUARANTINE_API_URL,
            apiKey: process.env.QUARANTINE_API_KEY,
            repoId: process.env.QUARANTINE_REPO_ID,
            suite: 'web-e2e',
          },
        ],
        ['html', { open: 'never' }],
      ],
      projects: [
        { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
        { name: 'webkit', use: { ...devices['Desktop Safari'] } },
      ],
    },
    {
      suite: 'web-e2e',
    },
  ),
);
```

## Safety Invariants
- **No Local Quarantine State**: Never caches quarantine state to disk across runs; every CI run queries the live platform manifest (when `withQuarantineSkip` is used) and obeys the server's authoritative `ci_verdict`.
- **Fail-Open CI Guarantee**: Any API timeout (>3s) or 5xx error logs a warning and returns `undefined` from `onEnd`, preserving Playwright's native exit code.
- **HTTPS Enforced**: Refuses non-`https://` API or presigned upload URLs unless `allowInsecureLoopback: true` is explicitly set for `localhost` / `127.0.0.1` local development.
