# `@quarantine/vitest-reporter`

Native **Tier 1 Vitest adapter** for the Quarantine Platform.

## Architectural Invariants Enforced

- **Platform Owns State (Invariant #6)**: Pure raw observation reporting during execution—never decides quarantine locally and never caches quarantine state on disk across runs. Obeys the server's authoritative `ci_verdict` (`pass` | `fail`) from `POST /api/v1/ingest/runs`.
- **CI Fail-Open Safety (Invariant #11)**: If the Quarantine Platform API times out (>3s), returns `5xx`, or is unconfigured, the reporter preserves Vitest's native exit code and logs a concise fail-open warning to `stderr`.
- **Transport & Artifact Security (Invariant #23)**: Enforces `https://` endpoints (plain `http://` only for loopback hosts with explicit `allowInsecureLoopback: true`), blocks HTTP redirects, rejects symlinked files, enforces an allowlisted safe MIME set (blocking HTML/SVG/JS), and uploads failure artifacts only for failing tests (or `runType: 'diagnose'`).

## Quick Start (`vitest.config.ts`)

```ts
import { defineConfig } from 'vitest/config';
import { withQuarantineSkip } from '@quarantine/vitest-reporter';

export default defineConfig(
  withQuarantineSkip(
    {
      test: {
        reporters: [
          'default',
          [
            '@quarantine/vitest-reporter',
            {
              suite: 'vitest-unit',
            },
          ],
        ],
      },
    },
    { suite: 'vitest-unit' },
  ),
);
```

Set CI environment variables:

```bash
export QUARANTINE_API_URL="https://api.quarantine.example"
export QUARANTINE_API_KEY="qtk_live_..."
export QUARANTINE_REPO_ID="<repo-uuid>"
```

## Attaching Failure Evidence

Attach screenshots, logs, JSON dumps, or DOM snapshots using either Vitest's native `ctx.annotate(...)` API or `attachQuarantineArtifact(ctx, ...)`:

```ts
import { test } from 'vitest';
import { attachQuarantineArtifact } from '@quarantine/vitest-reporter';

test('checkout submits payment', async (ctx) => {
  attachQuarantineArtifact(ctx, {
    name: 'api-response',
    filename: 'checkout-response.json',
    contentType: 'application/json',
    body: JSON.stringify({ status: 503 }),
  });
});
```

Artifacts are uploaded via presigned S3/R2 URLs **only when the test fails** (or when `QUARANTINE_RUN_TYPE=diagnose`).
