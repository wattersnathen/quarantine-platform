import { VitestTestRunner } from 'vitest/runners';

import { normalizeRelativePath } from './extract.js';
import { DEFAULT_SUITE, firstNonEmpty, matchesSkipPlan } from './skip.js';
import type { QuarantineSkipPlan } from './types.js';

export const VITEST_SKIP_PLAN_ENV_KEY = '__QP_VITEST_SKIP_PLAN';
export const QUARANTINE_SKIPPED_META_KEY = '__quarantineSkippedByManifest';

interface RunnerTaskLike {
  type: 'suite' | 'test' | string;
  name: string;
  mode: string;
  projectName?: string;
  meta?: Record<string, unknown>;
  tasks?: RunnerTaskLike[];
  file?: { name?: string; projectName?: string };
}

/**
 * Lightweight VitestTestRunner subclass wired automatically by `withQuarantineSkip` /
 * `applyQuarantineSkip` when a server-issued `skip` manifest has active entries.
 *
 * Runs strictly in-memory inside the current Vitest run (zero local disk cache — Invariant #6).
 * Matches exact `(suite, normalized file_path, describe_hierarchy, test_title, project variant)`
 * during `onCollected(files)` right before `runFiles` executes, preventing skipped specs and
 * their hooks from executing while avoiding cross-file name collisions.
 */
export class QuarantineVitestRunner extends VitestTestRunner {
  private loadSkipPlan(): QuarantineSkipPlan | undefined {
    const raw = process.env[VITEST_SKIP_PLAN_ENV_KEY];
    if (!raw) return undefined;
    try {
      const parsed = JSON.parse(raw) as QuarantineSkipPlan;
      if (parsed && typeof parsed.manifestVersion === 'string' && parsed.manifestVersion) {
        return parsed;
      }
    } catch {
      // Fail open on malformed ephemeral env payload.
    }
    return undefined;
  }

  onCollected(files: RunnerTaskLike[]): void {
    const plan = this.loadSkipPlan();
    if (!plan) return;

    const suiteName = firstNonEmpty(plan.suite, DEFAULT_SUITE);
    const defaultVariant = firstNonEmpty(
      this.config?.name,
      plan.defaultVariant,
      process.env.QUARANTINE_VARIANT,
    );

    for (const file of files) {
      const normFile = normalizeRelativePath(file.name ?? '');
      const projectName = firstNonEmpty(file.projectName, file.file?.projectName, defaultVariant);
      if (!normFile || !Array.isArray(file.tasks)) continue;
      markSkippedTasks(file.tasks, [], normFile, projectName, suiteName, plan);
    }
  }
}

function markSkippedTasks(
  tasks: RunnerTaskLike[],
  describeHierarchy: string[],
  normFile: string,
  variant: string,
  suiteName: string,
  plan: QuarantineSkipPlan,
): void {
  for (const task of tasks) {
    if (task.type === 'suite') {
      const nextHierarchy = task.name.trim()
        ? [...describeHierarchy, task.name.trim()]
        : describeHierarchy;
      if (Array.isArray(task.tasks)) {
        markSkippedTasks(task.tasks, nextHierarchy, normFile, variant, suiteName, plan);
      }
      continue;
    }

    if (task.type !== 'test') continue;
    // Never overwrite tests already explicitly skipped by developer `test.skip` or `-t` filter.
    if (task.mode !== 'run' && task.mode !== 'queued') continue;

    if (
      matchesSkipPlan(plan, {
        suite: suiteName,
        filePath: normFile,
        describeHierarchy,
        testTitle: task.name.trim(),
        variant,
      })
    ) {
      task.mode = 'skip';
      if (!task.meta || typeof task.meta !== 'object') {
        task.meta = {};
      }
      task.meta[QUARANTINE_SKIPPED_META_KEY] = true;
    }
  }
}

export default QuarantineVitestRunner;
