import { VitestTestRunner } from 'vitest/runners';
import { getHooks } from 'vitest/suite';

import { normalizeRelativePath, normalizeVitestFilePath } from './extract.js';
import { DEFAULT_SUITE, firstNonEmpty, matchesSkipPlan } from './skip.js';
import type { QuarantineSkipPlan } from './types.js';

export const VITEST_SKIP_PLAN_ENV_KEY = '__QP_VITEST_SKIP_PLAN';
export const QUARANTINE_SKIPPED_META_KEY = '__quarantineSkippedByManifest';

interface RunnerTaskLike {
  type: 'suite' | 'test' | string;
  name: string;
  mode: string;
  filepath?: string;
  projectName?: string;
  meta?: Record<string, unknown>;
  tasks?: RunnerTaskLike[];
  file?: { name?: string; filepath?: string; projectName?: string };
}

interface MarkSummary {
  hadManifestSkipped: boolean;
  hasRunnable: boolean;
}

/**
 * Lightweight VitestTestRunner subclass wired automatically by `withQuarantineSkip` /
 * `applyQuarantineSkip` when a server-issued `skip` manifest has active entries.
 *
 * Runs strictly in-memory inside the current Vitest run (zero local disk cache — Invariant #6).
 * Matches exact `(suite, normalized file_path, describe_hierarchy, test_title, project variant)`
 * during `onCollected(files)` right before `runFiles` executes, preventing skipped specs and
 * all-quarantined suite hooks (`beforeAll`/`afterAll`) from executing while avoiding cross-file
 * name collisions.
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
    const topRoot = firstNonEmpty(plan.rootDir, this.config?.root);
    const defaultVariant = firstNonEmpty(
      this.config?.name,
      plan.defaultVariant,
      process.env.QUARANTINE_VARIANT,
    );

    for (const file of files) {
      const absPath = firstNonEmpty(file.filepath, file.file?.filepath);
      const normFile = absPath
        ? normalizeVitestFilePath(absPath, topRoot || undefined)
        : normalizeRelativePath(file.name ?? '');
      const projectName = firstNonEmpty(file.projectName, file.file?.projectName, defaultVariant);
      if (!normFile || !Array.isArray(file.tasks)) continue;
      const summary = markSkippedTasks(file.tasks, [], normFile, projectName, suiteName, plan);
      if (summary.hadManifestSkipped && !summary.hasRunnable) {
        clearSuiteHooks(file);
      }
    }
  }
}

export function resolveRunnerFilePath(
  file: Pick<RunnerTaskLike, 'name' | 'filepath' | 'file'>,
  rootDir?: string,
): string {
  const absPath = firstNonEmpty(file.filepath, file.file?.filepath);
  if (absPath) {
    return normalizeVitestFilePath(absPath, rootDir || undefined);
  }
  return normalizeRelativePath(file.name ?? '');
}

function clearSuiteHooks(suite: RunnerTaskLike): void {
  try {
    const hooks = getHooks(suite as never);
    if (!hooks) return;
    hooks.beforeAll.length = 0;
    hooks.afterAll.length = 0;
    hooks.beforeEach.length = 0;
    hooks.afterEach.length = 0;
  } catch {
    // Fail open if Vitest internal hook registry does not contain this suite.
  }
}

function markSkippedTasks(
  tasks: RunnerTaskLike[],
  describeHierarchy: string[],
  normFile: string,
  variant: string,
  suiteName: string,
  plan: QuarantineSkipPlan,
): MarkSummary {
  let hadManifestSkipped = false;
  let hasRunnable = false;

  for (const task of tasks) {
    if (task.type === 'suite') {
      const nextHierarchy = task.name.trim()
        ? [...describeHierarchy, task.name.trim()]
        : describeHierarchy;
      if (Array.isArray(task.tasks)) {
        const sub = markSkippedTasks(
          task.tasks,
          nextHierarchy,
          normFile,
          variant,
          suiteName,
          plan,
        );
        if (sub.hadManifestSkipped) {
          hadManifestSkipped = true;
        }
        if (sub.hasRunnable) {
          hasRunnable = true;
        } else if (sub.hadManifestSkipped) {
          // Clear suite-level hooks when every descendant test was manifest-skipped,
          // while keeping the suite itself runnable so child skip metadata reaches the reporter.
          clearSuiteHooks(task);
        }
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
      hadManifestSkipped = true;
    } else {
      hasRunnable = true;
    }
  }

  return { hadManifestSkipped, hasRunnable };
}

export default QuarantineVitestRunner;
