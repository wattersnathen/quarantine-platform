'use client';

import { useQuery } from '@tanstack/react-query';
import { ArrowLeft, ArrowRight, Filter } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';

import { ModeBadge, OutcomeDot, StateBadge } from '@/components/StateBadge';
import { platformAPI } from '@/lib/api-client';
import type { SpecState } from '@/lib/types';

const SPEC_STATES: Array<SpecState | 'ALL'> = [
  'ALL',
  'DRIFT_DETECTED',
  'HEALTHY',
  'QUARANTINED',
  'PROPOSED_QUARANTINE',
  'DIAGNOSING',
  'REGRESSION_ESCALATED',
  'CANDIDATE_RECOVERY',
  'PROPOSED_UNQUARANTINE',
  'RETIRED',
];

const PAGE_SIZE = 50;

export function SpecsList() {
  const [repoId, setRepoId] = useState<string>('');
  const [state, setState] = useState<string>('ALL');
  const [search, setSearch] = useState<string>('');
  const [offset, setOffset] = useState<number>(0);

  const { data: reposData } = useQuery({
    queryKey: ['repos'],
    queryFn: () => platformAPI.listRepos(),
  });
  const repos = reposData?.items ?? [];

  const { data, isLoading, error } = useQuery({
    queryKey: ['specs', repoId, state, search.trim(), offset],
    queryFn: () =>
      platformAPI.listSpecs({
        repo_id: repoId || undefined,
        state: state !== 'ALL' ? state : undefined,
        q: search.trim() || undefined,
        limit: PAGE_SIZE,
        offset,
      }),
  });

  const specs = data?.items ?? [];
  const hasMore = data?.has_more ?? false;
  const nextOffset = data?.next_offset ?? null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">Specs Explorer</h1>
        <p className="mt-1 text-sm text-slate-400">
          Every observed test spec ingested into your organization. Click any spec to view its run
          timeline, Stage 1 signatures, or trigger 1-click quarantine with observed failure fields.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-3">
        <div className="flex items-center gap-1.5 text-xs font-medium text-slate-400">
          <Filter className="h-3.5 w-3.5" />
          Filters
        </div>
        <select
          aria-label="Filter specs by repository"
          value={repoId}
          onChange={(e) => {
            setRepoId(e.target.value);
            setOffset(0);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
        >
          <option value="">All repositories</option>
          {repos.map((r) => (
            <option key={r.id} value={r.id}>
              {r.github_full_name}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter specs by state"
          value={state}
          onChange={(e) => {
            setState(e.target.value);
            setOffset(0);
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
        >
          {SPEC_STATES.map((st) => (
            <option key={st} value={st}>
              {st === 'ALL' ? 'All states' : st}
            </option>
          ))}
        </select>

        <input
          type="search"
          aria-label="Search specs by name, file path, or suite"
          placeholder="Search spec name, file, suite..."
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setOffset(0);
          }}
          className="ml-auto min-w-[220px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
        />
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          {error instanceof Error ? error.message : 'Failed to load specs'}
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        {isLoading ? (
          <div className="p-10 text-center text-sm text-slate-400">Loading specs...</div>
        ) : specs.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-400">
            No observed specs match your filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm" data-testid="specs-table">
              <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Spec</th>
                  <th className="px-4 py-3">State</th>
                  <th className="px-4 py-3">Latest Run</th>
                  <th className="px-4 py-3">Mode</th>
                  <th className="px-4 py-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {specs.map((spec) => (
                  <tr key={spec.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <Link
                          href={`/specs/${spec.id}`}
                          className="font-medium text-white hover:text-indigo-300"
                        >
                          {spec.canonical_name}
                        </Link>
                        {spec.variant_key && (
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                            {spec.variant_key}
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 font-mono text-xs text-slate-400">
                        {spec.repo_github_full_name} · {spec.file_path} ({spec.suite})
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StateBadge state={spec.current_state} />
                    </td>
                    <td className="px-4 py-3">
                      {spec.latest_effective_outcome ? (
                        <div className="flex items-center gap-2 text-xs text-slate-200">
                          <OutcomeDot outcome={spec.latest_effective_outcome} />
                          <span>{spec.latest_effective_outcome}</span>
                        </div>
                      ) : (
                        <span className="text-xs text-slate-500">No runs yet</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {spec.active_enforcement_mode ? (
                        <ModeBadge mode={spec.active_enforcement_mode} />
                      ) : (
                        <span className="text-xs text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        href={`/specs/${spec.id}`}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-slate-500 hover:text-white"
                      >
                        Timeline
                        <ArrowRight className="h-3 w-3" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Pagination Controls */}
      {(offset > 0 || hasMore) && (
        <div className="flex items-center justify-between text-xs text-slate-400">
          <span>
            Showing {offset + 1}–{offset + specs.length}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Previous
            </button>
            <button
              type="button"
              disabled={!hasMore || nextOffset === null}
              onClick={() => {
                if (nextOffset !== null) setOffset(nextOffset);
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
            >
              Next
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
