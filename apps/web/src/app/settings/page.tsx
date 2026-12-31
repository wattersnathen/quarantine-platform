import { SettingsView } from '@/components/SettingsView';

export default async function SettingsPage({
  searchParams,
}: {
  searchParams: Promise<{
    repo_id?: string | string[];
    tab?: string | string[];
  }>;
}) {
  const params = await searchParams;
  const rawRepoId = Array.isArray(params.repo_id) ? params.repo_id[0] : params.repo_id;
  const rawTab = Array.isArray(params.tab) ? params.tab[0] : params.tab;
  const publicApiBaseURL = (
    process.env.NEXT_PUBLIC_QUARANTINE_API_URL ||
    process.env.QUARANTINE_API_URL ||
    ''
  ).trim();
  return (
    <SettingsView
      initialRepoId={rawRepoId ?? ''}
      initialTab={rawTab ?? 'policy'}
      publicApiBaseURL={publicApiBaseURL}
    />
  );
}
