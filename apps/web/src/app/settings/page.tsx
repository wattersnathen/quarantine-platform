import { SettingsView } from '@/components/SettingsView';

export default async function SettingsPage({
  searchParams,
}: {
  searchParams: Promise<{ repo_id?: string | string[] }>;
}) {
  const params = await searchParams;
  const rawRepoId = Array.isArray(params.repo_id) ? params.repo_id[0] : params.repo_id;
  return <SettingsView initialRepoId={rawRepoId ?? ''} />;
}
