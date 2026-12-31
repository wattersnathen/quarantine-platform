import { AnalyticsDashboardView } from '@/components/AnalyticsDashboardView';

export default async function AnalyticsPage({
  searchParams,
}: {
  searchParams: Promise<{ tab?: string | string[] }>;
}) {
  const params = await searchParams;
  const rawTab = Array.isArray(params.tab) ? params.tab[0] : params.tab;
  return <AnalyticsDashboardView initialTab={rawTab ?? 'overview'} />;
}
