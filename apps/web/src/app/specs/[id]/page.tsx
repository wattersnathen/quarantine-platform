import { SpecDetailView } from '@/components/SpecDetailView';

export default async function SpecDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <SpecDetailView specId={id} />;
}
