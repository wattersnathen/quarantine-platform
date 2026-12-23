import { DriftWorkbenchView } from '@/components/DriftWorkbenchView';

export default async function DriftIncidentDetailPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  return <DriftWorkbenchView initialIncidentId={id} />;
}
