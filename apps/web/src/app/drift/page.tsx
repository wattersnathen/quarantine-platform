import { DriftWorkbenchView } from '@/components/DriftWorkbenchView';

export default async function DriftPage({
  searchParams,
}: {
  searchParams: Promise<{ record_id?: string; incident_id?: string }>;
}) {
  const sp = await searchParams;
  return (
    <DriftWorkbenchView
      initialIncidentId={sp.incident_id}
      initialRecordId={sp.record_id}
    />
  );
}
