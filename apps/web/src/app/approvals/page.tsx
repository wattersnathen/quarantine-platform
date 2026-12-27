import { ApprovalsInboxView } from '@/components/ApprovalsInboxView';

export default async function ApprovalsPage({
  searchParams,
}: {
  searchParams: Promise<{
    approval?: string;
    approval_id?: string;
    record?: string;
    record_id?: string;
  }>;
}) {
  const params = await searchParams;
  return (
    <ApprovalsInboxView
      initialApprovalId={params.approval_id ?? params.approval}
      initialRecordId={params.record_id ?? params.record}
    />
  );
}
