import { FileDiff } from "lucide-react"
import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"

export function CodeChangesPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Code Changes"
        description="Review proposed unified diffs replacing classical cryptographic API calls with NIST PQC counterparts."
      />
      <EmptyState
        icon={FileDiff}
        title="No Proposed Code Patches"
        description="Unified diffs are generated for developer review and approval. Source code is never automatically modified."
      />
    </div>
  )
}
