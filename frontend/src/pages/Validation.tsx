import { CheckCircle2 } from "lucide-react"
import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"

export function ValidationPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Validation Results"
        description="Automated compilation and unit test validation results executed inside an isolated Docker sandbox container."
      />
      <EmptyState
        icon={CheckCircle2}
        title="No Sandbox Validations Run"
        description="When code patches are generated, automated test harnesses validate functionality and backward compatibility in an isolated container."
      />
    </div>
  )
}
