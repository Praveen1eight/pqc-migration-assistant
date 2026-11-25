import { AlertTriangle } from "lucide-react"
import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"

export function RiskAssessmentPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Risk Assessment"
        description="Quantum vulnerability analysis categorizing primitives by Shor and Grover threat models."
      />
      <EmptyState
        icon={AlertTriangle}
        title="No Vulnerability Data"
        description="Findings will be classified into Quantum-Vulnerable (Shor), Classical-Weak, Quantum-Reduced-Margin, or No known quantum risk."
      />
    </div>
  )
}
