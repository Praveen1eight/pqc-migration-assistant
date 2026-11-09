import { FileText, Download } from "lucide-react"
import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"
import { Button } from "@/components/ui/button"

export function ReportsPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Reports"
        description="Audit-ready cryptographic bill of materials (CBOM) and quantum readiness executive reports."
        action={
          <Button variant="outline" size="sm" className="h-8 gap-1.5 text-xs" disabled>
            <Download className="h-3.5 w-3.5" />
            Export CBOM
          </Button>
        }
      />
      <EmptyState
        icon={FileText}
        title="No Reports Generated"
        description="Generate CycloneDX CBOM or quantum risk compliance summaries once code analysis findings have been recorded."
      />
    </div>
  )
}
