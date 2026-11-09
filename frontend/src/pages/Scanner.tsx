import { ScanSearch, Play } from "lucide-react"
import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"
import { Button } from "@/components/ui/button"

export function ScannerPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Repository Scanner"
        description="Deterministic AST-based cryptographic scanner for Python, Java, JavaScript, and TypeScript."
        action={
          <Button size="sm" className="h-8 gap-1.5 text-xs">
            <Play className="h-3.5 w-3.5" />
            Start Scan
          </Button>
        }
      />
      <EmptyState
        icon={ScanSearch}
        title="No Scans in Progress"
        description="Select a project and initiate a deterministic cryptographic analysis. Scans run strictly in isolated sandbox environments."
      />
    </div>
  )
}
