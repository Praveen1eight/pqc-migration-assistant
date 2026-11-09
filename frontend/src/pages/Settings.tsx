import { Settings as SettingsIcon } from "lucide-react"
import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"

export function SettingsPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        description="Configure scanner engine parameters, sandbox execution limits, and knowledge base sources."
      />
      <EmptyState
        icon={SettingsIcon}
        title="Default Security Settings Active"
        description="Sandbox path limits, timeout thresholds, and NIST knowledge base synchronizations are active with defaults."
      />
    </div>
  )
}
