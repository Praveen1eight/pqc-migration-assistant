import { GitFork } from "lucide-react"
import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"

export function MigrationPlannerPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Migration Planner"
        description="Dependency graph and phased rollout plans prioritizing high-risk cryptographic entrypoints."
      />
      <EmptyState
        icon={GitFork}
        title="No Migration Plans Drafted"
        description="Structured migration plans will organize replacement tasks into verifiable steps with backward compatibility consideration."
      />
    </div>
  )
}
