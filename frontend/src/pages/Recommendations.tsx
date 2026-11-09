import { Sparkles } from "lucide-react"
import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"

export function RecommendationsPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="PQC Recommendations"
        description="Targeted NIST standards mappings: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA)."
      />
      <EmptyState
        icon={Sparkles}
        title="No Recommendations Available"
        description="Recommendations will suggest exact NIST algorithm replacements and library targets tailored to operation and protocol context."
      />
    </div>
  )
}
