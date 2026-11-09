import { Binary } from "lucide-react"
import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"

export function InventoryPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Crypto Inventory"
        description="Comprehensive inventory of cryptographic APIs, operations, and algorithm implementations detected in source."
      />
      <EmptyState
        icon={Binary}
        title="No Cryptographic Primitives Discovered"
        description="Run a repository scan to catalog all detected asymmetric keys, signatures, symmetric ciphers, and hash functions."
      />
    </div>
  )
}
