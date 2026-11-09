import { useEffect, useState } from "react"
import {
  FolderKanban,
  ScanSearch,
  Binary,
  AlertTriangle,
  RotateCcw,
  Plus,
} from "lucide-react"
import { Link } from "react-router-dom"

import { PageHeader } from "@/components/shared/PageHeader"
import { StatCard } from "@/components/shared/StatCard"
import { EmptyState } from "@/components/shared/EmptyState"
import { Button } from "@/components/ui/button"
import { api, type StatsResponse } from "@/lib/api"

export function DashboardPage() {
  const [stats, setStats] = useState<StatsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadStats = async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.getStats()
      setStats(data)
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load system statistics")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadStats()
  }, [])

  return (
    <div className="space-y-6">
      <PageHeader
        title="Overview Dashboard"
        description="Post-quantum cryptography posture and migration status across registered codebases."
        action={
          <Button
            variant="outline"
            size="sm"
            onClick={loadStats}
            disabled={loading}
            className="h-8 gap-1.5 text-xs"
          >
            <RotateCcw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        }
      />

      {/* 4 StatCards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Total Projects"
          value={stats?.projects ?? (loading ? null : 0)}
          description="Registered codebases"
          icon={FolderKanban}
          loading={loading}
          error={error}
        />
        <StatCard
          title="Scans Executed"
          value={stats?.scans ?? (loading ? null : 0)}
          description="Total repository scans"
          icon={ScanSearch}
          loading={loading}
          error={error}
        />
        <StatCard
          title="Crypto Findings"
          value={stats?.findings ?? (loading ? null : 0)}
          description="Identified primitives"
          icon={Binary}
          loading={loading}
          error={error}
        />
        <StatCard
          title="Quantum Vulnerable"
          value={stats?.quantum_vulnerable ?? (loading ? null : 0)}
          description="Shor-broken algorithms"
          icon={AlertTriangle}
          loading={loading}
          error={error}
          variant="warning"
        />
      </div>

      {/* Error state */}
      {error && !loading && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-4 text-xs text-destructive flex items-center justify-between">
          <span>Failed to connect to backend: {error}</span>
          <Button variant="outline" size="sm" onClick={loadStats} className="h-7 text-xs">
            Retry
          </Button>
        </div>
      )}

      {/* Real Empty State when no projects/scans exist */}
      {!loading && !error && (stats?.projects === 0 || stats === null) && (
        <div className="pt-4">
          <EmptyState
            icon={ScanSearch}
            title="No Cryptographic Scans Yet"
            description="Register a repository project and run a deterministic AST scan to discover quantum-vulnerable cryptography."
            action={
              <Button asChild size="sm" className="gap-2 text-xs">
                <Link to="/projects">
                  <Plus className="h-3.5 w-3.5" />
                  Register Project
                </Link>
              </Button>
            }
          />
        </div>
      )}
    </div>
  )
}
