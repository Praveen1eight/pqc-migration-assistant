import { useEffect, useState } from "react"
import {
  FolderKanban,
  ScanSearch,
  Binary,
  AlertTriangle,
  RotateCcw,
  Plus,
  Activity,
  PieChart,
  BarChart3,
  TrendingUp,
  FileCode,
  CheckCircle2,
} from "lucide-react"
import { Link } from "react-router-dom"

import { StatCard } from "@/components/shared/StatCard"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api, type StatsResponse } from "@/lib/api"

interface ChartCardProps {
  title: string
  subtitle?: string
  className?: string
  height?: string
  icon?: typeof Activity
}

function ChartCard({
  title,
  subtitle,
  className = "",
  height = "h-48",
  icon: Icon = Activity,
}: ChartCardProps) {
  return (
    <Card className={`flex flex-col ${className}`}>
      <CardHeader className="flex flex-row items-center justify-between pb-2 pt-4 px-5">
        <div>
          <CardTitle className="text-sm font-medium text-foreground tracking-tight">
            {title}
          </CardTitle>
          {subtitle && (
            <p className="text-[11px] text-muted-foreground mt-0.5">{subtitle}</p>
          )}
        </div>
      </CardHeader>
      <CardContent className={`flex-1 flex flex-col items-center justify-center p-6 ${height}`}>
        <div className="flex flex-col items-center text-center space-y-2">
          <div className="h-8 w-8 rounded-full bg-secondary/50 border border-border flex items-center justify-center text-muted-foreground">
            <Icon className="h-4 w-4 stroke-[1.5]" />
          </div>
          <p className="text-xs font-medium text-muted-foreground">
            Run a scan to see data
          </p>
        </div>
      </CardContent>
    </Card>
  )
}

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
      {/* Action Row — no duplicate title (heading is in top bar) */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <p className="text-xs text-muted-foreground">
          Post-quantum cryptography posture and migration status across registered codebases.
        </p>
        <div className="flex items-center gap-2 shrink-0">
          <Button asChild size="sm" className="h-8 gap-1.5 text-xs rounded-lg">
            <Link to="/projects">
              <Plus className="h-3.5 w-3.5 stroke-[1.5]" />
              Register Project
            </Link>
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={loadStats}
            disabled={loading}
            className="h-8 gap-1.5 text-xs rounded-lg border-border bg-card/60 hover:bg-card"
          >
            <RotateCcw className={`h-3.5 w-3.5 stroke-[1.5] ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        </div>
      </div>

      {/* 4 StatCards with sentence-case labels & flat baseline sparkline slot */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Total projects"
          value={stats?.projects ?? (loading ? null : 0)}
          description="Registered codebases"
          icon={FolderKanban}
          loading={loading}
          error={error}
        />
        <StatCard
          title="Scans executed"
          value={stats?.scans ?? (loading ? null : 0)}
          description="Total repository scans"
          icon={ScanSearch}
          loading={loading}
          error={error}
        />
        <StatCard
          title="Crypto findings"
          value={stats?.findings ?? (loading ? null : 0)}
          description="Identified primitives"
          icon={Binary}
          loading={loading}
          error={error}
        />
        <StatCard
          title="Quantum vulnerable"
          value={stats?.quantum_vulnerable ?? (loading ? null : 0)}
          description="Shor-vulnerable algorithms"
          icon={AlertTriangle}
          loading={loading}
          error={error}
          variant="warning"
        />
      </div>

      {/* Error state if API call failed */}
      {error && !loading && (
        <div className="rounded-[var(--radius)] border border-destructive/40 bg-destructive/10 p-4 text-xs text-destructive flex items-center justify-between">
          <span>Failed to connect to backend: {error}</span>
          <Button variant="outline" size="sm" onClick={loadStats} className="h-7 text-xs rounded-md">
            Retry
          </Button>
        </div>
      )}

      {/* Chart Cards Grid (real telemetry slots with individual empty states) */}
      <div className="space-y-4">
        {/* Row 1: Findings per scan (wide) and Risk distribution (gauge) */}
        <div className="grid gap-4 grid-cols-1 lg:grid-cols-12">
          <ChartCard
            title="Findings per scan"
            subtitle="Cryptographic primitive frequency across scans"
            className="lg:col-span-8"
            height="h-56"
            icon={BarChart3}
          />
          <ChartCard
            title="Risk distribution"
            subtitle="Categorization by quantum vulnerability"
            className="lg:col-span-4"
            height="h-56"
            icon={PieChart}
          />
        </div>

        {/* Row 2: Findings by algorithm family and Findings per file */}
        <div className="grid gap-4 grid-cols-1 md:grid-cols-2">
          <ChartCard
            title="Findings by algorithm family"
            subtitle="RSA, ECC, symmetric ciphers, and hash functions"
            height="h-52"
            icon={Binary}
          />
          <ChartCard
            title="Findings per file"
            subtitle="Density of classical primitives by source path"
            height="h-52"
            icon={FileCode}
          />
        </div>

        {/* Row 3: Findings over time, Top algorithms found and Findings vs migrated */}
        <div className="grid gap-4 grid-cols-1 md:grid-cols-3">
          <ChartCard
            title="Findings over time"
            subtitle="Scan-by-scan remediation trend"
            height="h-48"
            icon={TrendingUp}
          />
          <ChartCard
            title="Top algorithms found"
            subtitle="Most frequent classical cryptographic algorithms"
            height="h-48"
            icon={Activity}
          />
          <ChartCard
            title="Findings vs migrated"
            subtitle="Overall post-quantum transition progress"
            height="h-48"
            icon={CheckCircle2}
          />
        </div>
      </div>
    </div>
  )
}
