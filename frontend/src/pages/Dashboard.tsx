import { useCallback, useEffect, useState } from "react"
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Binary,
  Code2,
  FolderKanban,
  PieChart as PieChartIcon,
  Plus,
  RotateCcw,
  ScanSearch,
  TrendingUp,
} from "lucide-react"
import { Link } from "react-router-dom"
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts"

import { StatCard } from "@/components/shared/StatCard"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { api, type StatsResponse } from "@/lib/api"
import { cn } from "@/lib/utils"

const RISK_CLASS_LABELS: Record<string, string> = {
  quantum_vulnerable: "Quantum Vulnerable",
  classical_weak: "Classical Weak",
  quantum_reduced_margin: "Reduced Margin",
  no_known_quantum_risk: "No known quantum risk",
  unknown: "Unknown",
}

const RISK_CLASS_COLORS: Record<string, string> = {
  quantum_vulnerable: "hsl(0, 84%, 60%)",
  classical_weak: "hsl(38, 92%, 50%)",
  quantum_reduced_margin: "hsl(181, 58%, 35%)",
  no_known_quantum_risk: "hsl(184, 100%, 50%)",
  unknown: "hsl(207, 14%, 45%)",
}

function CardEmptyState({
  icon: Icon = Activity,
  message = "Run a scan to see data",
}: {
  icon?: typeof Activity
  message?: string
}) {
  return (
    <div className="flex-1 flex flex-col items-center justify-center p-6 text-center space-y-2 min-h-[160px]">
      <div className="h-8 w-8 rounded-full bg-secondary/50 border border-border flex items-center justify-center text-muted-foreground">
        <Icon className="h-4 w-4 stroke-[1.5]" />
      </div>
      <p className="text-xs font-medium text-muted-foreground">{message}</p>
    </div>
  )
}

interface CustomTooltipPayload {
  name?: string
  value?: number | string
  color?: string
  dataKey?: string
  payload?: {
    fill?: string
    [key: string]: unknown
  }
}

function ChartTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean
  payload?: CustomTooltipPayload[]
  label?: string
}) {
  if (active && payload && payload.length) {
    return (
      <div className="rounded-lg border border-border bg-card/95 px-3 py-2 text-xs shadow-md backdrop-blur-sm space-y-1">
        {label && <p className="font-medium text-foreground">{label}</p>}
        {payload.map((entry, index) => (
          <div
            key={index}
            className="flex items-center gap-2 text-muted-foreground"
          >
            <span
              className="inline-block h-2 w-2 rounded-full shrink-0"
              style={{
                backgroundColor:
                  entry.color || entry.payload?.fill || "hsl(var(--primary))",
              }}
            />
            <span className="capitalize">{entry.name || entry.dataKey}:</span>
            <span className="font-mono font-medium text-foreground">
              {entry.value}
            </span>
          </div>
        ))}
      </div>
    )
  }
  return null
}

export function DashboardPage() {
  const [stats, setStats] = useState<StatsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadStats = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.getStats()
      setStats(data)
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to load system statistics"
      )
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    const run = async () => {
      try {
        const data = await api.getStats()
        if (!cancelled) {
          setStats(data)
          setError(null)
        }
      } catch (err) {
        if (!cancelled) {
          setError(
            err instanceof Error ? err.message : "Failed to load system statistics"
          )
        }
      } finally {
        if (!cancelled) {
          setLoading(false)
        }
      }
    }
    void run()
    return () => {
      cancelled = true
    }
  }, [])

  // Prepare donut chart data
  const riskData =
    stats?.findings_by_risk_class
      ?.filter((item) => item.count > 0)
      ?.map((item) => ({
        name: RISK_CLASS_LABELS[item.risk_class] || item.risk_class,
        value: item.count,
        color: RISK_CLASS_COLORS[item.risk_class] || "hsl(var(--primary))",
      })) || []

  // Prepare bar chart data (findings per scan)
  const scanData =
    stats?.findings_per_scan?.map((s, idx) => ({
      label: s.project_name
        ? `${s.project_name.slice(0, 12)} #${idx + 1}`
        : `Scan #${idx + 1}`,
      Findings: s.count,
      scan_id: s.scan_id,
      project: s.project_name || "Unknown Project",
    })) || []

  // Prepare area chart data (findings over time)
  const timeData =
    stats?.findings_over_time?.map((t) => ({
      date: t.date,
      Findings: t.count,
    })) || []

  // Algorithms data
  const algoData = stats?.findings_by_algorithm || []
  const maxAlgoCount = Math.max(1, ...algoData.map((a) => a.count))

  // Languages data
  const langData = stats?.findings_by_language || []
  const totalLangCount = Math.max(
    1,
    langData.reduce((acc, curr) => acc + curr.count, 0)
  )

  return (
    <div className="space-y-6">
      {/* Action Row */}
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
            <RotateCcw
              className={cn("h-3.5 w-3.5 stroke-[1.5]", loading && "animate-spin")}
            />
            Refresh
          </Button>
        </div>
      </div>

      {/* 4 StatCards with real data */}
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
          <Button
            variant="outline"
            size="sm"
            onClick={loadStats}
            className="h-7 text-xs rounded-md border-destructive/40 text-destructive hover:bg-destructive/15"
          >
            Retry
          </Button>
        </div>
      )}

      {/* Real Telemetry Charts Grid */}
      <div className="space-y-4">
        {/* Row 1: Findings per scan (bars) and Risk distribution (donut) */}
        <div className="grid gap-4 grid-cols-1 lg:grid-cols-12">
          {/* Findings per scan (bars) */}
          <Card className="flex flex-col lg:col-span-7">
            <CardHeader className="flex flex-row items-center justify-between pb-2 pt-4 px-5">
              <div>
                <CardTitle className="text-sm font-medium text-foreground tracking-tight">
                  Findings per scan
                </CardTitle>
                <p className="text-[11px] text-muted-foreground mt-0.5">
                  Cryptographic primitive count across scans
                </p>
              </div>
            </CardHeader>
            <CardContent className="flex-1 flex flex-col justify-center p-5 pt-0 min-h-[220px]">
              {loading ? (
                <div className="space-y-2 py-4">
                  <Skeleton className="h-40 w-full rounded-md" />
                </div>
              ) : scanData.length === 0 ? (
                <CardEmptyState
                  icon={BarChart3}
                  message="No scans executed yet. Run a scan to see data."
                />
              ) : (
                <div className="w-full h-56 pt-2">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={scanData}
                      margin={{ top: 10, right: 10, left: -20, bottom: 0 }}
                    >
                      <XAxis
                        dataKey="label"
                        stroke="hsl(var(--muted-foreground))"
                        fontSize={10}
                        tickLine={false}
                        axisLine={false}
                      />
                      <YAxis
                        stroke="hsl(var(--muted-foreground))"
                        fontSize={10}
                        tickLine={false}
                        axisLine={false}
                        allowDecimals={false}
                      />
                      <Tooltip content={<ChartTooltip />} />
                      <Bar
                        dataKey="Findings"
                        fill="hsl(var(--primary))"
                        radius={[4, 4, 0, 0]}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Findings by risk class (donut) */}
          <Card className="flex flex-col lg:col-span-5">
            <CardHeader className="flex flex-row items-center justify-between pb-2 pt-4 px-5">
              <div>
                <CardTitle className="text-sm font-medium text-foreground tracking-tight">
                  Risk distribution
                </CardTitle>
                <p className="text-[11px] text-muted-foreground mt-0.5">
                  Categorization by quantum vulnerability
                </p>
              </div>
            </CardHeader>
            <CardContent className="flex-1 flex flex-col justify-center p-5 pt-0 min-h-[220px]">
              {loading ? (
                <div className="flex items-center justify-center py-8">
                  <Skeleton className="h-36 w-36 rounded-full" />
                </div>
              ) : riskData.length === 0 ? (
                <CardEmptyState
                  icon={PieChartIcon}
                  message="No findings recorded yet. Run a scan to see data."
                />
              ) : (
                <div className="w-full flex flex-col items-center">
                  <div className="w-full h-44">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={riskData}
                          cx="50%"
                          cy="50%"
                          innerRadius={50}
                          outerRadius={70}
                          paddingAngle={3}
                          dataKey="value"
                          nameKey="name"
                        >
                          {riskData.map((entry, index) => (
                            <Cell
                              key={`cell-${index}`}
                              fill={entry.color}
                              stroke="transparent"
                            />
                          ))}
                        </Pie>
                        <Tooltip content={<ChartTooltip />} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>

                  {/* Donut Legend */}
                  <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1.5 pt-1">
                    {riskData.map((item) => (
                      <div
                        key={item.name}
                        className="flex items-center gap-1.5 text-[11px] text-muted-foreground"
                      >
                        <span
                          className="h-2 w-2 rounded-full shrink-0"
                          style={{ backgroundColor: item.color }}
                        />
                        <span>{item.name}:</span>
                        <span className="font-mono text-foreground font-medium">
                          {item.value}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Row 2: Findings over time (area) and Top algorithms (progress rows) */}
        <div className="grid gap-4 grid-cols-1 lg:grid-cols-12">
          {/* Findings over time (area) */}
          <Card className="flex flex-col lg:col-span-6">
            <CardHeader className="flex flex-row items-center justify-between pb-2 pt-4 px-5">
              <div>
                <CardTitle className="text-sm font-medium text-foreground tracking-tight">
                  Findings over time
                </CardTitle>
                <p className="text-[11px] text-muted-foreground mt-0.5">
                  Daily recorded cryptographic finding totals
                </p>
              </div>
            </CardHeader>
            <CardContent className="flex-1 flex flex-col justify-center p-5 pt-0 min-h-[200px]">
              {loading ? (
                <div className="space-y-2 py-4">
                  <Skeleton className="h-36 w-full rounded-md" />
                </div>
              ) : timeData.length === 0 ? (
                <CardEmptyState
                  icon={TrendingUp}
                  message="No historical findings over time. Run a scan to see data."
                />
              ) : (
                <div className="w-full h-48 pt-2">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart
                      data={timeData}
                      margin={{ top: 10, right: 10, left: -20, bottom: 0 }}
                    >
                      <defs>
                        <linearGradient
                          id="areaGradient"
                          x1="0"
                          y1="0"
                          x2="0"
                          y2="1"
                        >
                          <stop
                            offset="5%"
                            stopColor="hsl(var(--primary))"
                            stopOpacity={0.4}
                          />
                          <stop
                            offset="95%"
                            stopColor="hsl(var(--primary))"
                            stopOpacity={0.0}
                          />
                        </linearGradient>
                      </defs>
                      <XAxis
                        dataKey="date"
                        stroke="hsl(var(--muted-foreground))"
                        fontSize={10}
                        tickLine={false}
                        axisLine={false}
                      />
                      <YAxis
                        stroke="hsl(var(--muted-foreground))"
                        fontSize={10}
                        tickLine={false}
                        axisLine={false}
                        allowDecimals={false}
                      />
                      <Tooltip content={<ChartTooltip />} />
                      <Area
                        type="monotone"
                        dataKey="Findings"
                        stroke="hsl(var(--primary))"
                        strokeWidth={2}
                        fillOpacity={1}
                        fill="url(#areaGradient)"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Top algorithms (progress rows) */}
          <Card className="flex flex-col lg:col-span-3">
            <CardHeader className="flex flex-row items-center justify-between pb-2 pt-4 px-5">
              <div>
                <CardTitle className="text-sm font-medium text-foreground tracking-tight">
                  Top algorithms
                </CardTitle>
                <p className="text-[11px] text-muted-foreground mt-0.5">
                  Most frequent primitives detected
                </p>
              </div>
            </CardHeader>
            <CardContent className="flex-1 flex flex-col justify-center p-5 pt-0 min-h-[200px]">
              {loading ? (
                <div className="space-y-3 py-2">
                  <Skeleton className="h-5 w-full rounded" />
                  <Skeleton className="h-5 w-full rounded" />
                  <Skeleton className="h-5 w-full rounded" />
                </div>
              ) : algoData.length === 0 ? (
                <CardEmptyState
                  icon={Binary}
                  message="No algorithms discovered yet. Run a scan to see data."
                />
              ) : (
                <div className="space-y-2.5 w-full py-1">
                  {algoData.slice(0, 5).map((algo) => {
                    const percentage = (algo.count / maxAlgoCount) * 100
                    return (
                      <div key={algo.algorithm} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-mono font-medium text-foreground truncate">
                            {algo.algorithm}
                          </span>
                          <span className="font-mono text-muted-foreground shrink-0 pl-2">
                            {algo.count}
                          </span>
                        </div>
                        <div className="h-1.5 w-full rounded-full bg-muted overflow-hidden">
                          <div
                            className="h-full rounded-full bg-primary transition-all duration-300"
                            style={{ width: `${Math.max(4, percentage)}%` }}
                          />
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </CardContent>
          </Card>

          {/* Languages distribution */}
          <Card className="flex flex-col lg:col-span-3">
            <CardHeader className="flex flex-row items-center justify-between pb-2 pt-4 px-5">
              <div>
                <CardTitle className="text-sm font-medium text-foreground tracking-tight">
                  Languages
                </CardTitle>
                <p className="text-[11px] text-muted-foreground mt-0.5">
                  Findings per source language
                </p>
              </div>
            </CardHeader>
            <CardContent className="flex-1 flex flex-col justify-center p-5 pt-0 min-h-[200px]">
              {loading ? (
                <div className="space-y-3 py-2">
                  <Skeleton className="h-5 w-full rounded" />
                  <Skeleton className="h-5 w-full rounded" />
                </div>
              ) : langData.length === 0 ? (
                <CardEmptyState
                  icon={Code2}
                  message="No languages analyzed yet. Run a scan to see data."
                />
              ) : (
                <div className="space-y-2.5 w-full py-1">
                  {langData.map((lang) => {
                    const percentage = (lang.count / totalLangCount) * 100
                    return (
                      <div key={lang.language} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-medium capitalize text-foreground truncate">
                            {lang.language}
                          </span>
                          <span className="text-muted-foreground font-mono shrink-0 pl-2">
                            {lang.count} ({percentage.toFixed(0)}%)
                          </span>
                        </div>
                        <div className="h-1.5 w-full rounded-full bg-muted overflow-hidden">
                          <div
                            className="h-full rounded-full bg-secondary-foreground transition-all duration-300"
                            style={{ width: `${Math.max(4, percentage)}%` }}
                          />
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  )
}
