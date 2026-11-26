import { useCallback, useEffect, useMemo, useState } from "react"
import { Link, useSearchParams } from "react-router-dom"
import {
  AlertTriangle,
  ArrowUpRight,
  Clock,
  FolderKanban,
  Gauge,
  Info,
  Layers,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
} from "lucide-react"

import { EmptyState } from "@/components/shared/EmptyState"
import { PageHeader } from "@/components/shared/PageHeader"
import { StatCard } from "@/components/shared/StatCard"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  api,
  type Finding,
  type PriorityTier,
  type Project,
  type Recommendation,
  type RiskClass,
  type RiskSummary,
  type Scan,
} from "@/lib/api"
import { cn } from "@/lib/utils"

const PRIORITY_META: Record<
  PriorityTier,
  { label: string; order: number; badgeClass: string }
> = {
  high: {
    label: "high",
    order: 0,
    badgeClass:
      "border-quantum-vulnerable/40 bg-quantum-vulnerable/15 text-quantum-vulnerable",
  },
  review: {
    label: "needs review",
    order: 1,
    badgeClass:
      "border-classical-weak/40 bg-classical-weak/15 text-classical-weak",
  },
  medium: {
    label: "medium",
    order: 2,
    badgeClass:
      "border-classical-weak/40 bg-classical-weak/15 text-classical-weak",
  },
  low: {
    label: "low",
    order: 3,
    badgeClass: "border-border bg-muted/50 text-muted-foreground",
  },
}

const RISK_CLASS_DISPLAY: Record<
  RiskClass,
  { label: string; barClass: string; badgeClass: string }
> = {
  quantum_vulnerable: {
    label: "Quantum Vulnerable",
    barClass: "bg-quantum-vulnerable",
    badgeClass:
      "border-quantum-vulnerable/40 bg-quantum-vulnerable/15 text-quantum-vulnerable",
  },
  classical_weak: {
    label: "Classical Weak",
    barClass: "bg-classical-weak",
    badgeClass:
      "border-classical-weak/40 bg-classical-weak/15 text-classical-weak",
  },
  quantum_reduced_margin: {
    label: "Reduced Margin",
    barClass: "bg-classical-weak/75",
    badgeClass:
      "border-secondary-foreground/40 bg-secondary/50 text-secondary-foreground",
  },
  no_known_quantum_risk: {
    label: "No known quantum risk",
    barClass: "bg-primary",
    badgeClass:
      "border-secondary-foreground/40 bg-secondary/50 text-secondary-foreground",
  },
  unknown: {
    label: "Unknown",
    barClass: "bg-muted-foreground",
    badgeClass: "border-border bg-muted/60 text-muted-foreground",
  },
}

const RISK_CLASS_KEYS: RiskClass[] = [
  "quantum_vulnerable",
  "classical_weak",
  "quantum_reduced_margin",
  "no_known_quantum_risk",
  "unknown",
]

const PATH_KIND_ORDER = ["production", "test", "example", "vendored"]

interface PrioritizedRow {
  recommendation: Recommendation
  finding?: Finding
}

function BreakdownRow({
  label,
  count,
  total,
  barClass = "bg-primary",
}: {
  label: string
  count: number
  total: number
  barClass?: string
}) {
  const pct = total > 0 ? Math.round((count / total) * 100) : 0
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between text-xs">
        <span className="text-foreground font-medium truncate pr-2">{label}</span>
        <span className="font-mono text-muted-foreground shrink-0">
          {count} ({pct}%)
        </span>
      </div>
      <div className="h-1.5 w-full rounded-full bg-muted/60 overflow-hidden">
        <div
          className={cn("h-full rounded-full transition-all", barClass)}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  )
}

export function RiskAssessmentPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const initialProjectParam = searchParams.get("project") ?? ""
  const initialScanParam = searchParams.get("scan") ?? ""

  const [projects, setProjects] = useState<Project[]>([])
  const [scans, setScans] = useState<Scan[]>([])
  const [selectedProjectId, setSelectedProjectId] = useState<string>(initialProjectParam)
  const [selectedScanId, setSelectedScanId] = useState<string>(initialScanParam)

  const [projectsLoading, setProjectsLoading] = useState(true)
  const [scansLoading, setScansLoading] = useState(false)
  const [summaryLoading, setSummaryLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [riskSummary, setRiskSummary] = useState<RiskSummary | null>(null)
  const [recommendations, setRecommendations] = useState<Recommendation[]>([])
  const [tierFilter, setTierFilter] = useState<string>("all")

  const loadProjectsAndDefaultScan = useCallback(async () => {
    setProjectsLoading(true)
    setError(null)
    try {
      const projectList = await api.getProjects()
      setProjects(projectList)

      if (projectList.length === 0) {
        setSelectedProjectId("")
        setSelectedScanId("")
        setScans([])
        return
      }

      if (initialProjectParam && projectList.some((p) => p.id === initialProjectParam)) {
        setSelectedProjectId(initialProjectParam)
        return
      }

      // Pick the first project that has at least one scan so the user lands directly on data if available
      for (const proj of projectList) {
        try {
          const projScans = await api.getProjectScans(proj.id)
          if (projScans.length > 0) {
            setSelectedProjectId(proj.id)
            return
          }
        } catch {
          // Continue checking remaining projects
        }
      }

      setSelectedProjectId(projectList[0].id)
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load projects")
    } finally {
      setProjectsLoading(false)
    }
  }, [initialProjectParam])

  useEffect(() => {
    void loadProjectsAndDefaultScan()
  }, [loadProjectsAndDefaultScan])

  const loadScansForProject = useCallback(
    async (projectId: string) => {
      if (!projectId) {
        setScans([])
        setSelectedScanId("")
        return
      }
      setScansLoading(true)
      setError(null)
      try {
        const list = await api.getProjectScans(projectId)
        setScans(list)
        setSelectedScanId((prev) => {
          if (prev && list.some((s) => s.id === prev)) return prev
          const completed = list.find((s) => s.status === "completed")
          return completed?.id ?? list[0]?.id ?? ""
        })
      } catch (err) {
        setScans([])
        setSelectedScanId("")
        setError(err instanceof Error ? err.message : "Failed to load scans")
      } finally {
        setScansLoading(false)
      }
    },
    []
  )

  useEffect(() => {
    if (selectedProjectId) {
      void loadScansForProject(selectedProjectId)
    }
  }, [selectedProjectId, loadScansForProject])

  const loadRiskAssessmentData = useCallback(async (scanId: string) => {
    if (!scanId) {
      setRiskSummary(null)
      setRecommendations([])
      return
    }
    setSummaryLoading(true)
    setError(null)
    try {
      const [summaryRes, recsRes] = await Promise.all([
        api.getScanRiskSummary(scanId),
        api.getScanRecommendations(scanId),
      ])
      setRiskSummary(summaryRes)
      setRecommendations(recsRes)
    } catch (err) {
      setRiskSummary(null)
      setRecommendations([])
      setError(err instanceof Error ? err.message : "Failed to load risk summary")
    } finally {
      setSummaryLoading(false)
    }
  }, [])

  useEffect(() => {
    if (selectedScanId) {
      void loadRiskAssessmentData(selectedScanId)
    } else {
      setRiskSummary(null)
      setRecommendations([])
    }
  }, [selectedScanId, loadRiskAssessmentData])

  const handleProjectChange = (projectId: string) => {
    setSelectedProjectId(projectId)
    setSelectedScanId("")
    const next = new URLSearchParams()
    if (projectId) next.set("project", projectId)
    setSearchParams(next, { replace: true })
  }

  const handleScanChange = (scanId: string) => {
    setSelectedScanId(scanId)
    const next = new URLSearchParams()
    if (selectedProjectId) next.set("project", selectedProjectId)
    if (scanId) next.set("scan", scanId)
    setSearchParams(next, { replace: true })
  }

  const selectedScan = useMemo(
    () => scans.find((s) => s.id === selectedScanId) ?? null,
    [scans, selectedScanId]
  )

  const findingsById = useMemo(() => {
    const map = new Map<string, Finding>()
    if (selectedScan?.findings) {
      for (const f of selectedScan.findings) {
        map.set(f.id, f)
      }
    }
    return map
  }, [selectedScan])

  const prioritizedRows = useMemo<PrioritizedRow[]>(() => {
    const joined = recommendations.map((rec) => ({
      recommendation: rec,
      finding: findingsById.get(rec.finding_id),
    }))

    const filtered =
      tierFilter === "all"
        ? joined
        : joined.filter((row) => row.recommendation.priority === tierFilter)

    return filtered.sort((a, b) => {
      const orderA = PRIORITY_META[a.recommendation.priority]?.order ?? 99
      const orderB = PRIORITY_META[b.recommendation.priority]?.order ?? 99
      if (orderA !== orderB) return orderA - orderB
      const fileA = a.finding?.file_path ?? ""
      const fileB = b.finding?.file_path ?? ""
      if (fileA !== fileB) return fileA.localeCompare(fileB)
      return (a.finding?.line_number ?? 0) - (b.finding?.line_number ?? 0)
    })
  }, [recommendations, findingsById, tierFilter])

  const operationEntries = useMemo(() => {
    if (!riskSummary) return []
    return Object.entries(riskSummary.by_operation).sort(
      (a, b) => b[1] - a[1] || a[0].localeCompare(b[0])
    )
  }, [riskSummary])

  const pathKindEntries = useMemo(() => {
    if (!riskSummary) return []
    const extra = Object.keys(riskSummary.by_path_kind).filter(
      (k) => !PATH_KIND_ORDER.includes(k)
    )
    return [...PATH_KIND_ORDER, ...extra.sort()].map((key) => ({
      key,
      count: riskSummary.by_path_kind[key] ?? 0,
    }))
  }, [riskSummary])

  const isLoading = projectsLoading || scansLoading || summaryLoading

  return (
    <div className="space-y-6">
      <PageHeader
        title="Risk Assessment"
        description="Deterministic prioritization across quantum vulnerability, classical weakness, operational context, and path classification."
        action={
          selectedScanId ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void loadRiskAssessmentData(selectedScanId)}
              disabled={isLoading}
              className="h-8 gap-1.5 text-xs"
            >
              <RefreshCw
                className={cn("h-3.5 w-3.5 stroke-[1.5]", isLoading && "animate-spin")}
              />
              Refresh
            </Button>
          ) : undefined
        }
      />

      {/* Scan Selector Bar */}
      <Card className="border-border bg-card">
        <CardContent className="p-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label
                htmlFor="risk-project-select"
                className="text-xs font-medium text-muted-foreground flex items-center gap-1.5"
              >
                <FolderKanban className="h-3.5 w-3.5 stroke-[1.5]" />
                Project
              </label>
              <select
                id="risk-project-select"
                value={selectedProjectId}
                onChange={(e) => handleProjectChange(e.target.value)}
                disabled={projectsLoading || projects.length === 0}
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
              >
                {projects.length === 0 ? (
                  <option value="">No projects available</option>
                ) : (
                  projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))
                )}
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="risk-scan-select"
                className="text-xs font-medium text-muted-foreground flex items-center gap-1.5"
              >
                <ScanSearch className="h-3.5 w-3.5 stroke-[1.5]" />
                Scan Run
              </label>
              <select
                id="risk-scan-select"
                value={selectedScanId}
                onChange={(e) => handleScanChange(e.target.value)}
                disabled={scansLoading || scans.length === 0}
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
              >
                {scans.length === 0 ? (
                  <option value="">No scans recorded for project</option>
                ) : (
                  scans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.source_path} — {s.status} ({s.findings.length} findings) —{" "}
                      {new Date(s.created_at).toLocaleString()}
                    </option>
                  ))
                )}
              </select>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Required Static Analysis Confidentiality Notice */}
      <div className="flex items-start gap-3 rounded-[var(--radius)] border border-border bg-card px-4 py-3 text-xs text-muted-foreground">
        <Info className="h-4 w-4 text-primary shrink-0 mt-0.5 stroke-[1.5]" />
        <p className="leading-relaxed">
          <span className="text-foreground font-medium">Assessment scope:</span>{" "}
          the scanner cannot know how long data must stay confidential, nor whether
          signatures protect long-lived artifacts such as certificates, firmware, or code
          signing. Priority tiers reflect static context and should be reviewed alongside
          your data retention requirements.
        </p>
      </div>

      {/* Error State */}
      {error && (
        <div
          role="alert"
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-[var(--radius)] border border-destructive/40 bg-destructive/10 px-4 py-3 text-xs text-destructive"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 stroke-[1.5]" />
            <span>{error}</span>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() =>
              selectedScanId
                ? void loadRiskAssessmentData(selectedScanId)
                : void loadProjectsAndDefaultScan()
            }
            className="h-7 text-xs border-destructive/40 text-destructive hover:bg-destructive/15 shrink-0"
          >
            Retry
          </Button>
        </div>
      )}

      {/* Loading State */}
      {isLoading && !riskSummary ? (
        <div className="space-y-6">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <Skeleton className="h-32 rounded-[var(--radius)]" />
            <Skeleton className="h-32 rounded-[var(--radius)]" />
            <Skeleton className="h-32 rounded-[var(--radius)]" />
            <Skeleton className="h-32 rounded-[var(--radius)]" />
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Skeleton className="h-52 rounded-[var(--radius)]" />
            <Skeleton className="h-52 rounded-[var(--radius)]" />
            <Skeleton className="h-52 rounded-[var(--radius)]" />
          </div>
          <Skeleton className="h-64 rounded-[var(--radius)]" />
        </div>
      ) : !selectedScanId || !riskSummary ? (
        <EmptyState
          icon={ShieldAlert}
          title="No Scan Selected"
          description="Run a repository scan in Repository Scanner to generate a deterministic risk assessment and prioritized remediation list."
          action={
            <Button asChild size="sm" variant="outline" className="text-xs h-8">
              <Link to="/scanner">Go to Repository Scanner</Link>
            </Button>
          }
        />
      ) : riskSummary.total_findings === 0 ? (
        <EmptyState
          icon={ScanSearch}
          title="No Findings in Selected Scan"
          description="The selected scan completed with 0 cryptographic findings, so there are no priority tiers or risk breakdowns to display."
        />
      ) : (
        <>
          {/* Priority Tier Stat Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard
              title="High"
              value={riskSummary.by_priority.high ?? 0}
              description="Production key exchange, encryption, or broken ciphers"
              icon={ShieldAlert}
              loading={summaryLoading}
              variant="warning"
            />
            <StatCard
              title="Medium"
              value={riskSummary.by_priority.medium ?? 0}
              description="Production signatures, keygen, weak hashes, AES-128"
              icon={Gauge}
              loading={summaryLoading}
            />
            <StatCard
              title="Low"
              value={riskSummary.by_priority.low ?? 0}
              description="Non-production weak ciphers or adequate margin algorithms"
              icon={Layers}
              loading={summaryLoading}
            />
            <StatCard
              title="Needs review"
              value={riskSummary.by_priority.review ?? 0}
              description="Unknown algorithms, loaded keys, or unclassified items"
              icon={Clock}
              loading={summaryLoading}
            />
          </div>

          {/* Breakdown Cards: Risk Class, Operation, Path Kind */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Risk Class Breakdown */}
            <Card className="border-border bg-card card-spotlight rounded-[var(--radius)]">
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-medium">By Risk Class</CardTitle>
                <CardDescription className="text-xs">
                  {riskSummary.total_findings} total findings ({riskSummary.hybrid_required}{" "}
                  hybrid-eligible)
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {RISK_CLASS_KEYS.map((key) => {
                  const meta = RISK_CLASS_DISPLAY[key]
                  return (
                    <BreakdownRow
                      key={key}
                      label={meta.label}
                      count={riskSummary.by_risk_class[key] ?? 0}
                      total={riskSummary.total_findings}
                      barClass={meta.barClass}
                    />
                  )
                })}
              </CardContent>
            </Card>

            {/* Operation Breakdown */}
            <Card className="border-border bg-card card-spotlight rounded-[var(--radius)]">
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-medium">By Operation</CardTitle>
                <CardDescription className="text-xs">
                  Cryptographic primitives grouped by detected operation
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {operationEntries.length === 0 ? (
                  <p className="text-xs text-muted-foreground">No operations recorded.</p>
                ) : (
                  operationEntries.map(([op, count]) => (
                    <BreakdownRow
                      key={op}
                      label={op}
                      count={count}
                      total={riskSummary.total_findings}
                      barClass="bg-primary"
                    />
                  ))
                )}
              </CardContent>
            </Card>

            {/* Path Kind Breakdown */}
            <Card className="border-border bg-card card-spotlight rounded-[var(--radius)]">
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-medium">By Path Kind</CardTitle>
                <CardDescription className="text-xs">
                  Heuristic classification of source file locations
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {pathKindEntries.map(({ key, count }) => (
                  <BreakdownRow
                    key={key}
                    label={key}
                    count={count}
                    total={riskSummary.total_findings}
                    barClass={
                      key === "production" ? "bg-classical-weak" : "bg-muted-foreground"
                    }
                  />
                ))}
              </CardContent>
            </Card>
          </div>

          {/* Prioritized Findings List */}
          <Card className="border-border bg-card overflow-hidden">
            <CardHeader className="pb-3 border-b border-border/60">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <CardTitle className="text-sm font-semibold">
                    Prioritized Assessment List
                  </CardTitle>
                  <CardDescription className="text-xs mt-0.5">
                    Every finding ranked with its deterministic priority tier, rationale, and
                    direct link to Crypto Inventory.
                  </CardDescription>
                </div>
                <div className="flex items-center gap-2">
                  <label
                    htmlFor="risk-tier-filter"
                    className="text-xs text-muted-foreground shrink-0"
                  >
                    Priority tier:
                  </label>
                  <select
                    id="risk-tier-filter"
                    value={tierFilter}
                    onChange={(e) => setTierFilter(e.target.value)}
                    className="flex h-8 rounded-md border border-input bg-background px-2.5 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                  >
                    <option value="all">
                      All ({recommendations.length})
                    </option>
                    <option value="high">
                      high ({riskSummary.by_priority.high ?? 0})
                    </option>
                    <option value="review">
                      needs review ({riskSummary.by_priority.review ?? 0})
                    </option>
                    <option value="medium">
                      medium ({riskSummary.by_priority.medium ?? 0})
                    </option>
                    <option value="low">
                      low ({riskSummary.by_priority.low ?? 0})
                    </option>
                  </select>
                </div>
              </div>
            </CardHeader>

            <CardContent className="p-0">
              {prioritizedRows.length === 0 ? (
                <div className="p-6 text-center text-xs text-muted-foreground">
                  No findings match the selected priority tier.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-b border-border bg-muted/30 hover:bg-muted/30">
                        <TableHead className="w-[130px] text-xs font-semibold text-foreground">
                          Priority
                        </TableHead>
                        <TableHead className="text-xs font-semibold text-foreground">
                          Finding
                        </TableHead>
                        <TableHead className="text-xs font-semibold text-foreground">
                          Tier Reason
                        </TableHead>
                        <TableHead className="w-[150px] text-right text-xs font-semibold text-foreground">
                          Inventory
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {prioritizedRows.map(({ recommendation: rec, finding }) => {
                        const tierMeta = PRIORITY_META[rec.priority] ?? PRIORITY_META.review
                        const riskMeta = finding
                          ? RISK_CLASS_DISPLAY[finding.risk_class] ??
                            RISK_CLASS_DISPLAY.unknown
                          : RISK_CLASS_DISPLAY.unknown
                        const inventoryHref = `/inventory?project=${encodeURIComponent(
                          selectedProjectId
                        )}&scan=${encodeURIComponent(
                          selectedScanId
                        )}&finding=${encodeURIComponent(rec.finding_id)}`

                        return (
                          <TableRow
                            key={rec.id}
                            className="border-b border-border/60 hover:bg-muted/20"
                          >
                            <TableCell className="align-top py-3">
                              <Badge
                                variant="outline"
                                className={cn(
                                  "text-[11px] font-medium capitalize whitespace-nowrap",
                                  tierMeta.badgeClass
                                )}
                              >
                                {tierMeta.label}
                              </Badge>
                            </TableCell>
                            <TableCell className="align-top py-3 space-y-1">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="text-xs font-semibold text-foreground">
                                  {finding?.algorithm ?? "Finding"}
                                </span>
                                {finding && (
                                  <>
                                    <Badge
                                      variant="outline"
                                      className={cn("text-[10px]", riskMeta.badgeClass)}
                                    >
                                      {riskMeta.label}
                                    </Badge>
                                    <Badge
                                      variant="secondary"
                                      className="text-[10px] font-mono"
                                    >
                                      {finding.operation}
                                    </Badge>
                                  </>
                                )}
                                <Badge
                                  variant="outline"
                                  className="text-[10px] font-mono text-muted-foreground"
                                >
                                  {rec.path_kind}
                                </Badge>
                              </div>
                              {finding && (
                                <div className="text-[11px] font-mono text-muted-foreground">
                                  {finding.file_path}:{finding.line_number}
                                </div>
                              )}
                            </TableCell>
                            <TableCell className="align-top py-3 text-xs text-muted-foreground leading-relaxed">
                              {rec.priority_reason}
                            </TableCell>
                            <TableCell className="align-top py-3 text-right">
                              <Button
                                asChild
                                variant="outline"
                                size="sm"
                                className="h-7 text-xs gap-1"
                              >
                                <Link to={inventoryHref}>
                                  Inventory
                                  <ArrowUpRight className="h-3.5 w-3.5 stroke-[1.5]" />
                                </Link>
                              </Button>
                            </TableCell>
                          </TableRow>
                        )
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  )
}
