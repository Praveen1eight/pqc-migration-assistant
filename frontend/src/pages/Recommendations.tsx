import { useCallback, useEffect, useMemo, useState } from "react"
import { Link, useSearchParams } from "react-router-dom"
import {
  AlertTriangle,
  ArrowUpRight,
  BookOpen,
  Filter,
  FolderKanban,
  GitBranch,
  Layers,
  RefreshCw,
  ScanSearch,
  Sparkles,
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
  api,
  type Finding,
  type PriorityTier,
  type Project,
  type Recommendation,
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

const STANDARD_LABELS: Record<string, string> = {
  "FIPS-203": "FIPS-203 (ML-KEM)",
  "FIPS-204": "FIPS-204 (ML-DSA)",
  "FIPS-205": "FIPS-205 (SLH-DSA)",
}

const FALLBACK_LIBRARY_NOTICE =
  "candidate, unverified; check maturity and licensing before use"

interface RecommendationEntry {
  recommendation: Recommendation
  finding?: Finding
}

export function RecommendationsPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const initialProjectParam = searchParams.get("project") ?? ""
  const initialScanParam = searchParams.get("scan") ?? ""

  const [projects, setProjects] = useState<Project[]>([])
  const [scans, setScans] = useState<Scan[]>([])
  const [selectedProjectId, setSelectedProjectId] = useState<string>(initialProjectParam)
  const [selectedScanId, setSelectedScanId] = useState<string>(initialScanParam)

  const [projectsLoading, setProjectsLoading] = useState(true)
  const [scansLoading, setScansLoading] = useState(false)
  const [recsLoading, setRecsLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const [recommendations, setRecommendations] = useState<Recommendation[]>([])
  const [tierFilter, setTierFilter] = useState<string>("all")
  const [standardFilter, setStandardFilter] = useState<string>("all")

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

  const loadScansForProject = useCallback(async (projectId: string) => {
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
  }, [])

  useEffect(() => {
    if (selectedProjectId) {
      void loadScansForProject(selectedProjectId)
    }
  }, [selectedProjectId, loadScansForProject])

  const loadRecommendations = useCallback(async (scanId: string) => {
    if (!scanId) {
      setRecommendations([])
      return
    }
    setRecsLoading(true)
    setError(null)
    try {
      const data = await api.getScanRecommendations(scanId)
      setRecommendations(data)
    } catch (err) {
      setRecommendations([])
      setError(
        err instanceof Error ? err.message : "Failed to load recommendations"
      )
    } finally {
      setRecsLoading(false)
    }
  }, [])

  useEffect(() => {
    if (selectedScanId) {
      void loadRecommendations(selectedScanId)
    } else {
      setRecommendations([])
    }
  }, [selectedScanId, loadRecommendations])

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

  const summaryCounts = useMemo(() => {
    let fips203 = 0
    let fips204 = 0
    let unassigned = 0
    for (const r of recommendations) {
      if (r.fips_standard === "FIPS-203") fips203 += 1
      else if (r.fips_standard === "FIPS-204") fips204 += 1
      else if (!r.fips_standard) unassigned += 1
    }
    return {
      total: recommendations.length,
      fips203,
      fips204,
      unassigned,
    }
  }, [recommendations])

  const filteredEntries = useMemo<RecommendationEntry[]>(() => {
    return recommendations
      .map((rec) => ({
        recommendation: rec,
        finding: findingsById.get(rec.finding_id),
      }))
      .filter(({ recommendation: rec }) => {
        if (tierFilter !== "all" && rec.priority !== tierFilter) {
          return false
        }
        if (standardFilter === "none") {
          return !rec.fips_standard
        }
        if (standardFilter !== "all") {
          return (
            rec.fips_standard === standardFilter ||
            rec.conservative_fips === standardFilter
          )
        }
        return true
      })
      .sort((a, b) => {
        const orderA = PRIORITY_META[a.recommendation.priority]?.order ?? 99
        const orderB = PRIORITY_META[b.recommendation.priority]?.order ?? 99
        if (orderA !== orderB) return orderA - orderB
        const fileA = a.finding?.file_path ?? ""
        const fileB = b.finding?.file_path ?? ""
        if (fileA !== fileB) return fileA.localeCompare(fileB)
        return (a.finding?.line_number ?? 0) - (b.finding?.line_number ?? 0)
      })
  }, [recommendations, findingsById, tierFilter, standardFilter])

  const isLoading = projectsLoading || scansLoading || recsLoading
  const hasFilters = tierFilter !== "all" || standardFilter !== "all"

  return (
    <div className="space-y-6">
      <PageHeader
        title="PQC Recommendations"
        description="Targeted NIST standards mappings: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA)."
        action={
          selectedScanId ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void loadRecommendations(selectedScanId)}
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

      {/* Scan Selector & Filters */}
      <Card className="border-border bg-card">
        <CardContent className="p-4 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label
                htmlFor="recs-project-select"
                className="text-xs font-medium text-muted-foreground flex items-center gap-1.5"
              >
                <FolderKanban className="h-3.5 w-3.5 stroke-[1.5]" />
                Project
              </label>
              <select
                id="recs-project-select"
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
                htmlFor="recs-scan-select"
                className="text-xs font-medium text-muted-foreground flex items-center gap-1.5"
              >
                <ScanSearch className="h-3.5 w-3.5 stroke-[1.5]" />
                Scan Run
              </label>
              <select
                id="recs-scan-select"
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

          <div className="pt-3 border-t border-border/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <Filter className="h-3.5 w-3.5 stroke-[1.5]" />
                <span>Filters:</span>
              </div>

              <div className="flex items-center gap-2">
                <label
                  htmlFor="recs-tier-filter"
                  className="text-xs text-muted-foreground"
                >
                  Tier
                </label>
                <select
                  id="recs-tier-filter"
                  value={tierFilter}
                  onChange={(e) => setTierFilter(e.target.value)}
                  className="flex h-8 rounded-md border border-input bg-background px-2.5 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                >
                  <option value="all">All tiers</option>
                  <option value="high">high</option>
                  <option value="review">needs review</option>
                  <option value="medium">medium</option>
                  <option value="low">low</option>
                </select>
              </div>

              <div className="flex items-center gap-2">
                <label
                  htmlFor="recs-standard-filter"
                  className="text-xs text-muted-foreground"
                >
                  Standard
                </label>
                <select
                  id="recs-standard-filter"
                  value={standardFilter}
                  onChange={(e) => setStandardFilter(e.target.value)}
                  className="flex h-8 rounded-md border border-input bg-background px-2.5 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                >
                  <option value="all">All standards</option>
                  <option value="FIPS-203">FIPS-203 (ML-KEM)</option>
                  <option value="FIPS-204">FIPS-204 (ML-DSA)</option>
                  <option value="FIPS-205">FIPS-205 (SLH-DSA)</option>
                  <option value="none">No NIST standard</option>
                </select>
              </div>
            </div>

            {hasFilters && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setTierFilter("all")
                  setStandardFilter("all")
                }}
                className="h-7 text-xs text-muted-foreground hover:text-foreground self-start sm:self-auto"
              >
                Reset Filters
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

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
                ? void loadRecommendations(selectedScanId)
                : void loadProjectsAndDefaultScan()
            }
            className="h-7 text-xs border-destructive/40 text-destructive hover:bg-destructive/15 shrink-0"
          >
            Retry
          </Button>
        </div>
      )}

      {/* Loading State */}
      {isLoading && recommendations.length === 0 ? (
        <div className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <Skeleton className="h-28 rounded-[var(--radius)]" />
            <Skeleton className="h-28 rounded-[var(--radius)]" />
            <Skeleton className="h-28 rounded-[var(--radius)]" />
            <Skeleton className="h-28 rounded-[var(--radius)]" />
          </div>
          <Skeleton className="h-44 rounded-[var(--radius)]" />
          <Skeleton className="h-44 rounded-[var(--radius)]" />
        </div>
      ) : !selectedScanId ? (
        <EmptyState
          icon={Sparkles}
          title="No Scan Selected"
          description="Upload and scan a repository in Repository Scanner to generate NIST PQC replacement guidance per finding."
          action={
            <Button asChild size="sm" variant="outline" className="text-xs h-8">
              <Link to="/scanner">Go to Repository Scanner</Link>
            </Button>
          }
        />
      ) : recommendations.length === 0 ? (
        <EmptyState
          icon={Sparkles}
          title="No Recommendations Available"
          description="The selected scan recorded 0 cryptographic findings, so no PQC recommendations were generated."
        />
      ) : (
        <>
          {/* Summary Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard
              title="Total Findings"
              value={summaryCounts.total}
              description="Recommendations evaluated for scan"
              icon={Sparkles}
              loading={recsLoading}
            />
            <StatCard
              title="FIPS-203 (ML-KEM)"
              value={summaryCounts.fips203}
              description="Key encapsulation & RSA transport"
              icon={Layers}
              loading={recsLoading}
            />
            <StatCard
              title="FIPS-204 (ML-DSA)"
              value={summaryCounts.fips204}
              description="Digital signature replacements"
              icon={BookOpen}
              loading={recsLoading}
            />
            <StatCard
              title="No NIST Standard"
              value={summaryCounts.unassigned}
              description="Classical fixes, no known quantum risk, keygen, or key-load"
              icon={ScanSearch}
              loading={recsLoading}
            />
          </div>

          {filteredEntries.length === 0 ? (
            <EmptyState
              icon={Filter}
              title="No Recommendations Match Filters"
              description="Adjust the priority tier or NIST standard filter to view matching findings."
              action={
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setTierFilter("all")
                    setStandardFilter("all")
                  }}
                  className="text-xs h-8"
                >
                  Reset Filters
                </Button>
              }
            />
          ) : (
            <div className="space-y-4">
              {filteredEntries.map(({ recommendation: rec, finding }) => {
                const tierMeta =
                  PRIORITY_META[rec.priority] ?? PRIORITY_META.review
                const isKeygenOrKeyLoad =
                  finding?.operation === "keygen" ||
                  finding?.operation === "key-load"
                const hasCandidateLibraries =
                  rec.candidate_libraries && rec.candidate_libraries.length > 0

                const inventoryHref = `/inventory?project=${encodeURIComponent(
                  selectedProjectId
                )}&scan=${encodeURIComponent(
                  selectedScanId
                )}&finding=${encodeURIComponent(rec.finding_id)}`

                return (
                  <Card
                    key={rec.id}
                    className="border-border bg-card card-spotlight rounded-[var(--radius)]"
                  >
                    <CardHeader className="pb-3 border-b border-border/60">
                      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                        <div className="space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <CardTitle className="text-sm font-semibold text-foreground">
                              {finding?.algorithm ?? "Cryptographic Finding"}
                            </CardTitle>

                            {finding && (
                              <Badge
                                variant="secondary"
                                className="text-[11px] font-mono"
                              >
                                {finding.operation}
                              </Badge>
                            )}

                            <Badge
                              variant="outline"
                              className="text-[11px] font-mono text-muted-foreground"
                            >
                              {rec.path_kind}
                            </Badge>

                            {/* NIST standard badge (omitted for keygen/key-load or unassigned) */}
                            {!isKeygenOrKeyLoad && rec.fips_standard && (
                              <Badge
                                variant="outline"
                                className="text-[11px] font-medium border-primary/40 bg-primary/10 text-primary"
                              >
                                {STANDARD_LABELS[rec.fips_standard] ??
                                  rec.fips_standard}
                              </Badge>
                            )}

                            {!isKeygenOrKeyLoad && rec.pqc_algorithm && (
                              <Badge
                                variant="outline"
                                className="text-[11px] font-mono border-border bg-muted/40 text-foreground"
                              >
                                {rec.pqc_algorithm}
                              </Badge>
                            )}

                            {!isKeygenOrKeyLoad &&
                              !rec.fips_standard &&
                              rec.classical_replacement && (
                                <Badge
                                  variant="outline"
                                  className="text-[11px] font-mono border-classical-weak/40 bg-classical-weak/10 text-classical-weak"
                                >
                                  Classical replacement: {rec.classical_replacement}
                                </Badge>
                              )}

                            {/* Priority tier badge */}
                            <Badge
                              variant="outline"
                              className={cn(
                                "text-[11px] font-medium capitalize",
                                tierMeta.badgeClass
                              )}
                            >
                              {tierMeta.label}
                            </Badge>
                          </div>

                          {finding && (
                            <CardDescription className="text-xs font-mono">
                              {finding.file_path}:{finding.line_number}
                            </CardDescription>
                          )}
                        </div>

                        <Button
                          asChild
                          variant="outline"
                          size="sm"
                          className="h-7 text-xs gap-1 shrink-0 self-start"
                        >
                          <Link to={inventoryHref}>
                            View in Inventory
                            <ArrowUpRight className="h-3.5 w-3.5 stroke-[1.5]" />
                          </Link>
                        </Button>
                      </div>
                    </CardHeader>

                    <CardContent className="pt-4 space-y-3 text-xs">
                      {/* Classical replacement notice (not a quantum issue; no PQC algorithm applies) */}
                      {!isKeygenOrKeyLoad && rec.classical_replacement && (
                        <div className="rounded-lg border border-classical-weak/40 bg-classical-weak/10 px-3 py-2 space-y-1">
                          <div className="font-medium text-foreground">
                            Classical replacement:{" "}
                            <span className="font-mono text-classical-weak">
                              {rec.classical_replacement}
                            </span>
                          </div>
                          <p className="text-muted-foreground">
                            Not a quantum issue; no PQC algorithm applies
                          </p>
                        </div>
                      )}

                      {/* Key type / purpose determination notice for keygen and key-load */}
                      {isKeygenOrKeyLoad && (
                        <div className="rounded-lg border border-border bg-muted/30 px-3 py-2 text-muted-foreground">
                          <span className="font-medium text-foreground">
                            Determine the key type or purpose first
                          </span>{" "}
                          {finding?.operation === "key-load"
                            ? "— inspect the loaded key or certificate to determine its algorithm before selecting a post-quantum replacement."
                            : "— identify the key generation purpose (signature vs. key establishment) from related cryptographic operations in the codebase."}
                        </div>
                      )}

                      {/* Priority tier reason */}
                      <div className="space-y-1">
                        <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                          Priority Rationale ({tierMeta.label})
                        </div>
                        <p className="text-foreground leading-relaxed">
                          {rec.priority_reason}
                        </p>
                      </div>

                      {/* Engineering rationale */}
                      <div className="space-y-1">
                        <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                          Technical Rationale
                        </div>
                        <p className="text-muted-foreground leading-relaxed">
                          {rec.rationale}
                        </p>
                        {!isKeygenOrKeyLoad &&
                          rec.conservative_algorithm &&
                          rec.conservative_fips && (
                            <p className="text-muted-foreground pt-1">
                              Conservative option:{" "}
                              <span className="font-mono text-foreground">
                                {rec.conservative_algorithm} ({rec.conservative_fips})
                              </span>
                            </p>
                          )}
                      </div>

                      {/* Hybrid note */}
                      {rec.hybrid && (
                        <div className="rounded-lg border border-border bg-secondary/20 px-3 py-2.5 space-y-1">
                          <div className="flex items-center gap-1.5 font-medium text-foreground">
                            <GitBranch className="h-3.5 w-3.5 text-primary stroke-[1.5]" />
                            <span>Hybrid may apply, see reason</span>
                          </div>
                          {rec.hybrid_reason && (
                            <p className="text-muted-foreground leading-relaxed pl-5">
                              {rec.hybrid_reason}
                            </p>
                          )}
                        </div>
                      )}

                      {/* Candidate libraries (hidden when empty) */}
                      {hasCandidateLibraries && (
                        <div className="pt-1 flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-t border-border/50">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="text-muted-foreground">
                              Candidate libraries:
                            </span>
                            {rec.candidate_libraries.map((lib) => (
                              <Badge
                                key={lib}
                                variant="secondary"
                                className="text-[11px] font-mono"
                              >
                                {lib}
                              </Badge>
                            ))}
                          </div>
                          <span className="text-[11px] text-classical-weak">
                            {rec.candidate_libraries_notice ||
                              FALLBACK_LIBRARY_NOTICE}
                          </span>
                        </div>
                      )}
                    </CardContent>
                  </Card>
                )
              })}
            </div>
          )}
        </>
      )}
    </div>
  )
}
