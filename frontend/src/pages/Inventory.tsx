import { useCallback, useEffect, useState } from "react"
import { useSearchParams } from "react-router-dom"
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Binary,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  FileCode,
  Filter,
  RefreshCw,
  Search,
  X,
} from "lucide-react"

import { EmptyState } from "@/components/shared/EmptyState"
import { PageHeader } from "@/components/shared/PageHeader"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { useToast } from "@/components/ui/use-toast"
import {
  api,
  type Finding,
  type Project,
  type RiskClass,
  type Scan,
} from "@/lib/api"
import { cn } from "@/lib/utils"

// Risk Badge Styling: Red for quantum-vulnerable, Amber for classical-weak, Teal for the rest
const RISK_BADGE_STYLES: Record<
  RiskClass,
  { label: string; className: string }
> = {
  quantum_vulnerable: {
    label: "Quantum Vulnerable",
    className:
      "border-quantum-vulnerable/40 bg-quantum-vulnerable/15 text-quantum-vulnerable",
  },
  classical_weak: {
    label: "Classical Weak",
    className:
      "border-classical-weak/40 bg-classical-weak/15 text-classical-weak",
  },
  quantum_reduced_margin: {
    label: "Reduced Margin",
    className:
      "border-secondary-foreground/40 bg-secondary/50 text-secondary-foreground",
  },
  no_known_quantum_risk: {
    label: "No known quantum risk",
    className:
      "border-secondary-foreground/40 bg-secondary/50 text-secondary-foreground",
  },
  unknown: {
    label: "Unknown",
    className: "border-border bg-muted/60 text-muted-foreground",
  },
}

type SortField =
  | "file_path"
  | "line_number"
  | "algorithm"
  | "risk_class"
  | "confidence"
  | "language"
  | "created_at"
type SortOrder = "asc" | "desc"

export function InventoryPage() {
  const { toast } = useToast()
  const [searchParams] = useSearchParams()
  const [pendingFindingId, setPendingFindingId] = useState<string>(
    () => searchParams.get("finding") ?? ""
  )

  // Data states
  const [findings, setFindings] = useState<Finding[]>([])
  const [totalCount, setTotalCount] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  // Filter reference data
  const [projects, setProjects] = useState<Project[]>([])
  const [projectScans, setProjectScans] = useState<Scan[]>([])

  // Filter states (seeded from query params when navigated from Risk Assessment)
  const [selectedProjectId, setSelectedProjectId] = useState<string>(
    () => searchParams.get("project") ?? ""
  )
  const [selectedScanId, setSelectedScanId] = useState<string>(
    () => searchParams.get("scan") ?? ""
  )
  const [selectedRiskClass, setSelectedRiskClass] = useState<string>("")
  const [selectedConfidence, setSelectedConfidence] = useState<string>("")
  const [selectedLanguage, setSelectedLanguage] = useState<string>("")
  const [algorithmFilter, setAlgorithmFilter] = useState<string>("")
  const [searchQuery, setSearchQuery] = useState<string>(
    () => searchParams.get("search") ?? ""
  )

  // Server-side sorting
  const [sortField, setSortField] = useState<SortField>("file_path")
  const [sortOrder, setSortOrder] = useState<SortOrder>("asc")

  // Server-side pagination
  const [limit, setLimit] = useState(() => (searchParams.get("finding") ? 200 : 25))
  const [offset, setOffset] = useState(0)

  // Selected finding for Detail Panel
  const [activeFinding, setActiveFinding] = useState<Finding | null>(null)
  const [copiedSnippet, setCopiedSnippet] = useState(false)

  // Load project list once on mount
  useEffect(() => {
    let cancelled = false
    const loadProjects = async () => {
      try {
        const data = await api.getProjects()
        if (!cancelled) {
          setProjects(data)
        }
      } catch {
        // Silently fall back if projects cannot be loaded
      }
    }
    void loadProjects()
    return () => {
      cancelled = true
    }
  }, [])

  // When project changes, fetch its scans
  useEffect(() => {
    let cancelled = false
    const loadScans = async () => {
      if (!selectedProjectId) {
        setProjectScans([])
        setSelectedScanId("")
        return
      }
      try {
        const scans = await api.getProjectScans(selectedProjectId)
        if (!cancelled) {
          setProjectScans(scans)
          setSelectedScanId((prev) =>
            prev && scans.some((s) => s.id === prev) ? prev : ""
          )
        }
      } catch {
        if (!cancelled) setProjectScans([])
      }
    }
    void loadScans()
    return () => {
      cancelled = true
    }
  }, [selectedProjectId])

  // Fetch findings matching all server-side filters, sorting & pagination
  const fetchFindings = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await api.getFindings({
        project: selectedProjectId || undefined,
        scan: selectedScanId || undefined,
        risk_class: selectedRiskClass || undefined,
        confidence: selectedConfidence || undefined,
        language: selectedLanguage || undefined,
        algorithm: algorithmFilter.trim() || undefined,
        search: searchQuery.trim() || undefined,
        sort_by: sortField,
        sort_order: sortOrder,
        limit,
        offset,
      })
      setFindings(res.findings)
      setTotalCount(res.total)
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to load findings inventory"
      setError(msg)
      toast({
        title: "Inventory Query Error",
        description: msg,
        variant: "destructive",
      })
    } finally {
      setLoading(false)
    }
  }, [
    selectedProjectId,
    selectedScanId,
    selectedRiskClass,
    selectedConfidence,
    selectedLanguage,
    algorithmFilter,
    searchQuery,
    sortField,
    sortOrder,
    limit,
    offset,
    toast,
  ])

  useEffect(() => {
    if (!pendingFindingId || findings.length === 0) return
    const matched = findings.find((item) => item.id === pendingFindingId)
    if (matched) {
      setActiveFinding(matched)
      setPendingFindingId("")
    }
  }, [findings, pendingFindingId])

  useEffect(() => {
    let cancelled = false
    const run = async () => {
      if (!cancelled) {
        await fetchFindings()
      }
    }
    void run()
    return () => {
      cancelled = true
    }
  }, [fetchFindings])

  // Reset pagination offset whenever a filter or search changes
  const handleFilterChange = (setter: (val: string) => void, val: string) => {
    setter(val)
    setOffset(0)
  }

  const handleClearFilters = () => {
    setSelectedProjectId("")
    setSelectedScanId("")
    setSelectedRiskClass("")
    setSelectedConfidence("")
    setSelectedLanguage("")
    setAlgorithmFilter("")
    setSearchQuery("")
    setOffset(0)
  }

  const hasActiveFilters = Boolean(
    selectedProjectId ||
      selectedScanId ||
      selectedRiskClass ||
      selectedConfidence ||
      selectedLanguage ||
      algorithmFilter.trim() ||
      searchQuery.trim()
  )

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortOrder((prev) => (prev === "asc" ? "desc" : "asc"))
    } else {
      setSortField(field)
      setSortOrder("asc")
    }
    setOffset(0)
  }

  const renderSortIndicator = (field: SortField) => {
    if (sortField !== field) {
      return (
        <ArrowUpDown className="h-3 w-3 text-muted-foreground/40 ml-1.5 inline-block shrink-0" />
      )
    }
    return sortOrder === "asc" ? (
      <ArrowUp className="h-3 w-3 text-primary ml-1.5 inline-block shrink-0" />
    ) : (
      <ArrowDown className="h-3 w-3 text-primary ml-1.5 inline-block shrink-0" />
    )
  }

  const handleCopyEvidence = (text: string) => {
    void navigator.clipboard.writeText(text)
    setCopiedSnippet(true)
    setTimeout(() => setCopiedSnippet(false), 2000)
  }

  const totalPages = Math.max(1, Math.ceil(totalCount / limit))
  const currentPage = Math.floor(offset / limit) + 1

  return (
    <div className="space-y-6">
      <PageHeader
        title="Crypto Inventory"
        description="Comprehensive inventory of cryptographic APIs, operations, and algorithm implementations detected in source."
        action={
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={fetchFindings}
            disabled={loading}
            className="h-8 gap-1.5 text-xs"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5 stroke-[1.5]", loading && "animate-spin")}
            />
            Refresh
          </Button>
        }
      />

      {/* Filter and Search Bar */}
      <Card className="border-border bg-card">
        <CardContent className="p-4 space-y-3">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            {/* Search Input */}
            <div className="relative flex-1">
              <Search className="absolute left-3 top-2.5 h-4 w-4 text-muted-foreground stroke-[1.5]" />
              <Input
                value={searchQuery}
                onChange={(e) =>
                  handleFilterChange(setSearchQuery, e.target.value)
                }
                placeholder="Search file path, algorithm, evidence, or explanation..."
                className="pl-9 h-9 text-xs"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => handleFilterChange(setSearchQuery, "")}
                  className="absolute right-2.5 top-2.5 text-muted-foreground hover:text-foreground"
                >
                  <X className="h-4 w-4" />
                </button>
              )}
            </div>

            {/* Quick Algorithm Filter */}
            <div className="w-full md:w-56">
              <Input
                value={algorithmFilter}
                onChange={(e) =>
                  handleFilterChange(setAlgorithmFilter, e.target.value)
                }
                placeholder="Algorithm (e.g. RSA, SHA)..."
                className="h-9 text-xs font-mono"
              />
            </div>
          </div>

          {/* Dropdown Filters Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2.5 pt-1">
            {/* Project Filter */}
            <div>
              <label
                htmlFor="inventory-project-filter"
                className="text-[11px] font-medium text-muted-foreground block mb-1"
              >
                Project
              </label>
              <select
                id="inventory-project-filter"
                value={selectedProjectId}
                onChange={(e) =>
                  handleFilterChange(setSelectedProjectId, e.target.value)
                }
                className="flex h-8 w-full rounded-md border border-input bg-background px-2 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                <option value="">All Projects</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>

            {/* Scan Filter */}
            <div>
              <label
                htmlFor="inventory-scan-filter"
                className="text-[11px] font-medium text-muted-foreground block mb-1"
              >
                Scan Archive
              </label>
              <select
                id="inventory-scan-filter"
                value={selectedScanId}
                onChange={(e) =>
                  handleFilterChange(setSelectedScanId, e.target.value)
                }
                disabled={!selectedProjectId || projectScans.length === 0}
                className="flex h-8 w-full rounded-md border border-input bg-background px-2 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:opacity-50"
              >
                <option value="">
                  {selectedProjectId
                    ? projectScans.length > 0
                      ? "All Project Scans"
                      : "No scans found"
                    : "Select project first"}
                </option>
                {projectScans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.source_path} ({s.id.slice(0, 8)})
                  </option>
                ))}
              </select>
            </div>

            {/* Risk Class Filter */}
            <div>
              <label
                htmlFor="inventory-risk-filter"
                className="text-[11px] font-medium text-muted-foreground block mb-1"
              >
                Risk Class
              </label>
              <select
                id="inventory-risk-filter"
                value={selectedRiskClass}
                onChange={(e) =>
                  handleFilterChange(setSelectedRiskClass, e.target.value)
                }
                className="flex h-8 w-full rounded-md border border-input bg-background px-2 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                <option value="">All Risk Classes</option>
                <option value="quantum_vulnerable">Quantum Vulnerable</option>
                <option value="classical_weak">Classical Weak</option>
                <option value="quantum_reduced_margin">Reduced Margin</option>
                <option value="no_known_quantum_risk">No known quantum risk</option>
                <option value="unknown">Unknown</option>
              </select>
            </div>

            {/* Confidence Filter */}
            <div>
              <label
                htmlFor="inventory-confidence-filter"
                className="text-[11px] font-medium text-muted-foreground block mb-1"
              >
                Confidence
              </label>
              <select
                id="inventory-confidence-filter"
                value={selectedConfidence}
                onChange={(e) =>
                  handleFilterChange(setSelectedConfidence, e.target.value)
                }
                className="flex h-8 w-full rounded-md border border-input bg-background px-2 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                <option value="">All Confidences</option>
                <option value="confirmed">Confirmed</option>
                <option value="potential">Potential</option>
                <option value="unknown">Unknown</option>
              </select>
            </div>

            {/* Language Filter */}
            <div>
              <label
                htmlFor="inventory-language-filter"
                className="text-[11px] font-medium text-muted-foreground block mb-1"
              >
                Language
              </label>
              <select
                id="inventory-language-filter"
                value={selectedLanguage}
                onChange={(e) =>
                  handleFilterChange(setSelectedLanguage, e.target.value)
                }
                className="flex h-8 w-full rounded-md border border-input bg-background px-2 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                <option value="">All Languages</option>
                <option value="python">Python</option>
                <option value="java">Java</option>
                <option value="javascript">JavaScript</option>
                <option value="typescript">TypeScript</option>
              </select>
            </div>
          </div>

          {hasActiveFilters && (
            <div className="flex items-center justify-between pt-1">
              <span className="text-[11px] text-muted-foreground flex items-center gap-1.5">
                <Filter className="h-3 w-3 stroke-[1.5]" />
                Active filters applied
              </span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={handleClearFilters}
                className="h-6 text-[11px] text-muted-foreground hover:text-foreground px-2"
              >
                Clear all filters
              </Button>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Main Content Area */}
      {loading && findings.length === 0 ? (
        <Card className="border-border bg-card">
          <CardHeader className="pb-3">
            <Skeleton className="h-5 w-48" />
            <Skeleton className="h-3 w-72 mt-1" />
          </CardHeader>
          <CardContent className="space-y-3">
            <Skeleton className="h-10 w-full rounded-md" />
            <Skeleton className="h-10 w-full rounded-md" />
            <Skeleton className="h-10 w-full rounded-md" />
            <Skeleton className="h-10 w-full rounded-md" />
            <Skeleton className="h-10 w-full rounded-md" />
          </CardContent>
        </Card>
      ) : error ? (
        <div
          role="alert"
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-[var(--radius)] border border-destructive/40 bg-destructive/10 px-4 py-3 text-xs text-destructive"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 stroke-[1.5]" />
            <span className="leading-relaxed">{error}</span>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={fetchFindings}
            className="h-7 text-xs border-destructive/40 text-destructive hover:bg-destructive/15 shrink-0"
          >
            Retry
          </Button>
        </div>
      ) : findings.length === 0 ? (
        <EmptyState
          icon={Binary}
          title={hasActiveFilters ? "No Findings Match Filters" : "No Cryptographic Findings Recorded"}
          description={
            hasActiveFilters
              ? "Try broadening your search term or adjusting filter values."
              : "Upload and scan a repository archive in Repository Scanner to catalog cryptographic operations."
          }
          action={
            hasActiveFilters ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleClearFilters}
                className="text-xs h-8"
              >
                Reset Filters
              </Button>
            ) : undefined
          }
        />
      ) : (
        <Card className="border-border bg-card overflow-hidden">
          <CardHeader className="pb-3 border-b border-border/60">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <CardTitle className="text-sm font-semibold">
                  Discovered Cryptographic Operations
                </CardTitle>
                <Badge variant="secondary" className="text-[11px] font-mono">
                  {totalCount} total
                </Badge>
              </div>
              <div className="text-xs text-muted-foreground">
                Showing {totalCount === 0 ? 0 : offset + 1}–
                {Math.min(offset + limit, totalCount)} of {totalCount} findings
              </div>
            </div>
          </CardHeader>

          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="border-b border-border bg-muted/30 hover:bg-muted/30">
                    <TableHead className="w-1/4">
                      <button
                        type="button"
                        onClick={() => handleSort("file_path")}
                        className="flex items-center text-xs font-semibold text-foreground hover:text-primary transition-colors focus:outline-none"
                      >
                        Location
                        {renderSortIndicator("file_path")}
                      </button>
                    </TableHead>
                    <TableHead>
                      <button
                        type="button"
                        onClick={() => handleSort("algorithm")}
                        className="flex items-center text-xs font-semibold text-foreground hover:text-primary transition-colors focus:outline-none"
                      >
                        Algorithm
                        {renderSortIndicator("algorithm")}
                      </button>
                    </TableHead>
                    <TableHead>Operation</TableHead>
                    <TableHead>
                      <button
                        type="button"
                        onClick={() => handleSort("risk_class")}
                        className="flex items-center text-xs font-semibold text-foreground hover:text-primary transition-colors focus:outline-none"
                      >
                        Risk Class
                        {renderSortIndicator("risk_class")}
                      </button>
                    </TableHead>
                    <TableHead>
                      <button
                        type="button"
                        onClick={() => handleSort("confidence")}
                        className="flex items-center text-xs font-semibold text-foreground hover:text-primary transition-colors focus:outline-none"
                      >
                        Confidence
                        {renderSortIndicator("confidence")}
                      </button>
                    </TableHead>
                    <TableHead>
                      <button
                        type="button"
                        onClick={() => handleSort("language")}
                        className="flex items-center text-xs font-semibold text-foreground hover:text-primary transition-colors focus:outline-none"
                      >
                        Language
                        {renderSortIndicator("language")}
                      </button>
                    </TableHead>
                    <TableHead className="max-w-xs">Evidence</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {findings.map((f) => {
                    const risk =
                      RISK_BADGE_STYLES[f.risk_class] ||
                      RISK_BADGE_STYLES.unknown
                    return (
                      <TableRow
                        key={f.id}
                        onClick={() => setActiveFinding(f)}
                        className="border-b border-border hover:bg-muted/40 cursor-pointer transition-colors"
                      >
                        <TableCell className="font-mono text-xs text-foreground whitespace-nowrap">
                          {f.file_path}:{f.line_number}
                        </TableCell>
                        <TableCell className="text-xs font-semibold text-foreground whitespace-nowrap">
                          {f.algorithm}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground whitespace-nowrap">
                          {f.operation}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <Badge
                            variant="outline"
                            className={cn("text-[11px]", risk.className)}
                          >
                            {risk.label}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground whitespace-nowrap capitalize">
                          {f.confidence}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground whitespace-nowrap">
                          {f.language}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground max-w-xs truncate">
                          {f.evidence}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>

            {/* Pagination Controls */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-4 border-t border-border">
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <span>Rows per page:</span>
                <select
                  value={limit}
                  onChange={(e) => {
                    setLimit(Number(e.target.value))
                    setOffset(0)
                  }}
                  className="h-8 rounded-md border border-input bg-background px-2 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                >
                  <option value={10}>10</option>
                  <option value={25}>25</option>
                  <option value={50}>50</option>
                  <option value={100}>100</option>
                </select>
                <span className="hidden sm:inline-block">
                  Page {currentPage} of {totalPages}
                </span>
              </div>

              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() =>
                    setOffset((prev) => Math.max(0, prev - limit))
                  }
                  disabled={offset === 0 || loading}
                  className="h-8 text-xs gap-1"
                >
                  <ChevronLeft className="h-3.5 w-3.5 stroke-[1.5]" />
                  Previous
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setOffset((prev) => prev + limit)}
                  disabled={offset + limit >= totalCount || loading}
                  className="h-8 text-xs gap-1"
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5 stroke-[1.5]" />
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Detail Panel Dialog */}
      <Dialog
        open={Boolean(activeFinding)}
        onOpenChange={(open) => {
          if (!open) setActiveFinding(null)
        }}
      >
        <DialogContent className="sm:max-w-2xl border-border bg-card text-foreground max-h-[90vh] overflow-y-auto">
          {activeFinding && (
            <div className="space-y-5">
              <DialogHeader>
                <div className="flex items-center gap-2 flex-wrap pb-1">
                  <DialogTitle className="text-base font-semibold text-foreground">
                    {activeFinding.algorithm} ({activeFinding.operation})
                  </DialogTitle>
                  <Badge
                    variant="outline"
                    className={cn(
                      "text-[11px]",
                      (
                        RISK_BADGE_STYLES[activeFinding.risk_class] ||
                        RISK_BADGE_STYLES.unknown
                      ).className
                    )}
                  >
                    {
                      (
                        RISK_BADGE_STYLES[activeFinding.risk_class] ||
                        RISK_BADGE_STYLES.unknown
                      ).label
                    }
                  </Badge>
                  <Badge
                    variant="secondary"
                    className="text-[11px] capitalize"
                  >
                    Confidence: {activeFinding.confidence}
                  </Badge>
                </div>
                <DialogDescription className="text-xs text-muted-foreground flex items-center gap-2 font-mono">
                  <FileCode className="h-3.5 w-3.5 stroke-[1.5] text-primary shrink-0" />
                  <span>
                    {activeFinding.file_path}:{activeFinding.line_number}
                  </span>
                </DialogDescription>
              </DialogHeader>

              {/* Code Snippet / Evidence */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span className="font-medium text-foreground">Evidence</span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => handleCopyEvidence(activeFinding.evidence)}
                    className="h-6 text-[11px] gap-1 px-2 text-muted-foreground hover:text-foreground"
                  >
                    {copiedSnippet ? (
                      <>
                        <Check className="h-3 w-3 text-primary stroke-[1.5]" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3 stroke-[1.5]" />
                        Copy Code
                      </>
                    )}
                  </Button>
                </div>
                <pre className="rounded-lg border border-border bg-background/80 p-3.5 overflow-x-auto text-xs font-mono text-foreground leading-relaxed">
                  <code>{activeFinding.evidence}</code>
                </pre>
              </div>

              {/* Metadata Attributes Grid */}
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                <div className="rounded-lg border border-border bg-background/50 p-2.5 space-y-0.5">
                  <div className="text-[10px] text-muted-foreground uppercase font-mono">
                    API / Library
                  </div>
                  <div className="text-xs font-medium font-mono text-foreground">
                    {activeFinding.api_or_library}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-background/50 p-2.5 space-y-0.5">
                  <div className="text-[10px] text-muted-foreground uppercase font-mono">
                    Language
                  </div>
                  <div className="text-xs font-medium font-mono text-foreground capitalize">
                    {activeFinding.language}
                  </div>
                </div>
                <div className="rounded-lg border border-border bg-background/50 p-2.5 space-y-0.5">
                  <div className="text-[10px] text-muted-foreground uppercase font-mono">
                    Operation
                  </div>
                  <div className="text-xs font-medium font-mono text-foreground">
                    {activeFinding.operation}
                  </div>
                </div>
              </div>

              {/* Explanation Section */}
              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-foreground">Explanation</h4>
                <div className="rounded-lg border border-border bg-background/50 p-3 text-xs text-muted-foreground leading-relaxed">
                  {activeFinding.explanation}
                </div>
              </div>

              {/* Remediation Section */}
              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-foreground">
                  NIST PQC Remediation Guidance
                </h4>
                <div className="rounded-lg border border-border bg-background/50 p-3 text-xs text-muted-foreground leading-relaxed">
                  {activeFinding.remediation}
                </div>
              </div>

              {/* Parameters if non-empty */}
              {activeFinding.parameters &&
                Object.keys(activeFinding.parameters).length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="text-xs font-semibold text-foreground">Parameters</h4>
                    <div className="rounded-lg border border-border bg-background/50 p-3 font-mono text-[11px] text-muted-foreground space-y-1">
                      {Object.entries(activeFinding.parameters).map(
                        ([k, v]) => (
                          <div key={k} className="flex items-center gap-2">
                            <span className="text-foreground">{k}:</span>
                            <span>{JSON.stringify(v)}</span>
                          </div>
                        )
                      )}
                    </div>
                  </div>
                )}

              {/* IDs and Audit trace */}
              <div className="pt-2 border-t border-border flex flex-wrap items-center justify-between text-[10px] font-mono text-muted-foreground gap-2">
                <span>Finding ID: {activeFinding.id}</span>
                <span>Scan ID: {activeFinding.scan_id}</span>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  )
}
