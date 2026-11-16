import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
} from "react"
import { Link } from "react-router-dom"
import {
  AlertTriangle,
  FileArchive,
  FolderKanban,
  Loader2,
  Play,
  RefreshCw,
  ScanSearch,
  Upload,
  X,
} from "lucide-react"

import { EmptyState } from "@/components/shared/EmptyState"
import { PageHeader } from "@/components/shared/PageHeader"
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
  type Project,
  type RiskClass,
  type Scan,
  type ScanStatus,
} from "@/lib/api"
import { cn } from "@/lib/utils"

const MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
const PREVIEW_FINDINGS_LIMIT = 50

const RISK_DISPLAY: Record<RiskClass, { label: string; className: string }> = {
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
      "border-classical-weak/30 bg-classical-weak/10 text-classical-weak",
  },
  no_known_quantum_risk: {
    label: "No Known Quantum Risk",
    className:
      "border-border bg-secondary/70 text-secondary-foreground",
  },
  unknown: {
    label: "Unknown",
    className: "border-border bg-muted text-muted-foreground",
  },
}

const STATUS_DISPLAY: Record<ScanStatus, { label: string; className: string }> = {
  completed: {
    label: "Completed",
    className: "border-primary/40 bg-primary/15 text-primary",
  },
  failed: {
    label: "Failed",
    className: "border-destructive/40 bg-destructive/15 text-destructive",
  },
  running: {
    label: "Running",
    className:
      "border-classical-weak/40 bg-classical-weak/15 text-classical-weak",
  },
  pending: {
    label: "Pending",
    className: "border-border bg-muted text-muted-foreground",
  },
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function formatDuration(
  startedAt: string | null,
  completedAt: string | null
): string | null {
  if (!startedAt || !completedAt) return null
  const startMs = Date.parse(startedAt)
  const endMs = Date.parse(completedAt)
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs < startMs) return null
  const diffMs = endMs - startMs
  if (diffMs < 1000) return `${diffMs} ms`
  return `${(diffMs / 1000).toFixed(2)} s`
}

function validateZipFile(file: File): string | null {
  if (!file.name.toLowerCase().endsWith(".zip")) {
    return "Invalid file type. Select a .zip archive."
  }
  if (file.size === 0) {
    return "Selected .zip archive is empty."
  }
  if (file.size > MAX_ARCHIVE_BYTES) {
    return `Archive exceeds the ${formatBytes(MAX_ARCHIVE_BYTES)} upload limit.`
  }
  return null
}

interface FindingSummary {
  total: number
  quantumVulnerable: number
  classicalWeak: number
  reducedMargin: number
  filesAffected: number
  topAlgorithms: Array<{ algorithm: string; count: number }>
}

function summarizeFindings(findings: Finding[]): FindingSummary {
  let quantumVulnerable = 0
  let classicalWeak = 0
  let reducedMargin = 0
  const files = new Set<string>()
  const algorithmCounts = new Map<string, number>()

  for (const f of findings) {
    files.add(f.file_path)
    algorithmCounts.set(f.algorithm, (algorithmCounts.get(f.algorithm) ?? 0) + 1)

    switch (f.risk_class) {
      case "quantum_vulnerable":
        quantumVulnerable += 1
        break
      case "classical_weak":
        classicalWeak += 1
        break
      case "quantum_reduced_margin":
        reducedMargin += 1
        break
      case "no_known_quantum_risk":
      case "unknown":
        break
    }
  }

  const topAlgorithms = Array.from(algorithmCounts.entries())
    .map(([algorithm, count]) => ({ algorithm, count }))
    .sort((a, b) => b.count - a.count || a.algorithm.localeCompare(b.algorithm))
    .slice(0, 8)

  return {
    total: findings.length,
    quantumVulnerable,
    classicalWeak,
    reducedMargin,
    filesAffected: files.size,
    topAlgorithms,
  }
}

function ErrorBanner({
  message,
  onRetry,
  onDismiss,
}: {
  message: string
  onRetry?: () => void
  onDismiss?: () => void
}) {
  return (
    <div
      role="alert"
      className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-[var(--radius)] border border-destructive/40 bg-destructive/10 px-4 py-3 text-xs text-destructive"
    >
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 stroke-[1.5]" />
        <span className="leading-relaxed">{message}</span>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        {onRetry && (
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onRetry}
            className="h-7 text-xs border-destructive/40 text-destructive hover:bg-destructive/15"
          >
            Retry
          </Button>
        )}
        {onDismiss && (
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={onDismiss}
            aria-label="Dismiss error"
            className="h-7 w-7 text-destructive hover:bg-destructive/15"
          >
            <X className="h-3.5 w-3.5" />
          </Button>
        )}
      </div>
    </div>
  )
}

function ScanResultSummary({ scan }: { scan: Scan }) {
  const statusMeta = STATUS_DISPLAY[scan.status]
  const summary = summarizeFindings(scan.findings)
  const duration = formatDuration(scan.started_at, scan.completed_at)
  const visibleFindings = scan.findings.slice(0, PREVIEW_FINDINGS_LIMIT)

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="pb-4">
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5 flex-wrap">
                <CardTitle className="text-base font-semibold">
                  Scan Result Summary
                </CardTitle>
                <Badge variant="outline" className={cn("font-medium", statusMeta.className)}>
                  {statusMeta.label}
                </Badge>
              </div>
              <CardDescription className="text-xs flex flex-wrap items-center gap-x-3 gap-y-1">
                <span>
                  Source:{" "}
                  <span className="font-mono text-foreground">{scan.source_path}</span>
                </span>
                <span>
                  Scan ID:{" "}
                  <span className="font-mono text-foreground">{scan.id.slice(0, 8)}</span>
                </span>
                <span>
                  Engine:{" "}
                  <span className="font-mono text-foreground">v{scan.scanner_version}</span>
                </span>
                {duration && (
                  <span>
                    Duration: <span className="font-mono text-foreground">{duration}</span>
                  </span>
                )}
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {scan.languages.length > 0 ? (
                scan.languages.map((lang) => (
                  <Badge key={lang} variant="secondary" className="text-[11px] font-mono">
                    {lang}
                  </Badge>
                ))
              ) : (
                <Badge variant="outline" className="text-[11px] text-muted-foreground">
                  No supported languages detected
                </Badge>
              )}
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-5">
          {scan.status === "failed" && scan.error && (
            <ErrorBanner message={`Scan failed: ${scan.error}`} />
          )}

          <div className="grid gap-3 grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-border bg-background/60 p-3.5">
              <div className="text-xs text-muted-foreground">Total Findings</div>
              <div className="mt-1 text-2xl font-semibold text-foreground">
                {summary.total}
              </div>
            </div>
            <div className="rounded-lg border border-border bg-background/60 p-3.5">
              <div className="text-xs text-muted-foreground">Quantum Vulnerable</div>
              <div
                className={cn(
                  "mt-1 text-2xl font-semibold",
                  summary.quantumVulnerable > 0
                    ? "text-quantum-vulnerable"
                    : "text-foreground"
                )}
              >
                {summary.quantumVulnerable}
              </div>
            </div>
            <div className="rounded-lg border border-border bg-background/60 p-3.5">
              <div className="text-xs text-muted-foreground">Classically Weak</div>
              <div
                className={cn(
                  "mt-1 text-2xl font-semibold",
                  summary.classicalWeak > 0
                    ? "text-classical-weak"
                    : "text-foreground"
                )}
              >
                {summary.classicalWeak}
              </div>
            </div>
            <div className="rounded-lg border border-border bg-background/60 p-3.5">
              <div className="text-xs text-muted-foreground">Files Affected</div>
              <div className="mt-1 text-2xl font-semibold text-foreground">
                {summary.filesAffected}
              </div>
            </div>
          </div>

          {summary.topAlgorithms.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <span className="text-xs text-muted-foreground mr-1">
                Detected primitives:
              </span>
              {summary.topAlgorithms.map((item) => (
                <Badge
                  key={item.algorithm}
                  variant="outline"
                  className="text-xs font-mono border-border bg-muted/40 text-foreground"
                >
                  {item.algorithm}: {item.count}
                </Badge>
              ))}
            </div>
          )}

          {scan.status === "completed" && scan.findings.length === 0 ? (
            <EmptyState
              icon={ScanSearch}
              title="No Findings Recorded"
              description="No cryptographic operations matched deterministic scanner rules in this archive."
            />
          ) : scan.findings.length > 0 ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-medium text-muted-foreground">
                  Extracted Findings ({visibleFindings.length}
                  {scan.findings.length > PREVIEW_FINDINGS_LIMIT
                    ? ` of ${scan.findings.length}`
                    : ""}
                  )
                </h3>
                <Button
                  asChild
                  variant="ghost"
                  size="sm"
                  className="h-7 text-xs text-primary hover:text-primary"
                >
                  <Link to="/inventory">Open Crypto Inventory</Link>
                </Button>
              </div>
              <div className="rounded-lg border border-border overflow-hidden">
                <Table>
                  <TableHeader>
                    <TableRow className="bg-muted/30 hover:bg-muted/30">
                      <TableHead>Location</TableHead>
                      <TableHead>Algorithm</TableHead>
                      <TableHead>Operation</TableHead>
                      <TableHead>Risk Class</TableHead>
                      <TableHead>Confidence</TableHead>
                      <TableHead>Evidence</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visibleFindings.map((finding) => {
                      const risk = RISK_DISPLAY[finding.risk_class]
                      return (
                        <TableRow key={finding.id}>
                          <TableCell className="font-mono text-xs text-foreground whitespace-nowrap">
                            {finding.file_path}:{finding.line_number}
                          </TableCell>
                          <TableCell className="text-xs font-medium text-foreground whitespace-nowrap">
                            {finding.algorithm}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground whitespace-nowrap">
                            {finding.operation}
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <Badge variant="outline" className={cn("text-[11px]", risk.className)}>
                              {risk.label}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground whitespace-nowrap capitalize">
                            {finding.confidence}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground max-w-xs truncate">
                            {finding.evidence}
                          </TableCell>
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  )
}

export function ScannerPage() {
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  const [projects, setProjects] = useState<Project[]>([])
  const [projectsLoading, setProjectsLoading] = useState(true)
  const [projectsError, setProjectsError] = useState<string | null>(null)
  const [selectedProjectId, setSelectedProjectId] = useState<string>("")

  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [fileError, setFileError] = useState<string | null>(null)
  const [isDragging, setIsDragging] = useState(false)

  const [scanning, setScanning] = useState(false)
  const [uploadError, setUploadError] = useState<string | null>(null)

  const [projectScans, setProjectScans] = useState<Scan[]>([])
  const [scansLoading, setScansLoading] = useState(false)
  const [scansError, setScansError] = useState<string | null>(null)
  const [activeScan, setActiveScan] = useState<Scan | null>(null)

  const fetchProjects = useCallback(
    async (isCancelled: () => boolean = () => false) => {
      try {
        const data = await api.getProjects()
        if (isCancelled()) return
        setProjects(data)
        setSelectedProjectId((prev) => {
          if (prev && data.some((p) => p.id === prev)) return prev
          return data[0]?.id ?? ""
        })
        setProjectsError(null)
      } catch (err) {
        if (isCancelled()) return
        setProjectsError(
          err instanceof Error ? err.message : "Failed to load projects"
        )
      } finally {
        if (!isCancelled()) {
          setProjectsLoading(false)
        }
      }
    },
    []
  )

  const handleRefreshProjects = useCallback(() => {
    setProjectsLoading(true)
    setProjectsError(null)
    void fetchProjects()
  }, [fetchProjects])

  const fetchScansForProject = useCallback(
    async (
      projectId: string,
      preferredScanId?: string,
      isCancelled: () => boolean = () => false
    ) => {
      if (!projectId) {
        setProjectScans([])
        setActiveScan(null)
        setScansError(null)
        return
      }
      try {
        const scans = await api.getProjectScans(projectId)
        if (isCancelled()) return
        setProjectScans(scans)
        setScansError(null)
        setActiveScan(
          preferredScanId
            ? scans.find((s) => s.id === preferredScanId) ?? scans[0] ?? null
            : scans[0] ?? null
        )
      } catch (err) {
        if (isCancelled()) return
        setScansError(
          err instanceof Error ? err.message : "Failed to load scan history"
        )
        setProjectScans([])
        setActiveScan(null)
      } finally {
        if (!isCancelled()) {
          setScansLoading(false)
        }
      }
    },
    []
  )

  const loadProjectScans = useCallback(
    async (projectId: string, preferredScanId?: string) => {
      if (projectId) {
        setScansLoading(true)
        setScansError(null)
      }
      await fetchScansForProject(projectId, preferredScanId)
    },
    [fetchScansForProject]
  )

  useEffect(() => {
    let cancelled = false
    const run = async () => {
      await fetchProjects(() => cancelled)
    }
    void run()
    return () => {
      cancelled = true
    }
  }, [fetchProjects])

  useEffect(() => {
    let cancelled = false
    const run = async () => {
      await Promise.resolve()
      if (cancelled) return
      if (selectedProjectId) {
        setScansLoading(true)
      }
      await fetchScansForProject(selectedProjectId, undefined, () => cancelled)
    }
    void run()
    return () => {
      cancelled = true
    }
  }, [selectedProjectId, fetchScansForProject])

  const applySelectedFile = (file: File | null) => {
    setUploadError(null)
    if (!file) {
      setSelectedFile(null)
      setFileError(null)
      return
    }
    const validationError = validateZipFile(file)
    if (validationError) {
      setSelectedFile(null)
      setFileError(validationError)
      if (fileInputRef.current) {
        fileInputRef.current.value = ""
      }
      return
    }
    setFileError(null)
    setSelectedFile(file)
  }

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0] ?? null
    applySelectedFile(file)
  }

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault()
    setIsDragging(false)
    if (scanning) return
    const file = event.dataTransfer.files?.[0] ?? null
    applySelectedFile(file)
  }

  const handleStartScan = async () => {
    if (!selectedProjectId || !selectedFile || scanning) return

    setScanning(true)
    setUploadError(null)
    try {
      const createdScan = await api.uploadProjectScan(selectedProjectId, selectedFile)
      setSelectedFile(null)
      setFileError(null)
      if (fileInputRef.current) {
        fileInputRef.current.value = ""
      }
      setActiveScan(createdScan)
      await loadProjectScans(selectedProjectId, createdScan.id)
    } catch (err) {
      setUploadError(
        err instanceof Error ? err.message : "Failed to execute archive scan"
      )
    } finally {
      setScanning(false)
    }
  }

  const selectedProject = projects.find((p) => p.id === selectedProjectId) ?? null

  return (
    <div className="space-y-6">
      <PageHeader
        title="Repository Scanner"
        description="Deterministic static AST-based cryptographic scanner for uploaded .zip archives."
        action={
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              handleRefreshProjects()
              if (selectedProjectId) {
                void loadProjectScans(selectedProjectId, activeScan?.id)
              }
            }}
            disabled={projectsLoading || scansLoading || scanning}
            className="h-8 gap-1.5 text-xs"
          >
            <RefreshCw
              className={cn(
                "h-3.5 w-3.5 stroke-[1.5]",
                (projectsLoading || scansLoading) && "animate-spin"
              )}
            />
            Refresh
          </Button>
        }
      />

      {projectsLoading ? (
        <Card>
          <CardHeader>
            <Skeleton className="h-5 w-44" />
            <Skeleton className="h-3 w-72 mt-1.5" />
          </CardHeader>
          <CardContent className="space-y-4">
            <Skeleton className="h-10 w-full rounded-lg" />
            <Skeleton className="h-32 w-full rounded-lg" />
          </CardContent>
        </Card>
      ) : projectsError ? (
        <ErrorBanner
          message={`Failed to load projects: ${projectsError}`}
          onRetry={handleRefreshProjects}
        />
      ) : projects.length === 0 ? (
        <EmptyState
          icon={FolderKanban}
          title="No Projects Registered"
          description="Register a project before uploading a .zip repository archive for static cryptographic analysis."
          action={
            <Button asChild size="sm" className="h-8 gap-1.5 text-xs">
              <Link to="/projects">Go to Projects</Link>
            </Button>
          }
        />
      ) : (
        <>
          <Card>
            <CardHeader className="pb-4">
              <CardTitle className="text-base font-semibold">
                Upload & Scan Repository Archive
              </CardTitle>
              <CardDescription className="text-xs">
                Select a target project and upload a compressed .zip repository archive (max 50 MB). Uploaded code is analyzed statically and never executed.
              </CardDescription>
            </CardHeader>

            <CardContent className="space-y-5">
              <div className="space-y-2">
                <label
                  htmlFor="scanner-project-select"
                  className="text-xs font-medium text-foreground block"
                >
                  Target Project
                </label>
                <select
                  id="scanner-project-select"
                  value={selectedProjectId}
                  onChange={(e) => {
                    setSelectedProjectId(e.target.value)
                    setActiveScan(null)
                    setUploadError(null)
                  }}
                  disabled={scanning}
                  className="flex h-10 w-full rounded-lg border border-input bg-background px-3 py-2 text-sm text-foreground ring-offset-background focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {projects.map((project) => (
                    <option key={project.id} value={project.id}>
                      {project.name}
                    </option>
                  ))}
                </select>
                {selectedProject && (
                  <p className="text-xs text-muted-foreground">
                    {selectedProject.description || "No description provided."}
                  </p>
                )}
              </div>

              <div className="space-y-2">
                <span className="text-xs font-medium text-foreground block">
                  Repository Archive (.zip)
                </span>
                <div
                  onDragOver={(e) => {
                    e.preventDefault()
                    if (!scanning) setIsDragging(true)
                  }}
                  onDragLeave={() => setIsDragging(false)}
                  onDrop={handleDrop}
                  className={cn(
                    "flex flex-col items-center justify-center rounded-lg border border-dashed p-6 text-center transition-colors",
                    isDragging
                      ? "border-primary bg-primary/10"
                      : "border-border bg-background/40 hover:border-primary/50",
                    scanning && "opacity-60 pointer-events-none"
                  )}
                >
                  <input
                    ref={fileInputRef}
                    id="scanner-zip-input"
                    type="file"
                    accept=".zip,application/zip"
                    onChange={handleFileChange}
                    disabled={scanning}
                    className="sr-only"
                  />

                  {selectedFile ? (
                    <div className="flex flex-col items-center gap-2">
                      <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-primary/40 bg-primary/15 text-primary">
                        <FileArchive className="h-5 w-5 stroke-[1.5]" />
                      </div>
                      <div className="space-y-0.5">
                        <p className="text-sm font-mono font-medium text-foreground">
                          {selectedFile.name}
                        </p>
                        <p className="text-xs font-mono text-muted-foreground">
                          {formatBytes(selectedFile.size)}
                        </p>
                      </div>
                      <div className="flex items-center gap-2 pt-1">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => fileInputRef.current?.click()}
                          disabled={scanning}
                          className="h-7 text-xs"
                        >
                          Change File
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={() => applySelectedFile(null)}
                          disabled={scanning}
                          className="h-7 text-xs text-muted-foreground"
                        >
                          Clear
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex flex-col items-center gap-2.5">
                      <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-border bg-muted/40 text-muted-foreground">
                        <Upload className="h-5 w-5 stroke-[1.5]" />
                      </div>
                      <div className="space-y-1">
                        <p className="text-sm font-medium text-foreground">
                          Drop a .zip repository archive here
                        </p>
                        <p className="text-xs text-muted-foreground">
                          Only .zip files up to 50 MB are accepted
                        </p>
                      </div>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => fileInputRef.current?.click()}
                        disabled={scanning}
                        className="h-8 text-xs mt-1"
                      >
                        Browse .zip File
                      </Button>
                    </div>
                  )}
                </div>
              </div>

              {fileError && (
                <ErrorBanner
                  message={fileError}
                  onDismiss={() => setFileError(null)}
                />
              )}

              {uploadError && (
                <ErrorBanner
                  message={uploadError}
                  onDismiss={() => setUploadError(null)}
                />
              )}

              <div className="flex items-center justify-between gap-4 pt-1">
                <div className="text-xs text-muted-foreground">
                  {scanning ? (
                    <span className="inline-flex items-center gap-2 text-primary">
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      Uploading and analyzing archive...
                    </span>
                  ) : (
                    <span>
                      Static AST scan and manifest dependency inspection
                    </span>
                  )}
                </div>

                <Button
                  type="button"
                  size="sm"
                  onClick={handleStartScan}
                  disabled={!selectedProjectId || !selectedFile || scanning}
                  className="h-9 gap-1.5 text-xs px-4"
                >
                  {scanning ? (
                    <>
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      Scanning...
                    </>
                  ) : (
                    <>
                      <Play className="h-3.5 w-3.5" />
                      Start Scan
                    </>
                  )}
                </Button>
              </div>
            </CardContent>
          </Card>

          {scansError && (
            <ErrorBanner
              message={`Failed to load project scan history: ${scansError}`}
              onRetry={() => loadProjectScans(selectedProjectId, activeScan?.id)}
            />
          )}

          {scansLoading && !scanning ? (
            <Card>
              <CardHeader>
                <Skeleton className="h-5 w-40" />
                <Skeleton className="h-3 w-64 mt-1.5" />
              </CardHeader>
              <CardContent className="grid gap-3 grid-cols-2 lg:grid-cols-4">
                <Skeleton className="h-20 rounded-lg" />
                <Skeleton className="h-20 rounded-lg" />
                <Skeleton className="h-20 rounded-lg" />
                <Skeleton className="h-20 rounded-lg" />
              </CardContent>
            </Card>
          ) : activeScan ? (
            <>
              <ScanResultSummary scan={activeScan} />

              {projectScans.length > 1 && (
                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-sm font-medium">
                      Recent Scans for {selectedProject?.name ?? "Project"}
                    </CardTitle>
                    <CardDescription className="text-xs">
                      Select any completed or failed scan run to inspect its summary.
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-2">
                      {projectScans.map((scan) => {
                        const isSelected = scan.id === activeScan.id
                        const statusMeta = STATUS_DISPLAY[scan.status]
                        return (
                          <button
                            key={scan.id}
                            type="button"
                            onClick={() => setActiveScan(scan)}
                            className={cn(
                              "w-full flex flex-col sm:flex-row sm:items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5 text-left transition-colors",
                              isSelected
                                ? "border-primary/50 bg-primary/10"
                                : "border-border bg-background/40 hover:bg-muted/40"
                            )}
                          >
                            <div className="flex items-center gap-2.5 min-w-0">
                              <Badge
                                variant="outline"
                                className={cn("text-[11px] shrink-0", statusMeta.className)}
                              >
                                {statusMeta.label}
                              </Badge>
                              <span className="font-mono text-xs text-foreground truncate">
                                {scan.source_path}
                              </span>
                            </div>
                            <div className="flex items-center gap-3 text-xs text-muted-foreground shrink-0">
                              <span>{scan.findings.length} findings</span>
                              <span className="font-mono">
                                {new Date(scan.created_at).toLocaleString()}
                              </span>
                            </div>
                          </button>
                        )
                      })}
                    </div>
                  </CardContent>
                </Card>
              )}
            </>
          ) : !scansError ? (
            <EmptyState
              icon={ScanSearch}
              title="No Scans Recorded for This Project"
              description="Upload a .zip repository archive above to run a deterministic cryptographic scan and view the result summary."
            />
          ) : null}
        </>
      )}
    </div>
  )
}
