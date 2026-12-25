import { useCallback, useEffect, useMemo, useState } from "react"
import { Link, useSearchParams } from "react-router-dom"
import {
  AlertTriangle,
  Download,
  FileJson,
  FileText,
  FolderKanban,
  Loader2,
  RefreshCw,
  ScanSearch,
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
import { useToast } from "@/components/ui/use-toast"
import { api, type Project, type Scan } from "@/lib/api"
import { downloadScanCbom } from "@/lib/cbom"
import { cn } from "@/lib/utils"

export function ReportsPage() {
  const { toast } = useToast()
  const [searchParams, setSearchParams] = useSearchParams()
  const initialProjectParam = searchParams.get("project") ?? ""
  const initialScanParam = searchParams.get("scan") ?? ""

  const [projects, setProjects] = useState<Project[]>([])
  const [scans, setScans] = useState<Scan[]>([])
  const [selectedProjectId, setSelectedProjectId] = useState<string>(initialProjectParam)
  const [selectedScanId, setSelectedScanId] = useState<string>(initialScanParam)

  const [projectsLoading, setProjectsLoading] = useState(true)
  const [scansLoading, setScansLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [downloadingCbom, setDownloadingCbom] = useState(false)
  const [cbomError, setCbomError] = useState<string | null>(null)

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
    setCbomError(null)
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

  const handleProjectChange = (projectId: string) => {
    setSelectedProjectId(projectId)
    setSelectedScanId("")
    setCbomError(null)
    const next = new URLSearchParams()
    if (projectId) next.set("project", projectId)
    setSearchParams(next, { replace: true })
  }

  const handleScanChange = (scanId: string) => {
    setSelectedScanId(scanId)
    setCbomError(null)
    const next = new URLSearchParams()
    if (selectedProjectId) next.set("project", selectedProjectId)
    if (scanId) next.set("scan", scanId)
    setSearchParams(next, { replace: true })
  }

  const selectedProject = useMemo(
    () => projects.find((p) => p.id === selectedProjectId) ?? null,
    [projects, selectedProjectId]
  )

  const selectedScan = useMemo(
    () => scans.find((s) => s.id === selectedScanId) ?? null,
    [scans, selectedScanId]
  )

  const canDownloadCbom =
    Boolean(selectedScan) && selectedScan?.status === "completed" && !downloadingCbom

  const handleDownloadCbom = async () => {
    if (!selectedScan) return
    setDownloadingCbom(true)
    setCbomError(null)
    try {
      const result = await downloadScanCbom(selectedScan.id)
      toast({
        title: "CBOM Downloaded",
        description: `Saved ${result.filename} (${result.componentCount} components).`,
      })
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Failed to download CBOM JSON"
      setCbomError(message)
      toast({
        title: "CBOM Download Failed",
        description: message,
        variant: "destructive",
      })
    } finally {
      setDownloadingCbom(false)
    }
  }

  const isLoading = projectsLoading || scansLoading

  return (
    <div className="space-y-6">
      <PageHeader
        title="Reports"
        description="Export CycloneDX 1.6 cryptographic bill of materials (CBOM) JSON for completed scans."
        action={
          <div className="flex items-center gap-2">
            {selectedProjectId && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void loadScansForProject(selectedProjectId)}
                disabled={isLoading || downloadingCbom}
                className="h-8 gap-1.5 text-xs"
              >
                <RefreshCw
                  className={cn("h-3.5 w-3.5 stroke-[1.5]", isLoading && "animate-spin")}
                />
                Refresh
              </Button>
            )}
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void handleDownloadCbom()}
              disabled={!canDownloadCbom}
              className="h-8 gap-1.5 text-xs"
            >
              {downloadingCbom ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin stroke-[1.5]" />
                  Downloading...
                </>
              ) : (
                <>
                  <Download className="h-3.5 w-3.5 stroke-[1.5]" />
                  Download CBOM
                </>
              )}
            </Button>
          </div>
        }
      />

      {/* Scan Selector Bar */}
      <Card className="border-border bg-card">
        <CardContent className="p-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label
                htmlFor="reports-project-select"
                className="text-xs font-medium text-muted-foreground flex items-center gap-1.5"
              >
                <FolderKanban className="h-3.5 w-3.5 stroke-[1.5]" />
                Project
              </label>
              <select
                id="reports-project-select"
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
                htmlFor="reports-scan-select"
                className="text-xs font-medium text-muted-foreground flex items-center gap-1.5"
              >
                <ScanSearch className="h-3.5 w-3.5 stroke-[1.5]" />
                Scan Run
              </label>
              <select
                id="reports-scan-select"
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

      {/* Error Alerts */}
      {error && (
        <Card className="border-destructive/40 bg-destructive/10">
          <CardContent className="p-4 flex items-center justify-between gap-4 text-xs text-destructive">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 stroke-[1.5]" />
              <span>{error}</span>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() =>
                selectedProjectId
                  ? void loadScansForProject(selectedProjectId)
                  : void loadProjectsAndDefaultScan()
              }
              className="h-7 text-xs"
            >
              Retry
            </Button>
          </CardContent>
        </Card>
      )}

      {cbomError && (
        <Card className="border-destructive/40 bg-destructive/10">
          <CardContent className="p-4 flex items-center justify-between gap-4 text-xs text-destructive">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 stroke-[1.5]" />
              <span>CBOM download failed: {cbomError}</span>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void handleDownloadCbom()}
              disabled={!canDownloadCbom}
              className="h-7 text-xs"
            >
              Retry
            </Button>
          </CardContent>
        </Card>
      )}

      {/* Loading State */}
      {isLoading ? (
        <Card>
          <CardHeader>
            <Skeleton className="h-5 w-56" />
            <Skeleton className="h-3.5 w-80 mt-2" />
          </CardHeader>
          <CardContent className="space-y-3">
            <Skeleton className="h-20 w-full" />
            <Skeleton className="h-9 w-40" />
          </CardContent>
        </Card>
      ) : projects.length === 0 ? (
        <EmptyState
          icon={FolderKanban}
          title="No Projects Available"
          description="Create a project and upload a source archive on the Scanner page before exporting a CBOM."
          action={
            <Button asChild size="sm">
              <Link to="/scanner">Open Repository Scanner</Link>
            </Button>
          }
        />
      ) : scans.length === 0 || !selectedScan ? (
        <EmptyState
          icon={FileText}
          title="No Scans Recorded"
          description="Run a repository scan on this project to generate a CycloneDX CBOM export."
          action={
            <Button asChild size="sm">
              <Link to="/scanner">Run First Scan</Link>
            </Button>
          }
        />
      ) : (
        <Card>
          <CardHeader>
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <FileJson className="h-4 w-4 text-primary stroke-[1.5]" />
                  <CardTitle className="text-base font-semibold">
                    CycloneDX 1.6 CBOM Export
                  </CardTitle>
                  <Badge variant="outline" className="font-mono text-[11px]">
                    specVersion 1.6
                  </Badge>
                </div>
                <CardDescription className="text-xs">
                  Exports cryptographic-asset components and source-line evidence
                  occurrences from{" "}
                  <span className="font-medium text-foreground">
                    {selectedProject?.name ?? "selected project"}
                  </span>
                  .
                </CardDescription>
              </div>
              <Button
                type="button"
                size="sm"
                onClick={() => void handleDownloadCbom()}
                disabled={!canDownloadCbom}
                className="h-8 gap-1.5 text-xs shrink-0"
              >
                {downloadingCbom ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin stroke-[1.5]" />
                    Downloading CBOM...
                  </>
                ) : (
                  <>
                    <Download className="h-3.5 w-3.5 stroke-[1.5]" />
                    Download CBOM
                  </>
                )}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-4">
              <div className="rounded-lg border border-border bg-background/60 p-3">
                <div className="text-[11px] text-muted-foreground">Archive</div>
                <div className="mt-1 text-xs font-mono text-foreground truncate">
                  {selectedScan.source_path}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-background/60 p-3">
                <div className="text-[11px] text-muted-foreground">Scan Status</div>
                <div className="mt-1 text-xs font-medium text-foreground capitalize">
                  {selectedScan.status}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-background/60 p-3">
                <div className="text-[11px] text-muted-foreground">Findings Included</div>
                <div className="mt-1 text-xs font-mono text-foreground">
                  {selectedScan.findings.length}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-background/60 p-3">
                <div className="text-[11px] text-muted-foreground">Scanner Version</div>
                <div className="mt-1 text-xs font-mono text-foreground">
                  v{selectedScan.scanner_version}
                </div>
              </div>
            </div>

            {selectedScan.status !== "completed" && (
              <p className="text-xs text-muted-foreground">
                CBOM download is available once the selected scan completes.
              </p>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  )
}
