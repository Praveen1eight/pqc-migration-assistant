import { useCallback, useEffect, useMemo, useState } from "react"
import { Link } from "react-router-dom"
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  FolderKanban,
  Loader2,
  Plus,
  RefreshCw,
  ScanSearch,
  Trash2,
} from "lucide-react"

import { EmptyState } from "@/components/shared/EmptyState"
import { PageHeader } from "@/components/shared/PageHeader"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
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
import { Textarea } from "@/components/ui/textarea"
import { useToast } from "@/components/ui/use-toast"
import { api, type Project } from "@/lib/api"
import { cn } from "@/lib/utils"

type SortField = "name" | "description" | "created_at"
type SortDirection = "asc" | "desc"

function formatDate(dateStr: string): string {
  try {
    const d = new Date(dateStr)
    if (Number.isNaN(d.getTime())) return dateStr
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    })
  } catch {
    return dateStr
  }
}

export function ProjectsPage() {
  const { toast } = useToast()

  const [projects, setProjects] = useState<Project[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  // Sorting state
  const [sortField, setSortField] = useState<SortField>("created_at")
  const [sortDirection, setSortDirection] = useState<SortDirection>("desc")

  // Create Project Dialog state
  const [createDialogOpen, setCreateDialogOpen] = useState(false)
  const [projectName, setProjectName] = useState("")
  const [projectDescription, setProjectDescription] = useState("")
  const [nameError, setNameError] = useState<string | null>(null)
  const [descError, setDescError] = useState<string | null>(null)
  const [createSubmitting, setCreateSubmitting] = useState(false)

  // Delete Project Dialog state
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false)
  const [projectToDelete, setProjectToDelete] = useState<Project | null>(null)
  const [deleteSubmitting, setDeleteSubmitting] = useState(false)

  const fetchProjects = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.getProjects()
      setProjects(data)
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to load projects"
      setError(msg)
      toast({
        title: "Failed to Load Projects",
        description: msg,
        variant: "destructive",
      })
    } finally {
      setLoading(false)
    }
  }, [toast])

  useEffect(() => {
    let cancelled = false
    const load = async () => {
      try {
        const data = await api.getProjects()
        if (!cancelled) {
          setProjects(data)
          setError(null)
        }
      } catch (err) {
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : "Failed to load projects"
          setError(msg)
          toast({
            title: "Failed to Load Projects",
            description: msg,
            variant: "destructive",
          })
        }
      } finally {
        if (!cancelled) {
          setLoading(false)
        }
      }
    }
    void load()
    return () => {
      cancelled = true
    }
  }, [toast])

  // Sorting handler
  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"))
    } else {
      setSortField(field)
      setSortDirection(field === "created_at" ? "desc" : "asc")
    }
  }

  const sortedProjects = useMemo(() => {
    return [...projects].sort((a, b) => {
      let comparison = 0
      if (sortField === "name") {
        comparison = a.name.localeCompare(b.name, undefined, { sensitivity: "base" })
      } else if (sortField === "description") {
        comparison = (a.description || "").localeCompare(b.description || "", undefined, {
          sensitivity: "base",
        })
      } else if (sortField === "created_at") {
        comparison = new Date(a.created_at).getTime() - new Date(b.created_at).getTime()
      }
      return sortDirection === "asc" ? comparison : -comparison
    })
  }, [projects, sortField, sortDirection])

  // Validation functions
  const validateName = (val: string): string | null => {
    const trimmed = val.trim()
    if (!trimmed) {
      return "Project name is required."
    }
    if (trimmed.length > 255) {
      return "Project name cannot exceed 255 characters."
    }
    return null
  }

  const validateDescription = (val: string): string | null => {
    if (val.length > 2000) {
      return "Description cannot exceed 2000 characters."
    }
    return null
  }

  const handleOpenCreateDialog = () => {
    setProjectName("")
    setProjectDescription("")
    setNameError(null)
    setDescError(null)
    setCreateDialogOpen(true)
  }

  const handleNameChange = (val: string) => {
    setProjectName(val)
    if (nameError) {
      setNameError(validateName(val))
    }
  }

  const handleDescriptionChange = (val: string) => {
    setProjectDescription(val)
    if (descError) {
      setDescError(validateDescription(val))
    }
  }

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault()

    const nErr = validateName(projectName)
    const dErr = validateDescription(projectDescription)

    setNameError(nErr)
    setDescError(dErr)

    if (nErr || dErr) {
      return
    }

    setCreateSubmitting(true)
    try {
      const created = await api.createProject({
        name: projectName.trim(),
        description: projectDescription.trim(),
      })
      toast({
        title: "Project Created",
        description: `Project "${created.name}" has been registered successfully.`,
        variant: "success",
      })
      setCreateDialogOpen(false)
      setProjectName("")
      setProjectDescription("")
      await fetchProjects()
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to create project"
      setNameError(msg)
      toast({
        title: "Failed to Create Project",
        description: msg,
        variant: "destructive",
      })
    } finally {
      setCreateSubmitting(false)
    }
  }

  // Delete handlers
  const handleOpenDeleteDialog = (project: Project) => {
    setProjectToDelete(project)
    setDeleteDialogOpen(true)
  }

  const handleConfirmDelete = async () => {
    if (!projectToDelete) return

    setDeleteSubmitting(true)
    try {
      await api.deleteProject(projectToDelete.id)
      toast({
        title: "Project Deleted",
        description: `Project "${projectToDelete.name}" was successfully removed.`,
        variant: "success",
      })
      setDeleteDialogOpen(false)
      setProjectToDelete(null)
      await fetchProjects()
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to delete project"
      toast({
        title: "Failed to Delete Project",
        description: msg,
        variant: "destructive",
      })
    } finally {
      setDeleteSubmitting(false)
    }
  }

  const renderSortIndicator = (field: SortField) => {
    if (sortField !== field) {
      return <ArrowUpDown className="h-3 w-3 text-muted-foreground/50 ml-1.5 inline-block shrink-0" />
    }
    return sortDirection === "asc" ? (
      <ArrowUp className="h-3 w-3 text-primary ml-1.5 inline-block shrink-0" />
    ) : (
      <ArrowDown className="h-3 w-3 text-primary ml-1.5 inline-block shrink-0" />
    )
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Projects"
        description="Manage software repositories analyzed for post-quantum cryptographic migration."
        action={
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={fetchProjects}
              disabled={loading}
              className="h-8 gap-1.5 text-xs"
            >
              <RefreshCw className={cn("h-3.5 w-3.5 stroke-[1.5]", loading && "animate-spin")} />
              Refresh
            </Button>
            <Button
              type="button"
              size="sm"
              onClick={handleOpenCreateDialog}
              className="h-8 gap-1.5 text-xs"
            >
              <Plus className="h-3.5 w-3.5" />
              New Project
            </Button>
          </div>
        }
      />

      {loading && projects.length === 0 ? (
        <Card className="border-border bg-card">
          <CardHeader className="pb-3">
            <Skeleton className="h-5 w-36" />
            <Skeleton className="h-3 w-64 mt-1" />
          </CardHeader>
          <CardContent className="space-y-3">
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
            onClick={fetchProjects}
            className="h-7 text-xs border-destructive/40 text-destructive hover:bg-destructive/15 shrink-0 self-start sm:self-auto"
          >
            Retry
          </Button>
        </div>
      ) : projects.length === 0 ? (
        <EmptyState
          icon={FolderKanban}
          title="No Projects Configured"
          description="Create your first project to scan Python, Java, JavaScript, or TypeScript repositories for classical crypto."
          action={
            <Button
              type="button"
              size="sm"
              onClick={handleOpenCreateDialog}
              className="gap-1.5 text-xs"
            >
              <Plus className="h-3.5 w-3.5" />
              New Project
            </Button>
          }
        />
      ) : (
        <Card className="border-border bg-card overflow-hidden">
          <CardHeader className="pb-3 border-b border-border/60">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <CardTitle className="text-sm font-semibold">Registered Repositories</CardTitle>
                <Badge variant="secondary" className="text-[11px] font-mono">
                  {projects.length} {projects.length === 1 ? "project" : "projects"}
                </Badge>
              </div>
            </div>
          </CardHeader>

          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="border-b border-border bg-muted/30 hover:bg-muted/30">
                    <TableHead className="w-1/3">
                      <button
                        type="button"
                        onClick={() => handleSort("name")}
                        className="flex items-center text-xs font-semibold text-foreground hover:text-primary transition-colors focus:outline-none"
                      >
                        Name
                        {renderSortIndicator("name")}
                      </button>
                    </TableHead>
                    <TableHead className="w-1/3">
                      <button
                        type="button"
                        onClick={() => handleSort("description")}
                        className="flex items-center text-xs font-semibold text-foreground hover:text-primary transition-colors focus:outline-none"
                      >
                        Description
                        {renderSortIndicator("description")}
                      </button>
                    </TableHead>
                    <TableHead className="w-1/4">
                      <button
                        type="button"
                        onClick={() => handleSort("created_at")}
                        className="flex items-center text-xs font-semibold text-foreground hover:text-primary transition-colors focus:outline-none"
                      >
                        Created Date
                        {renderSortIndicator("created_at")}
                      </button>
                    </TableHead>
                    <TableHead className="w-24 text-right pr-4">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sortedProjects.map((project) => (
                    <TableRow key={project.id} className="border-b border-border hover:bg-muted/40 transition-colors">
                      <TableCell className="align-middle">
                        <div className="space-y-0.5">
                          <div className="font-medium text-sm text-foreground flex items-center gap-2">
                            <span>{project.name}</span>
                          </div>
                          <div className="font-mono text-[10px] text-muted-foreground">
                            ID: {project.id}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell className="align-middle text-xs text-muted-foreground">
                        {project.description ? (
                          <span className="line-clamp-2">{project.description}</span>
                        ) : (
                          <span className="italic text-muted-foreground/60">No description</span>
                        )}
                      </TableCell>
                      <TableCell className="align-middle text-xs font-mono text-muted-foreground whitespace-nowrap">
                        {formatDate(project.created_at)}
                      </TableCell>
                      <TableCell className="align-middle text-right pr-4">
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            asChild
                            variant="ghost"
                            size="icon"
                            className="h-8 w-8 text-muted-foreground hover:text-primary hover:bg-primary/10"
                            title="Scan repository"
                          >
                            <Link to="/scanner">
                              <ScanSearch className="h-4 w-4 stroke-[1.5]" />
                              <span className="sr-only">Scan</span>
                            </Link>
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            onClick={() => handleOpenDeleteDialog(project)}
                            className="h-8 w-8 text-muted-foreground hover:text-destructive hover:bg-destructive/10"
                            title="Delete project"
                          >
                            <Trash2 className="h-4 w-4 stroke-[1.5]" />
                            <span className="sr-only">Delete</span>
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      )}

      {/* New Project Dialog */}
      <Dialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
        <DialogContent className="sm:max-w-md border-border bg-card text-foreground">
          <form onSubmit={handleCreateProject}>
            <DialogHeader>
              <DialogTitle className="text-base font-semibold">New Project</DialogTitle>
              <DialogDescription className="text-xs text-muted-foreground">
                Register a software repository to track and scan cryptographic usage for post-quantum migration.
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-4 py-4">
              <div className="space-y-1.5">
                <label htmlFor="project-name" className="text-xs font-medium text-foreground block">
                  Project Name <span className="text-destructive">*</span>
                </label>
                <Input
                  id="project-name"
                  value={projectName}
                  onChange={(e) => handleNameChange(e.target.value)}
                  placeholder="e.g. backend-auth-service"
                  disabled={createSubmitting}
                  className={cn(
                    "text-xs font-mono",
                    nameError && "border-destructive focus-visible:ring-destructive"
                  )}
                  autoFocus
                />
                {nameError && (
                  <p className="text-[11px] text-destructive flex items-center gap-1 mt-1">
                    <AlertTriangle className="h-3 w-3 stroke-[1.5] shrink-0" />
                    <span>{nameError}</span>
                  </p>
                )}
              </div>

              <div className="space-y-1.5">
                <label htmlFor="project-desc" className="text-xs font-medium text-foreground block">
                  Description <span className="text-muted-foreground text-[11px] font-normal">(optional)</span>
                </label>
                <Textarea
                  id="project-desc"
                  value={projectDescription}
                  onChange={(e) => handleDescriptionChange(e.target.value)}
                  placeholder="Repository scope, cryptographic dependencies, or migration goals..."
                  rows={3}
                  disabled={createSubmitting}
                  className={cn(
                    "text-xs resize-none",
                    descError && "border-destructive focus-visible:ring-destructive"
                  )}
                />
                {descError ? (
                  <p className="text-[11px] text-destructive flex items-center gap-1 mt-1">
                    <AlertTriangle className="h-3 w-3 stroke-[1.5] shrink-0" />
                    <span>{descError}</span>
                  </p>
                ) : (
                  <p className="text-[10px] text-muted-foreground">
                    Maximum 2000 characters.
                  </p>
                )}
              </div>
            </div>

            <DialogFooter className="gap-2 sm:gap-0">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setCreateDialogOpen(false)}
                disabled={createSubmitting}
                className="text-xs h-8"
              >
                Cancel
              </Button>
              <Button
                type="submit"
                size="sm"
                disabled={createSubmitting}
                className="text-xs h-8 gap-1.5"
              >
                {createSubmitting ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    Creating...
                  </>
                ) : (
                  "Create Project"
                )}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Confirmation Dialog */}
      <Dialog open={deleteDialogOpen} onOpenChange={setDeleteDialogOpen}>
        <DialogContent className="sm:max-w-md border-border bg-card text-foreground">
          <DialogHeader>
            <DialogTitle className="text-base font-semibold flex items-center gap-2 text-destructive">
              <Trash2 className="h-4 w-4 stroke-[1.5]" />
              Delete Project
            </DialogTitle>
            <DialogDescription className="text-xs text-muted-foreground pt-1">
              Are you sure you want to delete{" "}
              <strong className="text-foreground font-semibold">{projectToDelete?.name}</strong>?
            </DialogDescription>
          </DialogHeader>

          <div className="py-2 text-xs text-muted-foreground leading-relaxed">
            This action cannot be undone. All associated repository scan histories and cryptographic findings will be permanently removed.
          </div>

          <DialogFooter className="gap-2 sm:gap-0">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setDeleteDialogOpen(false)
                setProjectToDelete(null)
              }}
              disabled={deleteSubmitting}
              className="text-xs h-8"
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={handleConfirmDelete}
              disabled={deleteSubmitting}
              className="text-xs h-8 gap-1.5"
            >
              {deleteSubmitting ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  Deleting...
                </>
              ) : (
                "Delete Project"
              )}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
