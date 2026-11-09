import { useEffect, useState } from "react"
import { FolderKanban, Plus, RefreshCw } from "lucide-react"

import { PageHeader } from "@/components/shared/PageHeader"
import { EmptyState } from "@/components/shared/EmptyState"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { api, type Project } from "@/lib/api"

export function ProjectsPage() {
  const [projects, setProjects] = useState<Project[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const fetchProjects = async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await api.getProjects()
      setProjects(data)
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load projects")
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchProjects()
  }, [])

  return (
    <div className="space-y-6">
      <PageHeader
        title="Projects"
        description="Manage software repositories analyzed for post-quantum cryptographic migration."
        action={
          <Button size="sm" className="h-8 gap-1.5 text-xs">
            <Plus className="h-3.5 w-3.5" />
            New Project
          </Button>
        }
      />

      {loading ? (
        <div className="flex items-center justify-center p-12 text-sm text-muted-foreground">
          <RefreshCw className="h-4 w-4 animate-spin mr-2" />
          Loading projects...
        </div>
      ) : error ? (
        <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-4 text-xs text-destructive">
          {error}
        </div>
      ) : projects.length === 0 ? (
        <EmptyState
          icon={FolderKanban}
          title="No Projects Configured"
          description="Create your first project to scan Python, Java, JavaScript, or TypeScript repositories for classical crypto."
          action={
            <Button size="sm" className="gap-1.5 text-xs">
              <Plus className="h-3.5 w-3.5" />
              Create Project
            </Button>
          }
        />
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {projects.map((p) => (
            <Card key={p.id} className="border-border bg-card">
              <CardContent className="p-4 space-y-2">
                <div className="font-medium text-sm text-foreground">{p.name}</div>
                <div className="text-xs text-muted-foreground line-clamp-2">
                  {p.description || "No description provided."}
                </div>
                <div className="text-[10px] text-muted-foreground font-mono pt-2">
                  ID: {p.id.slice(0, 8)}...
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}
