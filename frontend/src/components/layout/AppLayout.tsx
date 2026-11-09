import { useState, useEffect } from "react"
import { NavLink, Outlet, useNavigate, useLocation } from "react-router-dom"
import {
  LayoutDashboard,
  FolderKanban,
  ScanSearch,
  Binary,
  AlertTriangle,
  Sparkles,
  GitFork,
  FileDiff,
  CheckCircle2,
  FileText,
  Settings as SettingsIcon,
  Search,
  PanelLeftClose,
  PanelLeft,
  Shield,
} from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command"

const navItems = [
  { name: "Overview Dashboard", path: "/", icon: LayoutDashboard },
  { name: "Projects", path: "/projects", icon: FolderKanban },
  { name: "Repository Scanner", path: "/scanner", icon: ScanSearch },
  { name: "Crypto Inventory", path: "/inventory", icon: Binary },
  { name: "Risk Assessment", path: "/risk-assessment", icon: AlertTriangle },
  { name: "PQC Recommendations", path: "/recommendations", icon: Sparkles },
  { name: "Migration Planner", path: "/migration-planner", icon: GitFork },
  { name: "Code Changes", path: "/code-changes", icon: FileDiff },
  { name: "Validation Results", path: "/validation", icon: CheckCircle2 },
  { name: "Reports", path: "/reports", icon: FileText },
  { name: "Settings", path: "/settings", icon: SettingsIcon },
]

export function AppLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(true)
  const [openCommand, setOpenCommand] = useState(false)
  const navigate = useNavigate()
  const location = useLocation()

  // Command palette keyboard shortcut: Ctrl+K / Cmd+K
  useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (e.key === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        setOpenCommand((open) => !open)
      }
    }
    document.addEventListener("keydown", down)
    return () => document.removeEventListener("keydown", down)
  }, [])

  const currentPage = navItems.find((item) =>
    item.path === "/" ? location.pathname === "/" : location.pathname.startsWith(item.path)
  )

  return (
    <div className="min-h-screen bg-background text-foreground flex">
      {/* Left Sidebar */}
      <aside
        className={`border-r border-border bg-card/60 backdrop-blur-sm transition-all duration-200 flex flex-col shrink-0 ${
          sidebarOpen ? "w-64" : "w-16"
        }`}
      >
        {/* Brand header */}
        <div className="h-14 flex items-center gap-3 px-4 border-b border-border">
          <div className="h-8 w-8 rounded bg-primary/10 border border-border flex items-center justify-center shrink-0">
            <Shield className="h-4 w-4 text-foreground" />
          </div>
          {sidebarOpen && (
            <div className="flex flex-col min-w-0">
              <span className="text-sm font-semibold tracking-tight truncate">PQC Migration</span>
              <span className="text-[10px] text-muted-foreground uppercase tracking-wider font-mono">
                Assistant
              </span>
            </div>
          )}
        </div>

        {/* Navigation list */}
        <nav className="flex-1 overflow-y-auto p-2 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon
            return (
              <NavLink
                key={item.path}
                to={item.path}
                title={!sidebarOpen ? item.name : undefined}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2 rounded-md text-xs font-medium transition-colors ${
                    isActive
                      ? "bg-accent text-accent-foreground border border-border/60"
                      : "text-muted-foreground hover:bg-muted/50 hover:text-foreground"
                  } ${!sidebarOpen ? "justify-center px-2" : ""}`
                }
              >
                <Icon className="h-4 w-4 shrink-0 stroke-[1.75]" />
                {sidebarOpen && <span className="truncate">{item.name}</span>}
              </NavLink>
            )
          })}
        </nav>

        {/* Sidebar Footer info */}
        {sidebarOpen && (
          <div className="p-3 border-t border-border">
            <div className="text-[11px] text-muted-foreground font-mono truncate">
              FIPS 203 / 204 / 205
            </div>
          </div>
        )}
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-14 border-b border-border bg-card/40 backdrop-blur-sm px-4 flex items-center justify-between gap-4 sticky top-0 z-10">
          <div className="flex items-center gap-3">
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 text-muted-foreground hover:text-foreground"
              onClick={() => setSidebarOpen(!sidebarOpen)}
              title={sidebarOpen ? "Collapse sidebar" : "Expand sidebar"}
            >
              {sidebarOpen ? (
                <PanelLeftClose className="h-4 w-4" />
              ) : (
                <PanelLeft className="h-4 w-4" />
              )}
            </Button>
            <div className="text-sm font-medium text-foreground truncate">
              {currentPage?.name ?? "PQC Migration Assistant"}
            </div>
          </div>

          {/* Quick search / Command palette trigger */}
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => setOpenCommand(true)}
              className="h-8 px-3 text-xs text-muted-foreground hover:text-foreground bg-muted/30 border-border gap-2"
            >
              <Search className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Navigate...</span>
              <kbd className="pointer-events-none inline-flex h-4 select-none items-center gap-0.5 rounded border border-border bg-muted px-1.5 font-mono text-[10px] font-medium text-muted-foreground">
                <span className="text-[10px]">Ctrl</span>K
              </kbd>
            </Button>
          </div>
        </header>

        {/* Page body */}
        <main className="flex-1 p-6 overflow-y-auto">
          <Outlet />
        </main>
      </div>

      {/* Command Palette Dialog */}
      <CommandDialog open={openCommand} onOpenChange={setOpenCommand}>
        <CommandInput placeholder="Type a page or command to navigate..." />
        <CommandList>
          <CommandEmpty>No matching pages found.</CommandEmpty>
          <CommandGroup heading="Navigation">
            {navItems.map((item) => {
              const Icon = item.icon
              return (
                <CommandItem
                  key={item.path}
                  onSelect={() => {
                    navigate(item.path)
                    setOpenCommand(false)
                  }}
                  className="flex items-center gap-2 cursor-pointer"
                >
                  <Icon className="h-4 w-4 text-muted-foreground" />
                  <span>{item.name}</span>
                </CommandItem>
              )
            })}
          </CommandGroup>
        </CommandList>
      </CommandDialog>
    </div>
  )
}
