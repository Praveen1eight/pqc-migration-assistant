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
  Bell,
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

interface NavItem {
  name: string
  path: string
  icon: typeof LayoutDashboard
}

interface NavGroup {
  group: string
  items: NavItem[]
}

const navGroups: NavGroup[] = [
  {
    group: "Overview",
    items: [
      { name: "Overview Dashboard", path: "/", icon: LayoutDashboard },
      { name: "Projects", path: "/projects", icon: FolderKanban },
    ],
  },
  {
    group: "Analysis",
    items: [
      { name: "Repository Scanner", path: "/scanner", icon: ScanSearch },
      { name: "Crypto Inventory", path: "/inventory", icon: Binary },
      { name: "Risk Assessment", path: "/risk-assessment", icon: AlertTriangle },
      { name: "PQC Recommendations", path: "/recommendations", icon: Sparkles },
    ],
  },
  {
    group: "Migration",
    items: [
      { name: "Migration Planner", path: "/migration-planner", icon: GitFork },
      { name: "Code Changes", path: "/code-changes", icon: FileDiff },
      { name: "Validation Results", path: "/validation", icon: CheckCircle2 },
    ],
  },
  {
    group: "System",
    items: [
      { name: "Reports", path: "/reports", icon: FileText },
      { name: "Settings", path: "/settings", icon: SettingsIcon },
    ],
  },
]

// Flat list for route lookup
const allNavItems = navGroups.flatMap((g) => g.items)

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

  const currentPage = allNavItems.find((item) =>
    item.path === "/" ? location.pathname === "/" : location.pathname.startsWith(item.path)
  )

  return (
    <div className="min-h-screen bg-background text-foreground flex">
      {/* Left Sidebar */}
      <aside
        className={`sidebar-gradient border-r border-border transition-all duration-200 flex flex-col shrink-0 ${
          sidebarOpen ? "w-64" : "w-16"
        }`}
      >
        {/* Brand header */}
        <div className="h-14 flex items-center gap-3 px-4 border-b border-border">
          <div className="h-8 w-8 rounded-lg bg-primary/10 border border-primary/20 flex items-center justify-center shrink-0">
            <Shield className="h-4 w-4 text-primary stroke-[1.5]" />
          </div>
          {sidebarOpen && (
            <div className="flex flex-col min-w-0">
              <span className="text-sm font-semibold tracking-tight truncate text-foreground">
                PQC Migration
              </span>
              <span className="text-[10px] text-muted-foreground uppercase tracking-wider font-mono">
                Assistant
              </span>
            </div>
          )}
        </div>

        {/* Grouped Navigation list */}
        <nav className="flex-1 overflow-y-auto p-2 space-y-4">
          {navGroups.map((group) => (
            <div key={group.group} className="space-y-1">
              {sidebarOpen ? (
                <div className="px-3 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground select-none">
                  {group.group}
                </div>
              ) : (
                <div className="my-2 border-t border-border/40" />
              )}
              {group.items.map((item) => {
                const Icon = item.icon
                return (
                  <NavLink
                    key={item.path}
                    to={item.path}
                    title={!sidebarOpen ? item.name : undefined}
                    className={({ isActive }) =>
                      `flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-all ${
                        isActive
                          ? "glass-active text-primary"
                          : "text-muted-foreground hover:bg-card/40 hover:text-foreground"
                      } ${!sidebarOpen ? "justify-center px-2" : ""}`
                    }
                  >
                    <Icon className="h-4 w-4 shrink-0 stroke-[1.5]" />
                    {sidebarOpen && <span className="truncate">{item.name}</span>}
                  </NavLink>
                )
              })}
            </div>
          ))}
        </nav>

        {/* Sidebar Footer info */}
        {sidebarOpen && (
          <div className="p-3 border-t border-border flex items-center gap-2">
            <div className="h-1.5 w-1.5 rounded-full bg-primary shadow-[0_0_6px_hsl(var(--primary))]" />
            <div className="text-[11px] text-muted-foreground font-mono truncate">
              FIPS 203 / 204 / 205
            </div>
          </div>
        )}
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-14 border-b border-border bg-card/40 backdrop-blur-md px-4 flex items-center justify-between gap-4 sticky top-0 z-10">
          <div className="flex items-center gap-3 min-w-0">
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 rounded-full border border-border/60 text-muted-foreground hover:text-foreground hover:bg-card"
              onClick={() => setSidebarOpen(!sidebarOpen)}
              title={sidebarOpen ? "Collapse sidebar" : "Expand sidebar"}
            >
              {sidebarOpen ? (
                <PanelLeftClose className="h-4 w-4 stroke-[1.5]" />
              ) : (
                <PanelLeft className="h-4 w-4 stroke-[1.5]" />
              )}
            </Button>
            <div className="text-sm font-semibold text-foreground truncate">
              {currentPage?.name ?? "Overview Dashboard"}
            </div>
          </div>

          {/* Center: Pill-shaped quick search */}
          <button
            type="button"
            onClick={() => setOpenCommand(true)}
            className="flex items-center gap-2.5 h-9 w-60 md:w-80 rounded-full bg-card/60 hover:bg-card border border-border px-3.5 text-xs text-muted-foreground hover:text-foreground transition-all focus:outline-none focus:ring-1 focus:ring-primary shadow-sm"
          >
            <Search className="h-3.5 w-3.5 text-muted-foreground shrink-0 stroke-[1.5]" />
            <span className="flex-1 text-left truncate">Search or jump to...</span>
            <kbd className="pointer-events-none inline-flex h-4 select-none items-center gap-0.5 rounded-full border border-border bg-muted/60 px-1.5 font-mono text-[10px] font-medium text-muted-foreground">
              Ctrl K
            </kbd>
          </button>

          {/* Right: Round icon button + User chip */}
          <div className="flex items-center gap-2.5">
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 rounded-full border border-border/60 text-muted-foreground hover:text-foreground hover:bg-card"
              title="Notifications"
            >
              <Bell className="h-4 w-4 stroke-[1.5]" />
            </Button>

            <div className="flex items-center gap-2.5 pl-2 border-l border-border/60">
              <div className="h-8 w-8 rounded-full bg-secondary border border-border flex items-center justify-center text-xs font-semibold text-secondary-foreground font-mono">
                DEV
              </div>
              <div className="hidden md:flex flex-col text-left">
                <span className="text-xs font-medium text-foreground leading-none">Developer</span>
                <span className="text-[10px] text-muted-foreground leading-tight">Security Workspace</span>
              </div>
            </div>
          </div>
        </header>

        {/* Page body */}
        <main className="flex-1 p-6 overflow-y-auto">
          <Outlet />
        </main>
      </div>

      {/* Command Palette Dialog */}
      <CommandDialog open={openCommand} onOpenChange={setOpenCommand}>
        <CommandInput placeholder="Search pages or type a command..." />
        <CommandList>
          <CommandEmpty>No matching pages found.</CommandEmpty>
          {navGroups.map((g) => (
            <CommandGroup key={g.group} heading={g.group}>
              {g.items.map((item) => {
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
                    <Icon className="h-4 w-4 text-muted-foreground stroke-[1.5]" />
                    <span>{item.name}</span>
                  </CommandItem>
                )
              })}
            </CommandGroup>
          ))}
        </CommandList>
      </CommandDialog>
    </div>
  )
}
