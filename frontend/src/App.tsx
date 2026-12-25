import { Suspense, lazy } from "react"
import { BrowserRouter, Navigate, Outlet, Route, Routes } from "react-router-dom"
import { AppLayout } from "@/components/layout/AppLayout"
import { Skeleton } from "@/components/ui/skeleton"
import { ToastProvider } from "@/components/ui/toast"

const DashboardPage = lazy(() =>
  import("@/pages/Dashboard").then((m) => ({ default: m.DashboardPage }))
)
const ProjectsPage = lazy(() =>
  import("@/pages/Projects").then((m) => ({ default: m.ProjectsPage }))
)
const ScannerPage = lazy(() =>
  import("@/pages/Scanner").then((m) => ({ default: m.ScannerPage }))
)
const InventoryPage = lazy(() =>
  import("@/pages/Inventory").then((m) => ({ default: m.InventoryPage }))
)
const RiskAssessmentPage = lazy(() =>
  import("@/pages/RiskAssessment").then((m) => ({ default: m.RiskAssessmentPage }))
)
const RecommendationsPage = lazy(() =>
  import("@/pages/Recommendations").then((m) => ({ default: m.RecommendationsPage }))
)
const MigrationPlannerPage = lazy(() =>
  import("@/pages/MigrationPlanner").then((m) => ({ default: m.MigrationPlannerPage }))
)
const CodeChangesPage = lazy(() =>
  import("@/pages/CodeChanges").then((m) => ({ default: m.CodeChangesPage }))
)
const ValidationPage = lazy(() =>
  import("@/pages/Validation").then((m) => ({ default: m.ValidationPage }))
)
const ReportsPage = lazy(() =>
  import("@/pages/Reports").then((m) => ({ default: m.ReportsPage }))
)
const SettingsPage = lazy(() =>
  import("@/pages/Settings").then((m) => ({ default: m.SettingsPage }))
)

function RouteSkeletonFallback() {
  return (
    <div className="space-y-6" aria-busy="true" aria-label="Loading page">
      <div className="space-y-2">
        <Skeleton className="h-7 w-48" />
        <Skeleton className="h-4 w-96 max-w-full" />
      </div>
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-28 w-full" />
      </div>
      <Skeleton className="h-64 w-full" />
    </div>
  )
}

function SuspenseOutlet() {
  return (
    <Suspense fallback={<RouteSkeletonFallback />}>
      <Outlet />
    </Suspense>
  )
}

export default function App() {
  return (
    <ToastProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<AppLayout />}>
            <Route element={<SuspenseOutlet />}>
              <Route index element={<DashboardPage />} />
              <Route path="projects" element={<ProjectsPage />} />
              <Route path="scanner" element={<ScannerPage />} />
              <Route path="inventory" element={<InventoryPage />} />
              <Route path="risk-assessment" element={<RiskAssessmentPage />} />
              <Route path="recommendations" element={<RecommendationsPage />} />
              <Route path="migration-planner" element={<MigrationPlannerPage />} />
              <Route path="code-changes" element={<CodeChangesPage />} />
              <Route path="validation" element={<ValidationPage />} />
              <Route path="reports" element={<ReportsPage />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Route>
        </Routes>
      </BrowserRouter>
    </ToastProvider>
  )
}
