import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom"
import { AppLayout } from "@/components/layout/AppLayout"
import { ToastProvider } from "@/components/ui/toast"

import { DashboardPage } from "@/pages/Dashboard"
import { ProjectsPage } from "@/pages/Projects"
import { ScannerPage } from "@/pages/Scanner"
import { InventoryPage } from "@/pages/Inventory"
import { RiskAssessmentPage } from "@/pages/RiskAssessment"
import { RecommendationsPage } from "@/pages/Recommendations"
import { MigrationPlannerPage } from "@/pages/MigrationPlanner"
import { CodeChangesPage } from "@/pages/CodeChanges"
import { ValidationPage } from "@/pages/Validation"
import { ReportsPage } from "@/pages/Reports"
import { SettingsPage } from "@/pages/Settings"

export default function App() {
  return (
    <ToastProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<AppLayout />}>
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
        </Routes>
      </BrowserRouter>
    </ToastProvider>
  )
}
