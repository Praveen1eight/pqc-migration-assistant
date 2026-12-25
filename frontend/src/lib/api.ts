export interface RiskClassCount {
  risk_class: string
  count: number
}

export interface LanguageCount {
  language: string
  count: number
}

export interface AlgorithmCount {
  algorithm: string
  count: number
}

export interface ScanFindingCount {
  scan_id: string
  project_id: string
  project_name: string | null
  status: string
  created_at: string
  count: number
}

export interface FindingsOverTimePoint {
  date: string
  count: number
}

export interface StatsResponse {
  projects: number
  scans: number
  findings: number
  quantum_vulnerable: number
  findings_by_risk_class: RiskClassCount[]
  findings_by_language: LanguageCount[]
  findings_by_algorithm: AlgorithmCount[]
  findings_per_scan: ScanFindingCount[]
  findings_over_time: FindingsOverTimePoint[]
}

export interface Project {
  id: string
  name: string
  description: string
  created_at: string
  updated_at: string
}

export interface ProjectCreate {
  name: string
  description?: string
}

export type ScanStatus = "pending" | "running" | "completed" | "failed"

export type RiskClass =
  | "quantum_vulnerable"
  | "classical_weak"
  | "quantum_reduced_margin"
  | "no_known_quantum_risk"
  | "unknown"

export type Confidence = "confirmed" | "potential" | "unknown"

export type SupportedLanguage = "python" | "java" | "javascript" | "typescript"

export type Operation =
  | "keygen"
  | "key-load"
  | "sign"
  | "verify"
  | "key-exchange"
  | "encrypt"
  | "decrypt"
  | "hash"
  | "tls-config"
  | "dependency"

export type PriorityTier = "high" | "medium" | "low" | "review"

export interface Recommendation {
  id: string
  finding_id: string
  pqc_algorithm: string | null
  fips_standard: string | null
  conservative_algorithm: string | null
  conservative_fips: string | null
  classical_replacement: string | null
  priority: PriorityTier
  priority_reason: string
  path_kind: string
  rationale: string
  hybrid: boolean
  hybrid_reason: string
  candidate_libraries: string[]
  candidate_libraries_notice: string
  library_verified: boolean
  created_at: string
}

export interface RiskSummary {
  scan_id: string
  project_id: string
  total_findings: number
  by_risk_class: Record<string, number>
  by_priority: Record<string, number>
  by_operation: Record<string, number>
  by_path_kind: Record<string, number>
  hybrid_required: number
  scanned_at: string | null
}

export interface Finding {
  id: string
  scan_id: string
  file_path: string
  line_number: number
  language: SupportedLanguage
  algorithm: string
  api_or_library: string
  operation: Operation
  risk_class: RiskClass
  explanation: string
  evidence: string
  remediation: string
  confidence: Confidence
  parameters: Record<string, unknown>
  created_at: string
}

export interface Scan {
  id: string
  project_id: string
  status: ScanStatus
  source_path: string
  scanner_version: string
  languages: string[]
  warnings?: string[]
  findings: Finding[]
  started_at: string | null
  completed_at: string | null
  error: string | null
  created_at: string
}

export interface FindingsFilter {
  project?: string
  scan?: string
  risk_class?: string
  confidence?: string
  algorithm?: string
  file?: string
  language?: string
  search?: string
  sort_by?: string
  sort_order?: "asc" | "desc"
  limit?: number
  offset?: number
}

export interface PaginatedFindings {
  findings: Finding[]
  total: number
}

class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = "ApiError"
    this.status = status
  }
}

async function extractErrorDetail(response: Response): Promise<string> {
  const errorText = await response.text()
  let errorDetail = `Request failed with status ${response.status}`
  try {
    const parsed = JSON.parse(errorText)
    if (parsed.detail) {
      errorDetail =
        typeof parsed.detail === "string" ? parsed.detail : JSON.stringify(parsed.detail)
    }
  } catch {
    if (errorText) errorDetail = errorText
  }
  return errorDetail
}

async function requestWithHeaders<T>(
  endpoint: string,
  options?: RequestInit
): Promise<{ data: T; headers: Headers }> {
  const headers: HeadersInit = {
    "Content-Type": "application/json",
    ...options?.headers,
  }

  const response = await fetch(endpoint, {
    ...options,
    headers,
  })

  if (!response.ok) {
    throw new ApiError(await extractErrorDetail(response), response.status)
  }

  const data = await response.json()
  return { data, headers: response.headers }
}

async function request<T>(endpoint: string, options?: RequestInit): Promise<T> {
  // Let the browser set multipart/form-data boundary headers automatically for FormData
  const isFormData = typeof FormData !== "undefined" && options?.body instanceof FormData
  const headers: HeadersInit = isFormData
    ? { ...options?.headers }
    : {
        "Content-Type": "application/json",
        ...options?.headers,
      }

  const response = await fetch(endpoint, {
    ...options,
    headers,
  })

  if (!response.ok) {
    throw new ApiError(await extractErrorDetail(response), response.status)
  }

  if (response.status === 204) {
    return {} as T
  }

  return response.json()
}

async function requestText(endpoint: string, options?: RequestInit): Promise<string> {
  const response = await fetch(endpoint, options)
  if (!response.ok) {
    throw new ApiError(await extractErrorDetail(response), response.status)
  }
  return response.text()
}

export const api = {
  getStats: () => request<StatsResponse>("/api/v1/stats"),
  getProjects: () => request<Project[]>("/api/v1/projects"),
  getProject: (id: string) => request<Project>(`/api/v1/projects/${id}`),
  createProject: (data: ProjectCreate) =>
    request<Project>("/api/v1/projects", {
      method: "POST",
      body: JSON.stringify(data),
    }),
  deleteProject: (id: string) =>
    request<void>(`/api/v1/projects/${id}`, {
      method: "DELETE",
    }),
  getProjectScans: (projectId: string) =>
    request<Scan[]>(`/api/v1/projects/${projectId}/scans`),
  getScan: (scanId: string) => request<Scan>(`/api/v1/scans/${scanId}`),
  getFindings: async (filter?: FindingsFilter): Promise<PaginatedFindings> => {
    const params = new URLSearchParams()
    if (filter) {
      if (filter.project) params.set("project", filter.project)
      if (filter.scan) params.set("scan", filter.scan)
      if (filter.risk_class) params.set("risk_class", filter.risk_class)
      if (filter.confidence) params.set("confidence", filter.confidence)
      if (filter.algorithm) params.set("algorithm", filter.algorithm)
      if (filter.file) params.set("file", filter.file)
      if (filter.language) params.set("language", filter.language)
      if (filter.search) params.set("search", filter.search)
      if (filter.sort_by) params.set("sort_by", filter.sort_by)
      if (filter.sort_order) params.set("sort_order", filter.sort_order)
      if (filter.limit !== undefined) params.set("limit", String(filter.limit))
      if (filter.offset !== undefined) params.set("offset", String(filter.offset))
    }
    const qs = params.toString()
    const url = `/api/v1/findings${qs ? `?${qs}` : ""}`
    const { data, headers } = await requestWithHeaders<Finding[]>(url)
    const totalHeader = headers.get("x-total-count")
    const total = totalHeader ? parseInt(totalHeader, 10) : data.length
    return { findings: data, total: isNaN(total) ? data.length : total }
  },
  uploadProjectScan: (projectId: string, file: File) => {
    const formData = new FormData()
    formData.append("file", file)
    return request<Scan>(`/api/v1/projects/${projectId}/scans`, {
      method: "POST",
      body: formData,
    })
  },
  getScanRiskSummary: (scanId: string) =>
    request<RiskSummary>(`/api/v1/scans/${scanId}/risk-summary`),
  getScanRecommendations: (scanId: string) =>
    request<Recommendation[]>(`/api/v1/scans/${scanId}/recommendations`),
  getScanCbom: (scanId: string) =>
    request<Record<string, unknown>>(`/api/v1/scans/${scanId}/cbom`),
  getScanReportJson: (scanId: string) =>
    requestText(`/api/v1/scans/${scanId}/reports/json`),
  getScanReportCsv: (scanId: string) =>
    requestText(`/api/v1/scans/${scanId}/reports/csv`),
  getScanReportHtml: (scanId: string) =>
    requestText(`/api/v1/scans/${scanId}/reports/html`),
  getScanReportHtmlUrl: (scanId: string) =>
    `/api/v1/scans/${scanId}/reports/html`,
}
