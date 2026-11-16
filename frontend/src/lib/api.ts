export interface StatsResponse {
  projects: number
  scans: number
  findings: number
  quantum_vulnerable: number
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
  | "sign"
  | "verify"
  | "key-exchange"
  | "encrypt"
  | "decrypt"
  | "hash"
  | "tls-config"
  | "dependency"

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
  findings: Finding[]
  started_at: string | null
  completed_at: string | null
  error: string | null
  created_at: string
}

class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = "ApiError"
    this.status = status
  }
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
    const errorText = await response.text()
    let errorDetail = `Request failed with status ${response.status}`
    try {
      const parsed = JSON.parse(errorText)
      if (parsed.detail) {
        errorDetail = typeof parsed.detail === "string" ? parsed.detail : JSON.stringify(parsed.detail)
      }
    } catch {
      if (errorText) errorDetail = errorText
    }
    throw new ApiError(errorDetail, response.status)
  }

  if (response.status === 204) {
    return {} as T
  }

  return response.json()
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
  uploadProjectScan: (projectId: string, file: File) => {
    const formData = new FormData()
    formData.append("file", file)
    return request<Scan>(`/api/v1/projects/${projectId}/scans`, {
      method: "POST",
      body: formData,
    })
  },
}
