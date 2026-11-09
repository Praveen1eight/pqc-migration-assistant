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

class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = "ApiError"
    this.status = status
  }
}

async function request<T>(endpoint: string, options?: RequestInit): Promise<T> {
  const response = await fetch(endpoint, {
    headers: {
      "Content-Type": "application/json",
      ...options?.headers,
    },
    ...options,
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
}
