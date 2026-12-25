import { api } from "@/lib/api"

export interface CbomDownloadResult {
  filename: string
  componentCount: number
}

/**
 * Fetch a scan's CycloneDX 1.6 CBOM export from the backend API and trigger
 * a browser JSON file download.
 */
export async function downloadScanCbom(scanId: string): Promise<CbomDownloadResult> {
  const cbom = await api.getScanCbom(scanId)
  const jsonText = JSON.stringify(cbom, null, 2)
  const blob = new Blob([jsonText], { type: "application/json;charset=utf-8" })
  const url = URL.createObjectURL(blob)
  const filename = `cbom-${scanId.slice(0, 8)}.json`

  const link = document.createElement("a")
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)

  const components = Array.isArray(cbom.components) ? cbom.components.length : 0
  return { filename, componentCount: components }
}
