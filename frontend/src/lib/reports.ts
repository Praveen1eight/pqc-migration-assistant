import { api } from "@/lib/api"

export type ReportFormat = "json" | "csv" | "html"

export interface ReportDownloadResult {
  filename: string
  format: ReportFormat
}

const MIME_BY_FORMAT: Record<ReportFormat, string> = {
  json: "application/json;charset=utf-8",
  csv: "text/csv;charset=utf-8",
  html: "text/html;charset=utf-8",
}

function triggerFileDownload(content: string, mimeType: string, filename: string): void {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)

  const link = document.createElement("a")
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/**
 * Fetch a scan report (JSON, CSV, or printable HTML) from the backend API
 * and trigger a browser download.
 */
export async function downloadScanReport(
  scanId: string,
  format: ReportFormat
): Promise<ReportDownloadResult> {
  const content =
    format === "json"
      ? await api.getScanReportJson(scanId)
      : format === "csv"
        ? await api.getScanReportCsv(scanId)
        : await api.getScanReportHtml(scanId)

  const filename = `report-${scanId.slice(0, 8)}.${format}`
  triggerFileDownload(content, MIME_BY_FORMAT[format], filename)
  return { filename, format }
}

/**
 * Open the printable HTML report in a new browser tab for viewing or Print-to-PDF.
 */
export function openPrintableHtmlReport(scanId: string): void {
  window.open(api.getScanReportHtmlUrl(scanId), "_blank", "noopener,noreferrer")
}
