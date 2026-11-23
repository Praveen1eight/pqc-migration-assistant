import * as React from "react"

export type ToastVariant = "default" | "destructive" | "success"

export interface ToastItem {
  id: string
  title: string
  description?: string
  variant?: ToastVariant
}

export interface ToastOptions {
  title: string
  description?: string
  variant?: ToastVariant
}

export interface ToastContextType {
  toasts: ToastItem[]
  toast: (options: ToastOptions) => string
  dismiss: (id: string) => void
}

export const ToastContext = React.createContext<ToastContextType | undefined>(undefined)

export function useToast(): ToastContextType {
  const context = React.useContext(ToastContext)
  if (!context) {
    throw new Error("useToast must be used within a ToastProvider")
  }
  return context
}
