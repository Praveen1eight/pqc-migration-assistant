import * as React from "react"
import { AlertCircle, CheckCircle2, Info, X } from "lucide-react"

import {
  ToastContext,
  type ToastItem,
  type ToastOptions,
  type ToastVariant,
} from "@/components/ui/use-toast"
import { cn } from "@/lib/utils"

export type { ToastItem, ToastOptions, ToastVariant }

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = React.useState<ToastItem[]>([])

  const dismiss = React.useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id))
  }, [])

  const toast = React.useCallback(
    (options: ToastOptions) => {
      const id = `${Date.now()}-${Math.random().toString(36).substring(2, 9)}`
      const newItem: ToastItem = {
        id,
        title: options.title,
        description: options.description,
        variant: options.variant ?? "default",
      }

      setToasts((prev) => [...prev, newItem])

      setTimeout(() => {
        dismiss(id)
      }, 4500)

      return id
    },
    [dismiss]
  )

  return (
    <ToastContext.Provider value={{ toasts, toast, dismiss }}>
      {children}
      <Toaster />
    </ToastContext.Provider>
  )
}

export function Toaster() {
  const context = React.useContext(ToastContext)
  if (!context) return null

  const { toasts, dismiss } = context

  if (toasts.length === 0) return null

  return (
    <div
      aria-live="polite"
      aria-atomic="true"
      className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none"
    >
      {toasts.map((t) => {
        const isDestructive = t.variant === "destructive"
        const isSuccess = t.variant === "success"

        return (
          <div
            key={t.id}
            role={isDestructive ? "alert" : "status"}
            className={cn(
              "pointer-events-auto flex items-start gap-3 rounded-lg border p-4 shadow-lg backdrop-blur-md transition-all duration-200 animate-in fade-in slide-in-from-bottom-2",
              isDestructive && "border-destructive/40 bg-destructive/10 text-destructive",
              isSuccess && "border-primary/40 bg-card text-foreground",
              !isDestructive && !isSuccess && "border-border bg-card text-foreground"
            )}
          >
            <div className="shrink-0 mt-0.5">
              {isDestructive ? (
                <AlertCircle className="h-4 w-4 stroke-[1.5] text-destructive" />
              ) : isSuccess ? (
                <CheckCircle2 className="h-4 w-4 stroke-[1.5] text-primary" />
              ) : (
                <Info className="h-4 w-4 stroke-[1.5] text-muted-foreground" />
              )}
            </div>

            <div className="flex-1 min-w-0 space-y-1">
              <div className="text-xs font-semibold leading-tight">{t.title}</div>
              {t.description && (
                <div
                  className={cn(
                    "text-xs leading-relaxed",
                    isDestructive ? "text-destructive/90" : "text-muted-foreground"
                  )}
                >
                  {t.description}
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => dismiss(t.id)}
              className={cn(
                "shrink-0 rounded p-0.5 opacity-70 transition-opacity hover:opacity-100 focus:outline-none focus:ring-1 focus:ring-ring",
                isDestructive ? "text-destructive hover:bg-destructive/15" : "text-muted-foreground hover:bg-muted"
              )}
              aria-label="Dismiss notification"
            >
              <X className="h-3.5 w-3.5 stroke-[1.5]" />
            </button>
          </div>
        )
      })}
    </div>
  )
}
