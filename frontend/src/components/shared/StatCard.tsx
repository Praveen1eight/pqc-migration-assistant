import type { LucideIcon } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"

interface StatCardProps {
  title: string
  value: number | string | null
  description?: string
  icon?: LucideIcon
  loading?: boolean
  error?: string | null
  variant?: "default" | "warning"
}

export function StatCard({
  title,
  value,
  description,
  icon: Icon,
  loading = false,
  error = null,
  variant = "default",
}: StatCardProps) {
  return (
    <Card className="border-border bg-card card-spotlight rounded-[var(--radius)] transition-colors">
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2 pt-4 px-5">
        <CardTitle className="text-xs font-medium text-muted-foreground">
          {title}
        </CardTitle>
        {Icon && <Icon className="h-4 w-4 text-muted-foreground stroke-[1.5]" />}
      </CardHeader>
      <CardContent className="px-5 pb-5">
        {loading ? (
          <div className="space-y-2">
            <Skeleton className="h-9 w-24 bg-muted/60 rounded-lg" />
            {description && <Skeleton className="h-3 w-36 bg-muted/40 rounded" />}
          </div>
        ) : error ? (
          <div className="text-xs text-destructive font-mono py-1">
            Error loading metric
          </div>
        ) : (
          <div>
            <div
              className={`text-3xl font-semibold tracking-tight font-sans ${
                variant === "warning" && typeof value === "number" && value > 0
                  ? "text-destructive"
                  : "text-foreground"
              }`}
            >
              {value ?? 0}
            </div>
            {description && (
              <p className="mt-1 text-xs text-muted-foreground">{description}</p>
            )}
            {/* Faint flat baseline placeholder where sparkline will render once history exists */}
            <div className="mt-4 pt-1">
              <div className="h-[2px] w-full bg-border/50 rounded-full" />
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
