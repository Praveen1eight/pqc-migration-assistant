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
    <Card className="border-border bg-card transition-colors">
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
          {title}
        </CardTitle>
        {Icon && <Icon className="h-4 w-4 text-muted-foreground stroke-[1.75]" />}
      </CardHeader>
      <CardContent>
        {loading ? (
          <div className="space-y-2">
            <Skeleton className="h-8 w-24 bg-muted/60" />
            {description && <Skeleton className="h-4 w-36 bg-muted/40" />}
          </div>
        ) : error ? (
          <div className="text-xs text-destructive font-mono py-1">
            Error loading metric
          </div>
        ) : (
          <div>
            <div
              className={`text-2xl font-bold tracking-tight font-mono ${
                variant === "warning" && typeof value === "number" && value > 0
                  ? "text-amber-500"
                  : "text-foreground"
              }`}
            >
              {value ?? 0}
            </div>
            {description && (
              <p className="mt-1 text-xs text-muted-foreground">{description}</p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
