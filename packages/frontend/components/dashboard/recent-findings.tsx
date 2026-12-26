"use client";

import Link from "next/link";
import { ArrowRight } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { fetchApi } from "@/lib/api-client";
import { SeverityBadge } from "@/components/shared/severity";
import { ProviderMark } from "@/components/shared/provider-mark";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { cn } from "@/lib/utils";

export function RecentFindings({ className }: { className?: string }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["recent-findings"],
    queryFn: () => fetchApi<any>("/v1/findings?limit=10"),
  });

  const rawList: any[] = Array.isArray(data)
    ? data
    : Array.isArray(data?.items)
      ? data.items
      : Array.isArray(data?.findings)
        ? data.findings
        : [];

  const items = rawList
    .filter((f) => {
      const st = String(f.status || "").toLowerCase();
      return st === "open" || st === "remediating" || st === "in_progress";
    })
    .slice(0, 5);

  return (
    <Card className={cn("card-hover", className)}>
      <CardHeader className="flex-row items-center justify-between">
        <div>
          <CardTitle>Priority Findings</CardTitle>
          <CardDescription>Highest risk, ordered by severity</CardDescription>
        </div>
        <Link href="/detection-engine" className="flex items-center gap-1 text-xs font-semibold text-primary hover:underline">
          View all <ArrowRight className="h-3 w-3" />
        </Link>
      </CardHeader>
      <CardContent className="space-y-1.5">
        {isLoading ? (
          <div className="py-6 text-center text-xs text-muted-foreground">Loading priority findings...</div>
        ) : isError ? (
          <div className="py-6 text-center text-xs text-destructive">Failed to load findings.</div>
        ) : items.length === 0 ? (
          <div className="py-6 text-center text-xs text-muted-foreground">No open priority findings found.</div>
        ) : (
          items.map((f) => (
            <Link
              key={f.id}
              href="/remediation"
              className="flex items-center gap-3 rounded-xl border border-transparent px-2.5 py-2.5 transition hover:border-border hover:bg-muted/50"
            >
              <ProviderMark provider={(f.cloud_provider || f.provider || "aws").toLowerCase()} size={28} />
              <div className="min-w-0 flex-1">
                <div className="truncate text-[12.5px] font-semibold">{f.title}</div>
                <div className="text-xs text-muted-foreground">
                  {f.resource_type || f.service || "cloud"} · {f.rule_id || f.framework || f.category || "CSPM"}
                </div>
              </div>
              <SeverityBadge severity={f.severity} />
            </Link>
          ))
        )}
      </CardContent>
    </Card>
  );
}
