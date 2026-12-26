"use client";

import { useQuery } from "@tanstack/react-query";
import { motion } from "framer-motion";
import { Bot, ShieldAlert, ShieldCheck, Radar, ScanSearch, Boxes, type LucideIcon } from "lucide-react";
import { fetchApi } from "@/lib/api-client";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { cn } from "@/lib/utils";

const KIND_ICON: Record<string, { icon: LucideIcon; tint: string }> = {
  ai: { icon: Bot, tint: "bg-brand-purple/10 text-brand-purple" },
  action: { icon: ShieldCheck, tint: "bg-success/10 text-success" },
  detection: { icon: Radar, tint: "bg-warning/10 text-warning" },
  scan: { icon: ScanSearch, tint: "bg-info/10 text-info" },
  discovery: { icon: Boxes, tint: "bg-brand-blue/10 text-brand-blue" },
  alert: { icon: ShieldAlert, tint: "bg-destructive/10 text-destructive" },
};

export function ActivityFeed({ className }: { className?: string }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["activity-events"],
    queryFn: () => fetchApi<any>("/v1/events?limit=10"),
  });

  const items: any[] = Array.isArray(data?.events) ? data.events.slice(0, 8) : [];

  return (
    <Card className={cn("card-hover", className)}>
      <CardHeader className="flex-row items-center justify-between">
        <div>
          <CardTitle>Live Activity</CardTitle>
          <CardDescription>Security events</CardDescription>
        </div>
        <span className="relative flex h-2 w-2">
          <span className="absolute h-full w-full animate-ping rounded-full bg-success opacity-60" />
          <span className="relative h-2 w-2 rounded-full bg-success" />
        </span>
      </CardHeader>
      <CardContent className="space-y-1.5">
        {isLoading ? (
          <div className="py-6 text-center text-xs text-muted-foreground">Loading activity...</div>
        ) : isError ? (
          <div className="py-6 text-center text-xs text-destructive">Failed to load activity.</div>
        ) : items.length === 0 ? (
          <div className="py-6 text-center text-xs text-muted-foreground">No recent security events.</div>
        ) : (
          items.map((a, i) => {
            const sev = String(a.severity || "").toLowerCase();
            const kind = sev === "critical" || sev === "high" ? "alert" : "detection";
            const meta = KIND_ICON[kind] || KIND_ICON.detection;
            const Icon = meta.icon;
            const title = a.event_type || a.action || a.title || "Security event";
            const actorOrSource = a.actor || a.source || a.resource_id || "system";
            const ts = a.timestamp || a.created_at || "";

            return (
              <motion.div
                key={a.id || `${title}-${i}`}
                initial={{ opacity: 0, x: 8 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{ delay: i * 0.04 }}
                className="flex items-start gap-2.5 rounded-xl px-2 py-2 transition hover:bg-muted/50"
              >
                <span className={cn("mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg", meta.tint)}>
                  <Icon className="h-3.5 w-3.5" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[12.5px] font-medium">{title}</div>
                  <div className="truncate text-[11px] text-muted-foreground">
                    {actorOrSource}
                    {ts ? ` · ${ts}` : ""}
                  </div>
                </div>
              </motion.div>
            );
          })
        )}
      </CardContent>
    </Card>
  );
}
