"use client";

import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { cn } from "@/lib/utils";

function UnavailableChartState({ message }: { message: string }) {
  return (
    <div className="flex h-[240px] items-center justify-center rounded-xl border border-dashed border-border bg-muted/20 px-4 text-center text-xs text-muted-foreground">
      {message}
    </div>
  );
}

export function RiskTrendChart({ className }: { className?: string }) {
  return (
    <Card className={cn("card-hover", className)}>
      <CardHeader>
        <CardTitle>Risk Trend</CardTitle>
        <CardDescription>Aggregate exposure score · last 30 days</CardDescription>
      </CardHeader>
      <CardContent>
        <UnavailableChartState message="Historical risk trend data unavailable." />
      </CardContent>
    </Card>
  );
}

export function ThreatTimelineChart({ className }: { className?: string }) {
  return (
    <Card className={cn("card-hover", className)}>
      <CardHeader>
        <CardTitle>Threat Timeline</CardTitle>
        <CardDescription>Detected security events over time</CardDescription>
      </CardHeader>
      <CardContent>
        <UnavailableChartState message="Historical threat timeline data unavailable." />
      </CardContent>
    </Card>
  );
}

export function ComplianceTrendChart({ className }: { className?: string }) {
  return (
    <Card className={cn("card-hover", className)}>
      <CardHeader>
        <CardTitle>Compliance Trend</CardTitle>
        <CardDescription>Control pass rate over time</CardDescription>
      </CardHeader>
      <CardContent>
        <UnavailableChartState message="Historical compliance trend data unavailable." />
      </CardContent>
    </Card>
  );
}

export function AssetGrowthChart({ className }: { className?: string }) {
  return (
    <Card className={cn("card-hover", className)}>
      <CardHeader>
        <CardTitle>Asset Growth</CardTitle>
        <CardDescription>Discovered cloud assets over time</CardDescription>
      </CardHeader>
      <CardContent>
        <UnavailableChartState message="Historical asset growth data unavailable." />
      </CardContent>
    </Card>
  );
}
