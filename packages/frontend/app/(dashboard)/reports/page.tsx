"use client";

import { useState } from "react";
import { motion } from "framer-motion";
import {
  FileText,
  Download,
  Printer,
  Loader2,
  Shield,
  BarChart3,
  Scale,
  Radar,
  Check,
  AlertCircle,
  CheckCircle2,
} from "lucide-react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "@/components/shared/page-header";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { fetchApi, fetchBlob } from "@/lib/api-client";
import type { ReportTemplate } from "@/lib/data/reports";
import { REPORT_TEMPLATES } from "@/lib/data/reports";
import { useAppStore } from "@/lib/store";

const ICONS = {
  shield: Shield,
  chart: BarChart3,
  scale: Scale,
  radar: Radar,
};

export default function ReportsPage() {
  const user = useAppStore((s) => s.user);
  const queryClient = useQueryClient();
  const [generating, setGenerating] = useState<string | null>(null);
  const [generateError, setGenerateError] = useState<string | null>(null);
  const [generateSuccess, setGenerateSuccess] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const {
    data: libraryData,
    isLoading: loading,
    isError: libraryError,
    error: libraryErrorObj,
  } = useQuery<{ reports?: any[] }>({
    queryKey: ["reports-library"],
    queryFn: () => fetchApi("/v1/reports/library"),
  });

  const templates = REPORT_TEMPLATES;
  const recent = (libraryData?.reports || []).map((r: any) => ({
    id: r.id,
    name: r.title || r.report_type || "Security Report",
    reportType: r.report_type || "EXECUTIVE",
    date: (r.created_at || new Date().toISOString()).slice(0, 10),
    snapshotId: r.snapshot_id ? String(r.snapshot_id).slice(0, 8) : "snapshot",
    status: (r.status || "completed").toLowerCase(),
    generatedBy: user?.name ?? "Aegivion",
    raw: r,
  }));

  const generateMutation = useMutation({
    mutationFn: (t: ReportTemplate) =>
      fetchApi<any>("/v1/reports/generate", {
        method: "POST",
        body: JSON.stringify({
          report_type: t.reportType,
          title: t.name,
        }),
      }),
    onMutate: (t) => {
      setGenerating(t.id);
      setGenerateError(null);
      setGenerateSuccess(null);
    },
    onSuccess: (created: any) => {
      queryClient.invalidateQueries({ queryKey: ["reports-library"] });
      setGenerateSuccess(
        `Generated "${created?.title || "Security Report"}" and saved to Recent reports.`
      );
    },
    onError: (err: Error) => {
      setGenerateError(err.message || "Failed to generate report.");
    },
    onSettled: () => {
      setGenerating(null);
    },
  });

  const generate = (t: ReportTemplate) => {
    generateMutation.mutate(t);
  };

  const downloadCsv = async () => {
    try {
      setExporting(true);
      setExportError(null);
      setExportNotice(null);

      const { blob, filename } = await fetchBlob("/v1/reports/export?format=csv");
      const csvText = await blob.text();
      const nonEmptyLines = csvText.split(/\r?\n/).filter((line) => line.trim().length > 0);
      const dataRowCount = Math.max(0, nonEmptyLines.length - 1);

      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename || `aegivion-findings-${new Date().toISOString().slice(0, 10)}.csv`;
      a.click();
      URL.revokeObjectURL(url);

      setExportNotice(
        dataRowCount === 0
          ? "Exported CSV with 0 findings (header only — no findings in this organization)."
          : `Exported ${dataRowCount} finding${dataRowCount === 1 ? "" : "s"} to CSV.`
      );
    } catch (err: any) {
      setExportError(err?.message || "Failed to export findings CSV.");
    } finally {
      setExporting(false);
    }
  };

  const downloadReportJson = (report: any) => {
    const payload = JSON.stringify(report.raw ?? report, null, 2);
    const blob = new Blob([payload], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `aegivion-report-${String(report.id).slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const printPage = () => window.print();

  return (
    <div>
      <PageHeader
        title="Reports"
        description="Assessment reports and CSV findings exports generated from live organization telemetry."
      >
        <Button variant="outline" onClick={downloadCsv} disabled={exporting}>
          <Download className={cn("h-4 w-4", exporting && "animate-spin")} />{" "}
          {exporting ? "Exporting CSV…" : "Export Findings (CSV)"}
        </Button>
        <Button variant="gradient" onClick={printPage}>
          <Printer className="h-4 w-4" /> Print view
        </Button>
      </PageHeader>

      {generateError && (
        <div
          role="alert"
          className="mb-4 flex items-center gap-2 rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-[13px] text-destructive"
        >
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{generateError}</span>
        </div>
      )}

      {generateSuccess && (
        <div className="mb-4 flex items-center gap-2 rounded-xl border border-success/30 bg-success/10 px-4 py-3 text-[13px] text-success">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{generateSuccess}</span>
        </div>
      )}

      {exportError && (
        <div
          role="alert"
          className="mb-4 flex items-center gap-2 rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-[13px] text-destructive"
        >
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{exportError}</span>
        </div>
      )}

      {exportNotice && (
        <div className="mb-4 flex items-center gap-2 rounded-xl border border-primary/25 bg-primary/10 px-4 py-3 text-[13px] text-foreground">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-primary" />
          <span>{exportNotice}</span>
        </div>
      )}

      {/* templates */}
      <h3 className="mb-3 text-[14px] font-semibold">Report templates</h3>
      {templates.length === 0 ? (
        <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-border bg-card py-12 text-center">
          <FileText className="mb-3 h-8 w-8 text-muted-foreground" />
          <h3 className="text-[14px] font-semibold">No data yet</h3>
          <p className="mt-1 text-[12.5px] text-muted-foreground">No templates available.</p>
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {templates.map((t: ReportTemplate, i: number) => {
            const Icon = ICONS[t.icon as keyof typeof ICONS] || ICONS["shield"];
            return (
              <motion.div
                key={t.id}
                initial={{ opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.05 }}
                className="card-hover flex flex-col rounded-2xl border border-border bg-card p-5 shadow-soft"
              >
                <span
                  className="mb-3 flex h-10 w-10 items-center justify-center rounded-xl"
                  style={{ backgroundColor: `${t.accent}1a`, color: t.accent }}
                >
                  <Icon className="h-5 w-5" />
                </span>
                <div className="text-[14px] font-semibold">{t.name}</div>
                <p className="mt-1 flex-1 text-[12px] leading-relaxed text-muted-foreground">
                  {t.description}
                </p>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  <Badge variant="soft">{t.audience}</Badge>
                  <Badge variant="soft">{t.reportType}</Badge>
                </div>
                <div className="mt-3 space-y-1">
                  {t.sections.slice(0, 3).map((s: string) => (
                    <div key={s} className="flex items-center gap-1.5 text-xs text-muted-foreground">
                      <Check className="h-3 w-3 text-success" /> {s}
                    </div>
                  ))}
                  {t.sections.length > 3 && (
                    <div className="pl-4 text-xs text-muted-foreground">
                      +{t.sections.length - 3} more sections
                    </div>
                  )}
                </div>
                <Button
                  variant="gradient"
                  size="sm"
                  className="mt-4 w-full"
                  onClick={() => generate(t)}
                  disabled={generating === t.id}
                >
                  {generating === t.id ? (
                    <>
                      <Loader2 className="h-3.5 w-3.5 animate-spin" /> Generating…
                    </>
                  ) : (
                    <>
                      <FileText className="h-3.5 w-3.5" /> Generate{" "}
                      {t.cadence === "Daily" ? "brief" : "report"}
                    </>
                  )}
                </Button>
              </motion.div>
            );
          })}
        </div>
      )}

      {/* history */}
      <h3 className="mb-3 mt-8 text-[14px] font-semibold">Recent reports</h3>
      {loading ? (
        <div className="flex justify-center py-12">
          <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
        </div>
      ) : libraryError ? (
        <div
          role="alert"
          className="mt-3 flex items-center gap-2 rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-[13px] text-destructive"
        >
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>
            {(libraryErrorObj as Error)?.message || "Failed to load recent reports."}
          </span>
        </div>
      ) : recent.length === 0 ? (
        <div className="mt-3 flex flex-col items-center justify-center rounded-2xl border border-dashed border-border bg-card py-12 text-center">
          <FileText className="mb-3 h-8 w-8 text-muted-foreground" />
          <h3 className="text-[14px] font-semibold">No reports generated yet</h3>
          <p className="mt-1 text-[12.5px] text-muted-foreground">
            Generate a report above to persist a posture snapshot and view it here.
          </p>
        </div>
      ) : (
        <motion.div
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          className="overflow-hidden rounded-2xl border border-border bg-card shadow-soft"
        >
          <div className="divide-y divide-border/60">
            {recent.map((r) => (
              <div key={r.id} className="flex items-center gap-3 px-4 py-3.5 transition hover:bg-muted/40">
                <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-primary/10">
                  <FileText className="h-4 w-4 text-primary" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13px] font-semibold">{r.name}</div>
                  <div className="text-xs text-muted-foreground">
                    {r.date} · {r.reportType} · {r.snapshotId} · by {r.generatedBy}
                  </div>
                </div>
                <Badge variant="success">{r.status}</Badge>
                <button
                  onClick={() => downloadReportJson(r)}
                  className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-border px-2.5 py-1.5 text-sm font-semibold text-muted-foreground transition hover:border-primary/40 hover:text-foreground"
                >
                  <Download className="h-3.5 w-3.5" /> Download JSON
                </button>
              </div>
            ))}
          </div>
        </motion.div>
      )}

      <div className="mt-6 flex items-start gap-2.5 rounded-2xl border border-border bg-card p-4 shadow-soft">
        <BarChart3 className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
        <p className="text-[12px] leading-relaxed text-muted-foreground">
          <span className="font-semibold text-foreground">Snapshot-backed reporting.</span> Each
          generated report persists an organization-scoped posture snapshot in PostgreSQL alongside
          its assessment summary. CSV exports stream live findings for the active organization.
        </p>
      </div>
    </div>
  );
}
