export type BackendReportType = "EXECUTIVE" | "TECHNICAL" | "COMPLIANCE";

export interface ReportTemplate {
  id: string;
  reportType: BackendReportType;
  name: string;
  description: string;
  audience: string;
  cadence: string;
  icon: "shield" | "chart" | "scale" | "radar";
  sections: string[];
  accent: string;
}

export const REPORT_TEMPLATES: ReportTemplate[] = [
  {
    id: "rt-1",
    reportType: "EXECUTIVE",
    name: "Executive Security Summary",
    description: "Board-ready posture summary derived from live findings, assets, and compliance controls.",
    audience: "CISO · Board",
    cadence: "On-demand",
    icon: "shield",
    sections: ["Posture metrics", "Critical findings summary", "Open incidents", "Compliance highlights", "Top recommendations"],
    accent: "#6d5df6",
  },
  {
    id: "rt-2",
    reportType: "TECHNICAL",
    name: "Security Posture Report",
    description: "Technical breakdown of cloud assets, exposures, findings, and remediation status.",
    audience: "Security Team",
    cadence: "On-demand",
    icon: "chart",
    sections: ["Asset inventory", "Findings by severity", "Remediation status", "Exposure summary"],
    accent: "#4f7cf7",
  },
  {
    id: "rt-3",
    reportType: "COMPLIANCE",
    name: "Compliance Report",
    description: "Framework control pass, fail, and not-assessed summary from assessed cloud checks.",
    audience: "Auditors · Compliance",
    cadence: "On-demand",
    icon: "scale",
    sections: ["Assessed control counts", "Pass / Fail / Not Assessed breakdown", "Control limitations"],
    accent: "#c35df5",
  },
  {
    id: "rt-4",
    reportType: "TECHNICAL",
    name: "Posture & Incident Brief",
    description: "Configuration-derived posture and incident summary (automated assessment only; external threat intelligence feeds are not connected).",
    audience: "SOC · Security Ops",
    cadence: "Daily",
    icon: "radar",
    sections: ["Open & investigating incidents", "Severity distribution", "Assessment limitations"],
    accent: "#f59e0b",
  },
];

export const REPORT_HISTORY = [
  { id: "rh-1", name: "Executive Security Summary", date: "2026-08-01", format: "PDF", size: "2.4 MB", status: "ready", generatedBy: "AI Copilot" },
  { id: "rh-2", name: "Threat Intelligence Brief", date: "2026-08-03", format: "PDF", size: "1.1 MB", status: "ready", generatedBy: "AI Copilot" },
  { id: "rh-3", name: "Security Posture Report", date: "2026-07-28", format: "CSV", size: "860 KB", status: "ready", generatedBy: "Scheduled" },
  { id: "rh-4", name: "Compliance Report", date: "2026-07-01", format: "PDF", size: "4.7 MB", status: "ready", generatedBy: "Scheduled" },
];

// CSV rows generated from live module data
export const POSTURE_CSV_ROWS = [
  ["Provider", "Account", "Assets", "Findings", "Critical", "Health"],
  ["AWS", "prod-9823", "2841", "47", "3", "84"],
  ["AWS", "dev-1140", "862", "23", "0", "91"],
  ["AWS", "legacy-7755", "341", "38", "2", "61"],
  ["Azure", "prod-72b9", "1218", "29", "1", "86"],
  ["Azure", "shared-3c81", "204", "11", "0", "93"],
  ["GCP", "data-analytics", "774", "19", "1", "88"],
  ["GCP", "sandbox-4452", "96", "31", "2", "47"],
];
