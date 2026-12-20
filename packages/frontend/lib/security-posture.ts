export type PostureState = "loading" | "unavailable" | "unconfigured" | "assessed";

export interface SecurityPostureResult {
  state: PostureState;
  score: number | null;
  label: string;
  detail: string;
  tone: "muted" | "warning" | "success" | "primary" | "destructive";
  openFindingsCount: number;
  assessedAccounts: number;
  totalAccounts: number;
  coveragePercent: number;
}

export interface PostureInput {
  isLoading: boolean;
  hasError: boolean;
  accounts: Array<{
    id?: string;
    last_success_at?: string | null;
    last_sync_at?: string | null;
  }>;
  assets: Array<{
    account_id?: string | null;
  }>;
  findings: Array<{
    severity?: string | null;
    status?: string | null;
  }>;
}

const CLOSED_STATUSES = new Set([
  "resolved",
  "suppressed",
  "false_positive",
  "accepted_risk",
]);

const SEVERITY_PENALTY: Record<string, number> = {
  critical: 20,
  high: 12,
  medium: 5,
  low: 2,
};

export function computeSecurityPosture(input: PostureInput): SecurityPostureResult {
  const accounts = Array.isArray(input.accounts) ? input.accounts : [];
  const assets = Array.isArray(input.assets) ? input.assets : [];
  const findings = Array.isArray(input.findings) ? input.findings : [];

  if (input.isLoading) {
    return {
      state: "loading",
      score: null,
      label: "Checking",
      detail: "Loading posture data",
      tone: "muted",
      openFindingsCount: 0,
      assessedAccounts: 0,
      totalAccounts: accounts.length,
      coveragePercent: 0,
    };
  }

  if (input.hasError) {
    return {
      state: "unavailable",
      score: null,
      label: "Unavailable",
      detail: "Unable to load posture",
      tone: "warning",
      openFindingsCount: 0,
      assessedAccounts: 0,
      totalAccounts: accounts.length,
      coveragePercent: 0,
    };
  }

  const totalAccounts = accounts.length;
  if (totalAccounts === 0) {
    return {
      state: "unconfigured",
      score: null,
      label: "Unconfigured",
      detail: "Connect a cloud account",
      tone: "muted",
      openFindingsCount: 0,
      assessedAccounts: 0,
      totalAccounts: 0,
      coveragePercent: 0,
    };
  }

  const assetAccountIds = new Set(
    assets.map((a) => (a.account_id ? String(a.account_id) : "")).filter(Boolean)
  );

  const assessedAccounts = accounts.filter((acc) => {
    const hasSuccessfulSync = Boolean(acc.last_success_at);
    const hasAssets = Boolean(acc.id && assetAccountIds.has(String(acc.id)));
    return hasSuccessfulSync || hasAssets;
  }).length;

  const hasAnyAssessmentEvidence =
    assessedAccounts > 0 || assets.length > 0 || findings.length > 0;

  if (!hasAnyAssessmentEvidence) {
    return {
      state: "unconfigured",
      score: null,
      label: "Not Assessed",
      detail: "Run initial cloud scan",
      tone: "muted",
      openFindingsCount: 0,
      assessedAccounts: 0,
      totalAccounts,
      coveragePercent: 0,
    };
  }

  const openFindings = findings.filter((f) => {
    const status = String(f.status || "open").toLowerCase();
    return !CLOSED_STATUSES.has(status);
  });

  const severityPenalty = openFindings.reduce((total, f) => {
    const sev = String(f.severity || "low").toLowerCase();
    return total + (SEVERITY_PENALTY[sev] ?? 0);
  }, 0);

  const coverageRatio = totalAccounts > 0 ? Math.min(1, assessedAccounts / totalAccounts) : 1;
  const coveragePercent = Math.round(coverageRatio * 100);
  const baseScore = Math.max(0, 100 - severityPenalty);
  const score = Math.round(baseScore * coverageRatio);

  let label = "Critical";
  let tone: SecurityPostureResult["tone"] = "destructive";
  if (score >= 90) {
    label = "Healthy";
    tone = "success";
  } else if (score >= 75) {
    label = "Moderate";
    tone = "primary";
  } else if (score >= 50) {
    label = "At Risk";
    tone = "warning";
  }

  const detail = `${openFindings.length} open · ${assessedAccounts}/${totalAccounts} synced`;

  return {
    state: "assessed",
    score,
    label,
    detail,
    tone,
    openFindingsCount: openFindings.length,
    assessedAccounts,
    totalAccounts,
    coveragePercent,
  };
}
