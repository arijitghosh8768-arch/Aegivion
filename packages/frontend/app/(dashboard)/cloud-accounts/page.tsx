"use client";

import { useState } from "react";
import { motion } from "framer-motion";
import { Plus, RefreshCw, ArrowRight, CheckCircle2, Loader2, Copy, Check, Unplug, AlertTriangle } from "lucide-react";
import { PageHeader } from "@/components/shared/page-header";
import { ProviderMark } from "@/components/shared/provider-mark";
import { StatusPill } from "@/components/shared/severity";
import { ScoreRing } from "@/components/shared/score-ring";
import { CountUp } from "@/components/shared/count-up";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import type { CloudAccount, ProviderId } from "@/lib/types";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { fetchApi } from "@/lib/api-client";
import { invalidateAllCloudQueries } from "@/lib/query-invalidation";
import { useAppStore } from "@/lib/store";
import { isAdminRole } from "@/lib/nav-permissions";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

const STATUS_UI: Record<CloudAccount["status"], string> = {
  connected: "Connected",
  degraded: "Degraded",
  error: "Scan error",
};

const PROVIDER_META: Record<
  string,
  { name: string; short: string; color: string; soft: string }
> = {
  aws: { name: "Amazon Web Services", short: "AWS", color: "#FF9900", soft: "rgba(255,153,0,0.14)" },
  azure: { name: "Microsoft Azure", short: "Azure", color: "#0078D4", soft: "rgba(0,120,212,0.14)" },
  gcp: { name: "Google Cloud", short: "GCP", color: "#4285F4", soft: "rgba(66,133,244,0.14)" },
};

export default function CloudAccountsPage() {
  const [connectOpen, setConnectOpen] = useState(false);
  const [connectStep, setConnectStep] = useState(0);
  const [scanning, setScanning] = useState<string | null>(null);

  const [selectedProvider, setSelectedProvider] = useState<ProviderId>("aws");
  const [awsAuthMode, setAwsAuthMode] = useState<"role" | "keys">("role");
  const [roleArn, setRoleArn] = useState("");
  const [accessKey, setAccessKey] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [connectError, setConnectError] = useState<string | null>(null);
  const [scanFeedback, setScanFeedback] = useState<{ type: "success" | "error"; message: string } | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [disconnectTarget, setDisconnectTarget] = useState<CloudAccountCard | null>(null);
  const [disconnectError, setDisconnectError] = useState<string | null>(null);

  const user = useAppStore((s) => s.user);
  const isAdmin = isAdminRole(user?.role || "");
  const queryClient = useQueryClient();

  const handleCopy = (text: string, field: string) => {
    if (!text) return;
    navigator.clipboard?.writeText(text);
    setCopiedField(field);
    setTimeout(() => setCopiedField((curr) => (curr === field ? null : curr)), 2000);
  };

  const rotateExternalIdMutation = useMutation({
    mutationFn: () =>
      fetchApi<{ success: boolean; external_id: string }>("/v1/cloud-accounts/aws/setup/rotate", {
        method: "POST",
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["aws_setup_context"] });
      setConnectError(null);
    },
    onError: (error: Error) => {
      setConnectError(error.message || "Failed to rotate External ID.");
    },
  });

  const {
    data: awsSetupData,
    isLoading: awsSetupLoading,
    error: awsSetupError,
  } = useQuery<{
    success: boolean;
    external_id: string;
    organization_id: string;
    aws_credentials_configured: boolean;
    backend_caller_arn?: string | null;
    backend_account_id?: string | null;
    backend_identity_error?: string | null;
  }>({
    queryKey: ["aws_setup_context"],
    queryFn: () => fetchApi("/v1/cloud-accounts/aws/setup"),
    enabled: connectOpen && selectedProvider === "aws",
    staleTime: 60_000,
    retry: 1,
  });

  const externalId = awsSetupData?.external_id || "";

  interface RawCloudAccount {
    id?: string;
    name?: string;
    account_name?: string;
    provider?: string;
    account_id?: string;
    provider_account_id?: string;
    connection_status?: string;
    status?: string;
    default_region?: string;
    last_synced_at?: string;
    last_sync_at?: string;
    last_scan?: string;
    last_scan_at?: string;
    last_success_at?: string;
    last_error?: string | null;
    [key: string]: unknown;
  }

  interface RawAsset {
    id?: string;
    account_id?: string;
    resource_id?: string;
    [key: string]: unknown;
  }

  interface RawFinding {
    id?: string;
    cloud_account_id?: string;
    resource_id?: string;
    severity?: string;
    status?: string;
    [key: string]: unknown;
  }

  interface CloudAccountsResponse {
    success?: boolean;
    data?: RawCloudAccount[];
    accounts?: RawCloudAccount[];
  }

  const { data: accountsData, isLoading, isError: accountsError } = useQuery<CloudAccountsResponse>({
    queryKey: ["cloud_accounts"],
    queryFn: () => fetchApi("/v1/cloud-accounts"),
  });

  const { data: assetsData } = useQuery<{ assets: RawAsset[] }>({
    queryKey: ["assets"],
    queryFn: () => fetchApi("/v1/assets"),
  });

  const { data: findingsData } = useQuery<{ findings: RawFinding[] }>({
    queryKey: ["findings"],
    queryFn: () => fetchApi("/v1/findings"),
  });

  const rawAccountsList: RawCloudAccount[] = Array.isArray(accountsData?.data)
    ? accountsData.data
    : Array.isArray(accountsData?.accounts)
      ? accountsData.accounts
      : [];

  const allAssets = assetsData?.assets || [];
  const allFindings = findingsData?.findings || [];

  type CloudAccountCard = CloudAccount & {
    lastSuccess: string;
    lastError?: string | null;
  };

  const mappedAccounts: CloudAccountCard[] = rawAccountsList.map((acc) => {
    const accAssets = allAssets.filter(
      (a) => Boolean(a.account_id) && String(a.account_id) === String(acc.id)
    );
    const accAssetResourceIds = new Set(
      accAssets.map((a) => String(a.resource_id || "")).filter(Boolean)
    );
    const accFindings = allFindings.filter(
      (f) =>
        (f.cloud_account_id && String(f.cloud_account_id) === String(acc.id)) ||
        (!f.cloud_account_id && f.resource_id && accAssetResourceIds.has(String(f.resource_id)))
    );
    const critCount = accFindings.filter(
      (f) => String(f.severity || "").toLowerCase() === "critical" && String(f.status || "").toLowerCase() === "open"
    ).length;

    const rawStatus = String(acc.connection_status || acc.status || "connected").toLowerCase();
    const mappedStatus: CloudAccount["status"] =
      rawStatus === "failed" || rawStatus === "error"
        ? "error"
        : rawStatus === "degraded"
        ? "degraded"
        : "connected";

    const displayAccountId =
      acc.account_id && acc.account_id !== "None"
        ? String(acc.account_id)
        : acc.provider_account_id && acc.provider_account_id !== "None"
        ? String(acc.provider_account_id)
        : "Pending";

    return {
      id: acc.id || "unknown",
      provider: (acc.provider as ProviderId) || "aws",
      name: acc.account_name || acc.name || "Unknown",
      accountId: displayAccountId,
      status: mappedStatus,
      regions: acc.default_region ? 1 : 0,
      lastScan: acc.last_sync_at || "",
      lastSuccess: acc.last_success_at || "",
      lastError: acc.last_error || null,
      resources: accAssets.length,
      findings: accFindings.length,
      critical: critCount,
      healthScore: mappedStatus === "error" ? 0 : Math.max(0, 100 - critCount * 10 - (accFindings.length - critCount) * 2),
      coverage: ["EC2", "S3", "IAM", "VPC", "RDS"],
      plan: "Pro",
    };
  });

  // Deduplicate cards sharing the same (provider, external accountId) while keeping distinct unlinked/pending entries
  const accounts: CloudAccountCard[] = (() => {
    const dedupedByKey = new Map<string, CloudAccountCard>();
    const unlinked: CloudAccountCard[] = [];
    const isBetterCard = (candidate: CloudAccountCard, existing: CloudAccountCard) => {
      if (candidate.resources !== existing.resources) return candidate.resources > existing.resources;
      if (Boolean(candidate.lastSuccess) !== Boolean(existing.lastSuccess)) return Boolean(candidate.lastSuccess);
      return (candidate.lastScan || "") > (existing.lastScan || "");
    };

    for (const card of mappedAccounts) {
      const extId = (card.accountId || "").trim();
      if (!extId || extId === "Pending" || extId.toLowerCase().startsWith("pending-")) {
        unlinked.push(card);
        continue;
      }
      const key = `${String(card.provider).toLowerCase()}:${extId}`;
      const existing = dedupedByKey.get(key);
      if (!existing || isBetterCard(card, existing)) {
        dedupedByKey.set(key, card);
      }
    }
    return [...dedupedByKey.values(), ...unlinked];
  })();

  const total = accounts.length;
  const connected = accounts.filter((a) => a.status === "connected").length;
  const critical = accounts.reduce((s, a) => s + a.critical, 0);
  const avgHealth = total > 0 ? Math.round(accounts.reduce((s, a) => s + a.healthScore, 0) / total) : 0;

  interface ConnectAccountResponse {
    status?: string;
    message?: string;
    detail?: string;
    last_error_code?: string;
    last_error?: string;
    provider_account_id?: string;
    assets_discovered?: number;
    [key: string]: unknown;
  }

  const connectMutation = useMutation({
    mutationFn: async (): Promise<ConnectAccountResponse> => {
      const payload: Record<string, unknown> = {
        name: `My ${selectedProvider.toUpperCase()}`,
        provider: selectedProvider,
        default_region: selectedProvider === "aws" ? "us-east-1" : selectedProvider === "azure" ? "eastus" : "us-central1",
      };

      if (selectedProvider === "aws") {
        if (awsAuthMode === "role") {
          payload.role_arn = roleArn;
          payload.external_id = externalId;
        } else {
          payload.aws_access_key = accessKey;
          payload.aws_secret_key = secretKey;
        }
      }

      return fetchApi<ConnectAccountResponse>("/v1/cloud-accounts", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    },
    onMutate: () => {
      setConnectError(null);
      setScanFeedback(null);
    },
    onSuccess: (res: ConnectAccountResponse) => {
      invalidateAllCloudQueries(queryClient);
      queryClient.invalidateQueries({ queryKey: ["aws_setup_context"] });
      if (res?.status === "FAILED") {
        const isStsFailure = [
          "ASSUME_ROLE_ACCESS_DENIED",
          "TRUST_POLICY_MISMATCH",
          "EXTERNAL_ID_MISMATCH",
          "INVALID_ROLE_ARN",
          "INVALID_CREDENTIALS",
          "STS_ERROR",
        ].includes(String(res?.last_error_code || ""));
        setConnectError(
          isStsFailure
            ? (res?.last_error || "AWS STS verification failed.")
            : `Account verified, but AWS discovery failed: ${res?.last_error || "Unknown discovery error."}`
        );
        return;
      }
      setScanFeedback({
        type: "success",
        message: `Connected ${res?.provider_account_id || "cloud account"} — discovered ${res?.assets_discovered ?? 0} resources.`,
      });
      setConnectOpen(false);
      setConnectStep(0);
      setAccessKey("");
      setSecretKey("");
      setRoleArn("");
      setConnectError(null);
    },
    onError: (error: Error) => {
      setConnectError(error.message || "Failed to verify and connect cloud account.");
    }
  });

  const scanMutation = useMutation({
    mutationFn: (id: string) =>
      fetchApi<{ success: boolean; assets_discovered?: number; status?: string }>(`/v1/cloud-accounts/${id}/sync`, {
        method: "POST",
      }),
    onMutate: () => {
      setScanFeedback(null);
    },
    onSuccess: (res) => {
      invalidateAllCloudQueries(queryClient);
      setScanFeedback({
        type: "success",
        message: `AWS discovery completed — ${res?.assets_discovered ?? 0} resources synced.`,
      });
    },
    onError: (error: Error) => {
      queryClient.invalidateQueries({ queryKey: ["cloud_accounts"] });
      setScanFeedback({
        type: "error",
        message: `AWS scan failed: ${error.message || "Unable to complete discovery."}`,
      });
    },
    onSettled: () => {
      setScanning(null);
    },
  });

  const disconnectMutation = useMutation({
    mutationFn: (id: string) =>
      fetchApi<{ success: boolean; message?: string }>(`/v1/cloud-accounts/${id}`, {
        method: "DELETE",
      }),
    onMutate: () => {
      setDisconnectError(null);
      setScanFeedback(null);
    },
    onSuccess: (res) => {
      invalidateAllCloudQueries(queryClient);
      queryClient.invalidateQueries({ queryKey: ["aws_setup_context"] });
      const closedName = disconnectTarget?.name || "Cloud account";
      setDisconnectTarget(null);
      setScanFeedback({
        type: "success",
        message:
          res?.message ||
          `${closedName} disconnected from Aegivion. Your AWS account and resources remain untouched.`,
      });
    },
    onError: (error: Error) => {
      const msg = error.message || "Failed to disconnect cloud account.";
      setDisconnectError(msg);
      setScanFeedback({ type: "error", message: `Disconnect failed: ${msg}` });
    },
  });

  const runScan = (id: string) => {
    if (scanning !== null) return;
    setScanning(id);
    scanMutation.mutate(id);
  };

  return (
    <div>
      <PageHeader
        title="Cloud Accounts"
        description="Connect and monitor your AWS, Azure and Google Cloud environments."
      >
        <Button variant="gradient" onClick={() => setConnectOpen(true)}>
          <Plus className="h-4 w-4" /> Connect account
        </Button>
      </PageHeader>

      {scanFeedback && (
        <div
          role="status"
          className={cn(
            "mb-4 flex items-center justify-between rounded-xl border px-4 py-3 text-xs font-medium",
            scanFeedback.type === "success"
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
              : "border-destructive/40 bg-destructive/10 text-destructive"
          )}
        >
          <span>{scanFeedback.message}</span>
          <button
            type="button"
            onClick={() => setScanFeedback(null)}
            className="ml-4 text-[11px] underline opacity-80 hover:opacity-100"
          >
            Dismiss
          </button>
        </div>
      )}

      {accountsError && (
        <div className="mb-4 rounded-xl border border-destructive/40 bg-destructive/10 px-4 py-3 text-xs text-destructive">
          Failed to load cloud accounts from backend.
        </div>
      )}

      {/* summary strip */}
      <div className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[
          { label: "Total accounts", value: total },
          { label: "Connected", value: connected, tint: "text-success" },
          { label: "Critical findings", value: critical, tint: "text-destructive" },
          { label: "Avg health", value: avgHealth, suffix: "%", tint: "text-primary" },
        ].map((s, i) => (
          <motion.div
            key={s.label}
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: i * 0.05 }}
            className="rounded-2xl border border-border bg-card p-4 shadow-soft"
          >
            <div className="text-xs font-medium text-muted-foreground">{s.label}</div>
            <div className={cn("mt-1 text-2xl font-bold tracking-tight tabular-nums", s.tint)}>
              <CountUp value={s.value} suffix={s.suffix} />
            </div>
          </motion.div>
        ))}
      </div>

      {/* account cards */}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {accounts.map((a, i) => {
          return (
            <motion.div
              key={a.id}
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: i * 0.04 }}
              className="card-hover rounded-2xl border border-border bg-card p-5 shadow-soft"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-3">
                  <ProviderMark provider={a.provider} size={40} />
                  <div>
                    <div className="text-[14px] font-semibold leading-tight">{a.name}</div>
                    <div className="text-xs text-muted-foreground">Account {a.accountId}</div>
                  </div>
                </div>
                <StatusPill status={STATUS_UI[a.status]} />
              </div>

              <div className="mt-4 flex items-center gap-4">
                <ScoreRing value={a.healthScore} size={72} stroke={7} label="health" sublabel="" />
                <div className="grid flex-1 grid-cols-2 gap-x-4 gap-y-2">
                  <Stat label="Resources" value={a.resources.toLocaleString()} />
                  <Stat label="Findings" value={String(a.findings)} accent={a.findings > 0} />
                  <Stat label="Regions" value={String(a.regions)} />
                  <Stat label="Critical" value={String(a.critical)} accent={a.critical > 0} />
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-1.5">
                {a.coverage.slice(0, 5).map((c) => (
                  <Badge key={c} variant="soft">
                    {c}
                  </Badge>
                ))}
                {a.coverage.length > 5 && <Badge variant="soft">+{a.coverage.length - 5}</Badge>}
              </div>

              {a.lastError && (
                <div className="mt-3 rounded-lg border border-destructive/30 bg-destructive/10 px-2.5 py-1.5 text-[11px] text-destructive">
                  {a.lastError}
                </div>
              )}

              <div className="mt-4 flex items-center justify-between border-t border-border/70 pt-3">
                <div className="flex flex-col text-[11px] text-muted-foreground">
                  <span>
                    Last success · <span className="font-medium text-foreground">{formatScan(a.lastSuccess)}</span>
                  </span>
                  <span>
                    Last attempt · <span className="font-medium text-foreground">{formatScan(a.lastScan)}</span>
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => runScan(a.id)}
                    disabled={scanning !== null || disconnectMutation.isPending}
                    className="flex cursor-pointer items-center gap-1.5 rounded-lg px-2 py-1 text-xs font-semibold text-primary transition hover:bg-primary/10 disabled:opacity-60"
                  >
                    <RefreshCw className={cn("h-3 w-3", scanning === a.id && "animate-spin")} />
                    {scanning === a.id ? "Scanning…" : "Scan now"}
                  </button>
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => {
                        setDisconnectError(null);
                        setDisconnectTarget(a);
                      }}
                      disabled={scanning !== null || disconnectMutation.isPending}
                      className="flex cursor-pointer items-center gap-1 rounded-lg px-2 py-1 text-xs font-semibold text-destructive transition hover:bg-destructive/10 disabled:opacity-60"
                      aria-label={`Disconnect ${a.name}`}
                    >
                      <Unplug className="h-3 w-3" />
                      Disconnect
                    </button>
                  )}
                </div>
              </div>
            </motion.div>
          );
        })}
      </div>

      {/* connect dialog */}
      <Dialog open={connectOpen} onOpenChange={(o) => !connectMutation.isPending && setConnectOpen(o)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Connect a cloud account</DialogTitle>
            <DialogDescription>
              Choose a provider, then grant Aegivion read-only access with a single CloudFormation / Bicep / Deployment
              template.
            </DialogDescription>
          </DialogHeader>

          {connectStep === 0 && (
            <div className="grid gap-3 py-2">
              {(Object.keys(PROVIDER_META) as ProviderId[]).map((p) => (
                <button
                  key={p}
                  onClick={() => { setSelectedProvider(p); setConnectStep(1); }}
                  className="group flex cursor-pointer items-center gap-3 rounded-2xl border border-border bg-muted/30 p-4 text-left transition hover:border-primary/40 hover:bg-primary/5"
                >
                  <ProviderMark provider={p} size={40} />
                  <div className="flex-1">
                    <div className="text-[14px] font-semibold">{PROVIDER_META[p].name}</div>
                    <div className="text-sm text-muted-foreground">
                      {p === "aws" ? "CloudFormation stack · 5 min" : p === "azure" ? "Bicep deployment · 5 min" : "Deployment Manager · 5 min"}
                    </div>
                  </div>
                  <ArrowRight className="h-4 w-4 text-muted-foreground transition group-hover:translate-x-0.5 group-hover:text-primary" />
                </button>
              ))}
            </div>
          )}

          {connectStep === 1 && (
            <div className="space-y-4 py-2">
              {selectedProvider === "aws" ? (
                <div className="grid gap-4">
                  {/* Auth mode toggle */}
                  <div className="flex rounded-xl bg-muted p-1">
                    <button
                      type="button"
                      onClick={() => setAwsAuthMode("role")}
                      className={cn(
                        "flex-1 rounded-lg py-1.5 text-xs font-medium transition",
                        awsAuthMode === "role"
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground"
                      )}
                    >
                      IAM Role (Enterprise Recommended)
                    </button>
                    <button
                      type="button"
                      onClick={() => setAwsAuthMode("keys")}
                      className={cn(
                        "flex-1 rounded-lg py-1.5 text-xs font-medium transition",
                        awsAuthMode === "keys"
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground"
                      )}
                    >
                      Access Keys
                    </button>
                  </div>

                  {awsAuthMode === "role" ? (
                    <div className="grid gap-3">
                      <div className="grid gap-1.5">
                        <Label htmlFor="roleArn">Cross-Account Role ARN</Label>
                        <Input
                          id="roleArn"
                          value={roleArn}
                          onChange={(e) => setRoleArn(e.target.value)}
                          placeholder="arn:aws:iam::123456789012:role/AegivionCloudScanner"
                        />
                        <p className="text-[11px] text-muted-foreground">
                          Create an IAM role in your AWS account trusting Aegivion with SecurityAudit policy.
                        </p>
                      </div>

                      <div className="grid gap-1.5">
                        <div className="flex items-center justify-between">
                          <Label htmlFor="externalId">External ID (Anti-Confused-Deputy)</Label>
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="h-6 px-2 text-[11px]"
                            onClick={() => rotateExternalIdMutation.mutate()}
                            disabled={awsSetupLoading || rotateExternalIdMutation.isPending}
                            title="Rotate External ID (requires updating your AWS trust policy)"
                          >
                            <RefreshCw className={cn("mr-1 h-3 w-3", rotateExternalIdMutation.isPending && "animate-spin")} />
                            Rotate
                          </Button>
                        </div>
                        <div className="flex items-center gap-2">
                          <Input
                            id="externalId"
                            value={awsSetupLoading ? "Loading persistent External ID..." : externalId}
                            readOnly
                            className="bg-muted font-mono text-xs"
                          />
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => handleCopy(externalId, "externalId")}
                            disabled={!externalId || awsSetupLoading}
                            aria-label="Copy External ID"
                          >
                            {copiedField === "externalId" ? (
                              <Check className="h-3.5 w-3.5 text-emerald-500" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </Button>
                        </div>
                        <p className="text-[11px] text-muted-foreground">
                          Your AWS IAM role trust policy <Code className="text-[10px]">sts:ExternalId</Code> condition must contain this exact External ID.
                        </p>
                        {awsSetupError && (
                          <p className="text-[11px] text-destructive">
                            Unable to load External ID from backend: {(awsSetupError as Error).message}
                          </p>
                        )}
                        {awsSetupData && awsSetupData.aws_credentials_configured && awsSetupData.backend_caller_arn && (
                          <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                            <span>
                              Trusted Principal ARN: <Code className="text-[10px]">{awsSetupData.backend_caller_arn}</Code>
                            </span>
                            <button
                              type="button"
                              onClick={() => handleCopy(awsSetupData.backend_caller_arn || "", "callerArn")}
                              className="inline-flex items-center text-muted-foreground hover:text-foreground"
                              aria-label="Copy Principal ARN"
                            >
                              {copiedField === "callerArn" ? (
                                <Check className="h-3 w-3 text-emerald-500" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                          </div>
                        )}
                        {awsSetupData && !awsSetupData.aws_credentials_configured && (
                          <p className="text-[11px] text-amber-600 dark:text-amber-400">
                            Server AWS credentials are not configured on the backend. Cross-account AssumeRole requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY on the server, or use Access Keys mode.
                          </p>
                        )}
                      </div>
                    </div>
                  ) : (
                    <div className="grid gap-3">
                      <div className="grid gap-1.5">
                        <Label htmlFor="accessKey">AWS Access Key ID</Label>
                        <Input
                          id="accessKey"
                          value={accessKey}
                          onChange={(e) => setAccessKey(e.target.value)}
                          placeholder="AKIA..."
                        />
                      </div>
                      <div className="grid gap-1.5">
                        <Label htmlFor="secretKey">AWS Secret Access Key</Label>
                        <Input
                          id="secretKey"
                          type="password"
                          value={secretKey}
                          onChange={(e) => setSecretKey(e.target.value)}
                          placeholder="••••••••••••••••••••••••"
                        />
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="space-y-4">
                  <StepRow n={1} title="Launch the template" done>
                    Run the Aegivion read-only role template in your provider console.
                  </StepRow>
                  <StepRow n={2} title="Paste the external ID" active>
                    Copy the external ID <Code className="mx-1">{externalId || "..."}</Code> into the template parameter to
                    prevent confused-deputy attacks.
                  </StepRow>
                  <StepRow n={3} title="Verify connection" />
                  <div className="rounded-xl bg-muted/50 p-3 text-sm leading-relaxed text-muted-foreground">
                    Aegivion will discover resources within ~2 minutes. No write permissions are granted — remediation
                    flows use your existing CI/CD identity.
                  </div>
                </div>
              )}
            </div>
          )}

          {connectError && (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {connectError}
            </div>
          )}

          <DialogFooter>
            {connectStep === 1 && (
              <Button variant="ghost" onClick={() => setConnectStep(0)} disabled={connectMutation.isPending}>
                Back
              </Button>
            )}
            {connectStep === 1 && (
              <Button
                variant="gradient"
                onClick={() => connectMutation.mutate()}
                disabled={
                  connectMutation.isPending ||
                  (selectedProvider === "aws" && awsAuthMode === "role" && (awsSetupLoading || !externalId))
                }
              >
                {connectMutation.isPending ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" /> Verifying…
                  </>
                ) : (
                  "Connect"
                )}
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* disconnect confirmation dialog */}
      <Dialog
        open={disconnectTarget !== null}
        onOpenChange={(open) => {
          if (!open && !disconnectMutation.isPending) {
            setDisconnectTarget(null);
            setDisconnectError(null);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-destructive">
              <AlertTriangle className="h-5 w-5" />
              Disconnect {disconnectTarget?.name}?
            </DialogTitle>
            <DialogDescription>
              This removes the <span className="font-medium text-foreground">{disconnectTarget?.provider?.toUpperCase()}</span>{" "}
              connection (<Code>{disconnectTarget?.accountId}</Code>) and stored credentials from Aegivion.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-2 rounded-xl border border-border bg-muted/40 p-3.5 text-xs leading-relaxed text-muted-foreground">
            <p className="font-medium text-foreground">What happens when you disconnect:</p>
            <ul className="list-disc space-y-1 pl-4">
              <li>Aegivion removes this account connection and clears stored Role ARN / External ID / key credentials.</li>
              <li>
                <span className="font-medium text-foreground">Nothing is deleted or modified in AWS</span> — your IAM
                users, IAM roles, policies, and cloud resources remain untouched.
              </li>
              <li>Historical discovered assets, findings, scan jobs, and compliance reports are preserved.</li>
            </ul>
          </div>

          {disconnectError && (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {disconnectError}
            </div>
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={disconnectMutation.isPending}
              onClick={() => {
                setDisconnectTarget(null);
                setDisconnectError(null);
              }}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={disconnectMutation.isPending || !disconnectTarget}
              onClick={() => disconnectTarget && disconnectMutation.mutate(disconnectTarget.id)}
            >
              {disconnectMutation.isPending ? (
                <>
                  <Loader2 className="mr-1.5 h-4 w-4 animate-spin" /> Disconnecting…
                </>
              ) : (
                "Disconnect account"
              )}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function Stat({ label, value, accent }: { label: string; value: string; accent?: boolean }) {
  return (
    <div>
      <div className={cn("text-[15px] font-bold tabular-nums", accent && "text-destructive")}>{value}</div>
      <div className="text-[10px] text-muted-foreground">{label}</div>
    </div>
  );
} function StepRow({
  n,
  title,
  active,
  done,
  children,
}: {
  n: number;
  title: string;
  active?: boolean;
  done?: boolean;
  children?: React.ReactNode;
}) {
  return (
    <div className="flex items-start gap-3">
      <span
        className={cn(
          "flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-bold",
          done ? "bg-success/15 text-success" : active ? "bg-primary/15 text-primary" : "bg-muted text-muted-foreground"
        )}
      >
        {done ? <CheckCircle2 className="h-3.5 w-3.5" /> : n}
      </span>
      <div>
        <div className="text-[13px] font-semibold">{title}</div>
        {children && <div className="mt-0.5 text-sm leading-relaxed text-muted-foreground">{children}</div>}
      </div>
    </div>
  );
}

function Code({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <code className={cn("code-block rounded-md bg-foreground/[0.06] px-1.5 py-0.5 text-xs text-primary", className)}>
      {children}
    </code>
  );
}

function formatScan(iso: string) {
  if (!iso) return "Never";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "Never";
  const mins = Math.round((Date.now() - d.getTime()) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  return d.toLocaleString("en-US", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}
