"use client";

import * as React from "react";

import {
  ActivityIcon,
  AlertTriangleIcon,
  ClockIcon,
  GaugeIcon,
  ListChecksIcon,
  PauseIcon,
  PlayIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  SquareIcon,
  WorkflowIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import type {
  CampaignState,
  ExecutionCampaign,
  ExecutionEventRow,
  ExecutionLimits,
  ExecutionMode,
  ExecutionStatusPayload,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const LIVE_STATES: CampaignState[] = ["created", "ready", "running", "waiting_approval", "stopping"];

const TERMINAL_STATES: CampaignState[] = ["completed", "cancelled", "failed", "budget_exhausted"];

const LIMIT_FIELDS: { key: keyof ExecutionLimits; label: string }[] = [
  { key: "max_operations", label: "Max operations" },
  { key: "max_operations_per_version", label: "Max operations per strategy version" },
  { key: "max_parallel", label: "Max parallel operations" },
  { key: "max_depth", label: "Max depth" },
  { key: "max_duration_minutes", label: "Max duration (minutes)" },
  { key: "operation_timeout_seconds", label: "Per-operation timeout (seconds)" },
  { key: "max_retries", label: "Max retries" },
  { key: "max_consecutive_failures", label: "Max consecutive failures" },
  { key: "max_repeated_operations", label: "Max repeated operations" },
  { key: "max_budget", label: "Total budget" },
];

function errorText(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  return err instanceof Error ? err.message : t("Unknown error");
}

function fmtTime(value?: string): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() < 2) return "—";
  return d.toLocaleString();
}

function fmtElapsed(seconds?: number): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "—";
  const s = Math.floor(seconds);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

function stateLabel(state: CampaignState | string): string {
  switch (state) {
    case "created":
      return t("Created");
    case "ready":
      return t("Ready");
    case "running":
      return t("Running");
    case "waiting_approval":
      return t("Waiting approval");
    case "paused":
      return t("Paused");
    case "stopping":
      return t("Stopping");
    case "completed":
      return t("Completed");
    case "cancelled":
      return t("Cancelled");
    case "failed":
      return t("Failed");
    case "budget_exhausted":
      return t("Budget exhausted");
    default:
      return state || "—";
  }
}

function stateTone(state: CampaignState | string): string {
  switch (state) {
    case "running":
    case "ready":
      return "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "waiting_approval":
    case "paused":
    case "stopping":
      return "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "failed":
    case "cancelled":
      return "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300";
    case "budget_exhausted":
      return "border-orange-500/50 bg-orange-500/10 text-orange-700 dark:text-orange-300";
    case "completed":
      return "border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    default:
      return "text-muted-foreground";
  }
}

function eventLabel(kind: string): string {
  switch (kind) {
    case "campaign_started":
      return t("Campaign started");
    case "mode_selected":
      return t("Mode selected");
    case "decision_generated":
      return t("Decision generated");
    case "operation_selected":
      return t("Operation selected");
    case "admission_accepted":
      return t("Admission accepted");
    case "admission_rejected":
      return t("Admission rejected");
    case "operation_dispatched":
      return t("Operation dispatched");
    case "operation_completed":
      return t("Operation completed");
    case "operation_failed":
      return t("Operation failed");
    case "retry_scheduled":
      return t("Retry scheduled");
    case "evidence_updated":
      return t("Evidence updated");
    case "strategy_reassessed":
      return t("Strategy reassessed");
    case "approval_requested":
      return t("Approval requested");
    case "approval_granted":
      return t("Approval granted");
    case "approval_rejected":
      return t("Approval rejected");
    case "campaign_paused":
      return t("Campaign paused");
    case "campaign_resumed":
      return t("Campaign resumed");
    case "campaign_cancelled":
      return t("Campaign cancelled");
    case "campaign_completed":
      return t("Campaign completed");
    case "campaign_failed":
      return t("Campaign failed");
    case "budget_exhausted":
      return t("Budget exhausted");
    case "campaign_recovered":
      return t("Campaign recovered");
    case "checkpoint_saved":
      return t("Checkpoint saved");
    default:
      return kind.replaceAll("_", " ") || "—";
  }
}

function eventTone(kind: string): string {
  if (
    kind === "operation_failed" ||
    kind === "campaign_failed" ||
    kind === "campaign_cancelled" ||
    kind === "admission_rejected"
  ) {
    return "text-red-600 dark:text-red-400";
  }
  if (
    kind === "budget_exhausted" ||
    kind === "approval_requested" ||
    kind === "campaign_paused" ||
    kind === "retry_scheduled"
  ) {
    return "text-amber-600 dark:text-amber-400";
  }
  if (
    kind === "operation_completed" ||
    kind === "campaign_completed" ||
    kind === "campaign_started" ||
    kind === "campaign_resumed"
  ) {
    return "text-emerald-600 dark:text-emerald-400";
  }
  return "text-muted-foreground";
}

// The campaign persists the last decision only for approval bookkeeping, so the
// transparency panel falls back to the newest decision event, which is recorded
// for every selection.
function decisionFromEvents(events: ExecutionEventRow[]): {
  action: string;
  tool_id?: string;
  operation?: string;
  reason: string;
} | null {
  const event = events.find((e) => e.kind === "decision_generated");
  if (!event) return null;
  const detail = (event.detail ?? {}) as Record<string, unknown>;
  return {
    action: typeof detail.action === "string" ? detail.action : event.outcome || "decision",
    tool_id: typeof detail.tool_id === "string" ? detail.tool_id : event.tool_id,
    operation: typeof detail.operation === "string" ? detail.operation : event.operation,
    reason: event.reason || (typeof detail.reason === "string" ? detail.reason : ""),
  };
}

function limitsToDraft(limits: ExecutionLimits): Record<keyof ExecutionLimits, string> {
  const out = {} as Record<keyof ExecutionLimits, string>;
  for (const f of LIMIT_FIELDS) out[f.key] = String(limits[f.key] ?? 0);
  return out;
}

function parseDraft(draft: Record<keyof ExecutionLimits, string>): ExecutionLimits | null {
  const out = {} as ExecutionLimits;
  for (const f of LIMIT_FIELDS) {
    const raw = draft[f.key];
    if (!raw.trim() || !/^\d+$/.test(raw.trim())) return null;
    out[f.key] = Number.parseInt(raw.trim(), 10);
  }
  return out;
}

function isLive(state: CampaignState): boolean {
  return LIVE_STATES.includes(state);
}

function strategyStateLabel(status: string): string {
  switch (status) {
    case "active":
      return t("Active");
    case "paused":
      return t("Paused");
    case "cancelled":
      return t("Cancelled");
    case "completed":
      return t("Completed");
    default:
      return status || "—";
  }
}

function Stat({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 rounded-md border p-2">
      <span className="text-[10px] text-muted-foreground uppercase tracking-wide">{label}</span>
      <span className="text-sm">{value}</span>
    </div>
  );
}

export interface ExecutionCampaignPanelProps {
  taskId: string;
  strategyVersion: number;
  onActivity?: () => void;
}

export function ExecutionCampaignPanel({ taskId, strategyVersion, onActivity }: ExecutionCampaignPanelProps) {
  const [status, setStatus] = React.useState<ExecutionStatusPayload | null>(null);
  const [events, setEvents] = React.useState<ExecutionEventRow[]>([]);
  const [campaigns, setCampaigns] = React.useState<ExecutionCampaign[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState("");

  const [mode, setMode] = React.useState<ExecutionMode>("supervised");
  const [autonomousExecutionEnabled, setAutonomousExecutionEnabled] = React.useState<boolean | null>(null);
  const [authorize, setAuthorize] = React.useState(false);
  const [reason, setReason] = React.useState("");
  const [draft, setDraft] = React.useState<Record<keyof ExecutionLimits, string>>(
    limitsToDraft({
      max_operations: 10,
      max_operations_per_version: 5,
      max_parallel: 1,
      max_depth: 8,
      max_duration_minutes: 60,
      operation_timeout_seconds: 0,
      max_retries: 1,
      max_consecutive_failures: 2,
      max_repeated_operations: 0,
      max_budget: 10,
    }),
  );
  const [approvalInput, setApprovalInput] = React.useState("");

  const onActivityRef = React.useRef(onActivity);
  React.useEffect(() => {
    onActivityRef.current = onActivity;
  }, [onActivity]);

  const seen = React.useRef("");
  const draftFor = React.useRef<number | null>(null);

  // load reads the campaign view, its audit timeline and recent campaign history.
  // Quiet polls never surface transient errors or reset the operator's form.
  const load = React.useCallback(
    async (quiet = false) => {
      if (!taskId) return;
      if (!quiet) setLoading(true);
      try {
        const s = await api.execution(taskId);
        const shown = s.campaign ?? s.last_campaign ?? null;
        const [ev, hist] = await Promise.all([
          shown ? api.executionEvents(taskId, shown.id, 200) : Promise.resolve(null),
          api.executionHistory(taskId, 10),
        ]);
        setStatus(s);
        setEvents(ev?.events ?? []);
        setCampaigns(hist.campaigns ?? []);
        setError("");
        const cid = s.campaign?.id ?? 0;
        if (draftFor.current !== cid) {
          draftFor.current = cid;
          setDraft(limitsToDraft(s.campaign?.limits ?? s.defaults));
          if (s.campaign) setMode(s.campaign.mode);
        }
        const sig = `${shown?.id ?? 0}:${shown?.state ?? ""}:${ev?.count ?? 0}:${s.strategy_version ?? 0}`;
        if (seen.current && seen.current !== sig) onActivityRef.current?.();
        seen.current = sig;
      } catch (err) {
        if (!quiet) setError(errorText(err));
      } finally {
        if (!quiet) setLoading(false);
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    seen.current = "";
    draftFor.current = null;
    setStatus(null);
    setEvents([]);
    setCampaigns([]);
    void load(false);
  }, [load]);

  React.useEffect(() => {
    if (!status?.active) return;
    const id = window.setInterval(() => void load(true), 3000);
    return () => window.clearInterval(id);
  }, [status?.active, load]);

  // The server decides which modes are allowed; never offer a mode it disabled.
  React.useEffect(() => {
    const modes = status?.modes ?? [];
    if (status?.campaign || modes.length === 0) return;
    if (!modes.includes(mode)) setMode(modes[0]);
  }, [status?.modes, status?.campaign, mode]);

  // Show the configuration gate before the operator clicks Start rather than
  // only surfacing it as a toast after the request is rejected.
  React.useEffect(() => {
    let alive = true;
    api
      .effectiveConfig()
      .then((r) => {
        if (alive) setAutonomousExecutionEnabled(r.effective.autonomous_execution);
      })
      .catch(() => {
        if (alive) setAutonomousExecutionEnabled(null);
      });
    return () => {
      alive = false;
    };
  }, []);

  const campaign = status?.campaign ?? null;
  const shown = campaign ?? status?.last_campaign ?? null;
  const lastDecision = shown?.last_decision ?? decisionFromEvents(events);
  const pending = campaign?.state === "waiting_approval" ? (campaign.pending_decision ?? null) : null;
  const unavailable = status?.plan_unavailable ?? [];
  const active = !!campaign && !TERMINAL_STATES.includes(campaign.state);

  async function run(label: string, fn: () => Promise<unknown>, success: string): Promise<boolean> {
    setBusy(label);
    try {
      await fn();
      toast.success(success);
      await load(true);
      return true;
    } catch (err) {
      toast.error(errorText(err));
      return false;
    } finally {
      setBusy("");
    }
  }

  async function start() {
    if (strategyVersion <= 0) {
      toast.error(t("Generate a strategy version before starting a campaign."));
      return;
    }
    if (!authorize) {
      toast.error(t("Explicit authorization is required to start a campaign."));
      return;
    }
    const limits = parseDraft(draft);
    if (!limits) {
      toast.error(t("Every limit must be a whole number within its allowed range."));
      return;
    }
    const ok = await run(
      "start",
      () =>
        api.startExecution(taskId, {
          mode,
          authorize: true,
          limits,
          reason: reason.trim() || undefined,
        }),
      mode === "autonomous" ? t("Autonomous campaign started") : t("Supervised campaign started"),
    );
    if (ok) {
      setAuthorize(false);
      setReason("");
    }
  }

  async function control(action: "pause" | "resume" | "cancel") {
    const c = status?.campaign;
    if (!c) return;
    if (action === "cancel" && !window.confirm(t("Cancel this campaign? No further operation will be dispatched."))) {
      return;
    }
    const note = reason.trim() || undefined;
    if (action === "pause") {
      await run("pause", () => api.pauseExecution(taskId, { campaign: c.id, reason: note }), t("Campaign paused"));
    } else if (action === "resume") {
      await run("resume", () => api.resumeExecution(taskId, { campaign: c.id }), t("Campaign resumed"));
    } else {
      await run("cancel", () => api.cancelExecution(taskId, { campaign: c.id, reason: note }), t("Campaign cancelled"));
    }
  }

  async function decide(approve: boolean) {
    const c = status?.campaign;
    const pd = c?.pending_decision;
    if (!c || !pd) return;
    let parsed: unknown;
    if (approvalInput.trim()) {
      try {
        parsed = JSON.parse(approvalInput);
      } catch {
        toast.error(t("The supplied input is not valid JSON."));
        return;
      }
    }
    await run(
      approve ? "approve" : "reject",
      () =>
        api.approveExecution(taskId, {
          campaign: c.id,
          tool: pd.tool_id,
          operation: pd.operation,
          approve,
          input: parsed,
          reason: reason.trim() || undefined,
        }),
      approve ? t("Operation approved") : t("Operation rejected"),
    );
    if (approve) setApprovalInput("");
  }

  async function saveLimits() {
    const c = status?.campaign;
    if (!c) return;
    const limits = parseDraft(draft);
    if (!limits) {
      toast.error(t("Every limit must be a whole number within its allowed range."));
      return;
    }
    await run("limits", () => api.updateExecutionLimits(taskId, limits, c.id), t("Limits saved"));
  }

  const limitsEditor = (
    <details className="rounded-md border">
      <summary className="cursor-pointer px-3 py-2 font-medium text-xs">
        {t("Execution limits")}
        {shown ? ` — v${shown.strategy_version}` : ""}
      </summary>
      <div className="grid gap-3 border-t p-3 sm:grid-cols-2">
        {LIMIT_FIELDS.map((f) => (
          <div key={f.key} className="flex flex-col gap-1">
            <Label htmlFor={`exec-limit-${f.key}`} className="text-xs">
              {t(f.label)}
            </Label>
            <Input
              id={`exec-limit-${f.key}`}
              inputMode="numeric"
              value={draft[f.key]}
              onChange={(e) => setDraft((cur) => ({ ...cur, [f.key]: e.target.value }))}
            />
          </div>
        ))}
      </div>
      {campaign && (
        <div className="flex justify-end border-t p-3">
          <Button size="sm" variant="outline" onClick={() => void saveLimits()} disabled={!!busy}>
            {busy === "limits" ? t("Saving…") : t("Save limits")}
          </Button>
        </div>
      )}
      <p className="border-t px-3 py-2 text-muted-foreground text-xs">
        {t(
          "Limits are enforced by the engine: a campaign stops when a limit is reached and records which one. An operation timeout of 0 means the tool's own default.",
        )}
      </p>
    </details>
  );

  return (
    <div className="flex flex-col gap-6">
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle className="flex items-center gap-2 text-base">
              <ActivityIcon className="size-4" />
              {t("Autonomous execution")}
            </CardTitle>
            {shown ? (
              <>
                <Badge variant="outline" className={cn("font-normal", stateTone(shown.state))}>
                  {stateLabel(shown.state)}
                </Badge>
                <Badge variant="secondary" className="font-normal">
                  {shown.mode === "autonomous" ? t("Autonomous") : t("Supervised")}
                </Badge>
                <span className="text-muted-foreground text-xs">
                  {t("Campaign {id}").replace("{id}", String(shown.id))}
                </span>
              </>
            ) : (
              <Badge variant="outline" className="font-normal text-muted-foreground">
                {t("Not started")}
              </Badge>
            )}
            {status?.strategy_status && (
              <Badge variant="outline" className="font-normal">
                {t("Strategy state")}: {strategyStateLabel(status.strategy_status)}
              </Badge>
            )}
            <span className="ml-auto text-muted-foreground text-xs">
              {t("Strategy version")}: {strategyVersion > 0 ? `v${strategyVersion}` : "—"}
            </span>
            <Button size="sm" variant="outline" onClick={() => void load(false)} disabled={loading || !!busy}>
              {loading ? <Spinner /> : <RefreshCwIcon className="size-4" />}
              {t("Refresh")}
            </Button>
          </div>
          <CardDescription>
            {t(
              "A campaign is started explicitly by the operator. Every operation still passes the normal admission pipeline: target gate, scope, egress, tool enablement and authorization.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {error && (
            <div className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-destructive text-sm">
              {error}
            </div>
          )}
          {!status && loading ? (
            <div className="flex items-center gap-2 text-muted-foreground text-sm">
              <Spinner /> {t("Loading execution state…")}
            </div>
          ) : !shown ? (
            <p className="text-muted-foreground text-sm">{t("No campaign has been started for this task.")}</p>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
                <Stat label={t("State")} value={stateLabel(shown.state)} />
                <Stat label={t("Mode")} value={shown.mode === "autonomous" ? t("Autonomous") : t("Supervised")} />
                <Stat label={t("Elapsed")} value={fmtElapsed(shown.elapsed_seconds)} />
                <Stat label={t("Operations remaining")} value={String(shown.remaining_operations)} />
                <Stat label={t("Completed")} value={String(shown.usage.completed)} />
                <Stat label={t("Failed")} value={String(shown.usage.failed)} />
                <Stat label={t("Rejected")} value={String(shown.usage.rejected)} />
                <Stat
                  label={t("Strategy version")}
                  value={shown.strategy_version > 0 ? `v${shown.strategy_version}` : "—"}
                />
                <Stat label={t("Authorized by")} value={shown.authorized_by || "—"} />
                <Stat label={t("Started")} value={fmtTime(shown.started_at)} />
                <Stat label={t("Ended")} value={fmtTime(shown.ended_at)} />
                <Stat label={t("By")} value={shown.created_by || "—"} />
              </div>
              {(shown.stop_reason || shown.stop_limit || shown.last_error) && (
                <div className="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-xs">
                  <AlertTriangleIcon className="size-3.5 text-amber-600 dark:text-amber-400" />
                  {shown.stop_limit && (
                    <Badge variant="outline" className="font-normal text-[10px]">
                      {t("Stop limit")}: {shown.stop_limit}
                    </Badge>
                  )}
                  {shown.stop_reason && (
                    <span>
                      {t("Stop reason")}: {shown.stop_reason}
                    </span>
                  )}
                  {shown.last_error && <span className="text-destructive">{shown.last_error}</span>}
                </div>
              )}
              {!active && (
                <p className="text-muted-foreground text-xs">
                  {t("This campaign is not active. A new campaign can be started below.")}
                </p>
              )}
              {campaigns.length > 0 && (
                <details className="rounded-md border">
                  <summary className="cursor-pointer px-3 py-2 font-medium text-xs">
                    {t("Campaign history ({count})").replace("{count}", String(campaigns.length))}
                  </summary>
                  <div className="divide-y border-t">
                    {campaigns.map((c) => (
                      <div key={c.id} className="flex flex-wrap items-center gap-2 px-3 py-2 text-xs">
                        <Badge variant="outline" className="font-mono">
                          #{c.id}
                        </Badge>
                        <Badge variant="outline" className={cn("font-normal", stateTone(c.state))}>
                          {stateLabel(c.state)}
                        </Badge>
                        <span className="text-muted-foreground">
                          {c.mode === "autonomous" ? t("Autonomous") : t("Supervised")}
                        </span>
                        <span className="text-muted-foreground">{fmtTime(c.created_at)}</span>
                        {c.stop_reason && <span className="text-muted-foreground">— {c.stop_reason}</span>}
                      </div>
                    ))}
                  </div>
                </details>
              )}
            </>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ListChecksIcon className="size-4" />
              {t("Execution timeline")}
            </CardTitle>
            <CardDescription>{t("Append-only audit events recorded for this campaign.")}</CardDescription>
          </CardHeader>
          <CardContent>
            {events.length === 0 ? (
              <p className="text-muted-foreground text-sm">{t("No events recorded for this campaign.")}</p>
            ) : (
              <ol className="relative ml-1 flex max-h-[28rem] flex-col gap-3 overflow-y-auto border-l pl-4">
                {events.map((e) => (
                  <li key={e.id} className="relative">
                    <span
                      className={cn("absolute top-1.5 -left-[21px] size-2 rounded-full bg-current", eventTone(e.kind))}
                    />
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className={cn("font-medium", eventTone(e.kind))}>{eventLabel(e.kind)}</span>
                      {e.tool_id && (
                        <Badge variant="outline" className="font-mono font-normal text-[10px]">
                          {e.tool_id}
                          {e.operation ? `/${e.operation}` : ""}
                        </Badge>
                      )}
                      {e.outcome && (
                        <Badge variant="secondary" className="font-normal text-[10px]">
                          {e.outcome}
                        </Badge>
                      )}
                      {e.strategy_version > 0 && <span className="text-muted-foreground">v{e.strategy_version}</span>}
                      <span className="ml-auto text-muted-foreground">{fmtTime(e.created_at)}</span>
                    </div>
                    {e.reason && <p className="mt-0.5 text-muted-foreground text-xs">{e.reason}</p>}
                    {e.run_id != null && (
                      <p className="text-muted-foreground text-[10px]">
                        {t("Run {id}").replace("{id}", String(e.run_id))}
                      </p>
                    )}
                  </li>
                ))}
              </ol>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <WorkflowIcon className="size-4" />
              {t("Controls")}
            </CardTitle>
            <CardDescription>
              {t("Starting a campaign requires an explicit operator action and a pre-existing strategy.")}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {!campaign ? (
              <>
                <div className="flex flex-col gap-1">
                  <Label className="text-xs">{t("Mode")}</Label>
                  <Select value={mode} onValueChange={(v) => setMode(v as ExecutionMode)}>
                    <SelectTrigger size="sm">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {(status?.modes?.length ? status.modes : (["supervised", "autonomous"] as ExecutionMode[])).map(
                        (m) => (
                          <SelectItem key={m} value={m}>
                            {m === "autonomous" ? t("Autonomous") : t("Supervised")}
                          </SelectItem>
                        ),
                      )}
                    </SelectContent>
                  </Select>
                </div>
                <p className="text-muted-foreground text-xs">
                  {mode === "autonomous"
                    ? t(
                        "Autonomous mode dispatches eligible operations without per-operation approval. Operator-only operations and restricted tools are never dispatched automatically.",
                      )
                    : t("Supervised mode asks the operator to approve every operation before it is dispatched.")}
                </p>
                <div className="flex items-start justify-between gap-3 rounded-md border p-2">
                  <div className="flex flex-col">
                    <span className="text-sm">{t("I authorize this campaign for this task.")}</span>
                    <span className="text-muted-foreground text-xs">
                      {t(
                        "Authorization is recorded on the campaign. It does not weaken the target gate, scope or any tool policy.",
                      )}
                    </span>
                  </div>
                  <Switch checked={authorize} onCheckedChange={setAuthorize} />
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="exec-reason" className="text-xs">
                    {t("Reason (optional)")}
                  </Label>
                  <Input
                    id="exec-reason"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder={t("Why this campaign is being started")}
                  />
                </div>
                {limitsEditor}
                {autonomousExecutionEnabled === false && (
                  <p className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-destructive text-xs">
                    {t(
                      "Autonomous execution is disabled by configuration (DEVNOX_AUTONOMOUS_EXECUTION=false); a campaign cannot be started.",
                    )}
                  </p>
                )}
                {strategyVersion <= 0 && (
                  <p className="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-xs">
                    {t("Generate a strategy version before starting a campaign.")}
                  </p>
                )}
                <Button
                  size="sm"
                  onClick={() => void start()}
                  disabled={!authorize || !!busy || strategyVersion <= 0 || autonomousExecutionEnabled === false}
                >
                  <PlayIcon className="size-4" />
                  {busy === "start" ? t("Starting…") : t("Start campaign")}
                </Button>
              </>
            ) : (
              <>
                <div className="flex flex-wrap gap-2">
                  {isLive(campaign.state) && campaign.state !== "stopping" && (
                    <Button size="sm" variant="outline" onClick={() => void control("pause")} disabled={!!busy}>
                      <PauseIcon className="size-4" />
                      {busy === "pause" ? t("Pausing…") : t("Pause")}
                    </Button>
                  )}
                  {campaign.state === "paused" && (
                    <Button size="sm" onClick={() => void control("resume")} disabled={!!busy}>
                      <PlayIcon className="size-4" />
                      {busy === "resume" ? t("Resuming…") : t("Resume")}
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="destructive"
                    onClick={() => void control("cancel")}
                    disabled={!!busy || TERMINAL_STATES.includes(campaign.state)}
                  >
                    <SquareIcon className="size-4" />
                    {busy === "cancel" ? t("Cancelling…") : t("Cancel campaign")}
                  </Button>
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="exec-control-reason" className="text-xs">
                    {t("Reason (optional)")}
                  </Label>
                  <Input
                    id="exec-control-reason"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder={t("Recorded with pause or cancel")}
                  />
                </div>
                {limitsEditor}
                {pending ? (
                  <>
                    <Separator />
                    <div className="flex flex-col gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-3">
                      <div className="flex items-center gap-1.5 font-medium text-sm">
                        <ClockIcon className="size-4" />
                        {t("Pending approval")}
                      </div>
                      <p className="text-muted-foreground text-xs">
                        {t("The campaign is waiting for approval of this operation.")}
                      </p>
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <Badge variant="outline" className="font-mono font-normal">
                          {pending.tool_id}/{pending.operation}
                        </Badge>
                        <span className="text-muted-foreground">v{pending.strategy_version}</span>
                      </div>
                      {pending.reason && <p className="text-muted-foreground text-xs">{pending.reason}</p>}
                      <div className="flex flex-col gap-1">
                        <Label htmlFor="exec-approval-input" className="text-xs">
                          {t("Expected input (optional JSON)")}
                        </Label>
                        <Textarea
                          id="exec-approval-input"
                          value={approvalInput}
                          onChange={(e) => setApprovalInput(e.target.value)}
                          placeholder='{"token": "..."}'
                          className="min-h-16 font-mono text-xs"
                        />
                        <span className="text-muted-foreground text-[10px]">
                          {t("Approval input is held in memory for the dispatch only and is never persisted.")}
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <Button size="sm" onClick={() => void decide(true)} disabled={!!busy}>
                          <ShieldCheckIcon className="size-4" />
                          {busy === "approve" ? t("Approving…") : t("Approve")}
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void decide(false)} disabled={!!busy}>
                          <XCircleIcon className="size-4" />
                          {busy === "reject" ? t("Rejecting…") : t("Reject")}
                        </Button>
                      </div>
                    </div>
                  </>
                ) : (
                  <p className="text-muted-foreground text-xs">
                    {campaign.state === "waiting_approval"
                      ? t("The pending decision could not be read; refresh the campaign.")
                      : t("No operation is awaiting approval.")}
                  </p>
                )}
              </>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <GaugeIcon className="size-4" />
            {t("Transparency")}
          </CardTitle>
          <CardDescription>
            {t("Requested limits, recorded usage, unavailable operations and the last recorded decision.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {!shown ? (
            <p className="text-muted-foreground text-sm">{t("No campaign state to explain yet.")}</p>
          ) : (
            <>
              <div className="grid gap-3 md:grid-cols-2">
                <div className="flex flex-col gap-1 rounded-md border p-3">
                  <span className="font-medium text-xs uppercase tracking-wide">{t("Limits and usage")}</span>
                  <div className="flex flex-wrap gap-1.5 text-xs">
                    <Badge variant="outline" className="font-normal">
                      {t("Operations")}: {shown.usage.operations}/{shown.limits.max_operations}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Per version")}: {shown.limits.max_operations_per_version}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Budget")}: {shown.usage.operations}/{shown.limits.max_budget}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Depth")}: {shown.limits.max_depth}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Duration")}: {fmtElapsed(shown.elapsed_seconds)}/{shown.limits.max_duration_minutes}m
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Consecutive failures")}: {shown.usage.consecutive_failures}/
                      {shown.limits.max_consecutive_failures}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Retries")}: {shown.limits.max_retries}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Repeated operations")}: {shown.limits.max_repeated_operations}
                    </Badge>
                  </div>
                  {Object.keys(shown.usage.per_version ?? {}).length > 0 && (
                    <div className="mt-1 text-muted-foreground text-xs">
                      {t("Per version")}:{" "}
                      {Object.entries(shown.usage.per_version ?? {})
                        .map(([v, n]) => `v${v}: ${n}`)
                        .join(", ")}
                    </div>
                  )}
                  {Object.keys(shown.usage.attempts ?? {}).length > 0 && (
                    <div className="text-muted-foreground text-xs">
                      {t("Attempts")}:{" "}
                      {Object.entries(shown.usage.attempts ?? {})
                        .map(([k, n]) => `${k}: ${n}`)
                        .join(", ")}
                    </div>
                  )}
                </div>
                <div className="flex flex-col gap-1 rounded-md border p-3">
                  <span className="font-medium text-xs uppercase tracking-wide">{t("Last decision")}</span>
                  {lastDecision ? (
                    <div className="flex flex-col gap-1 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="outline" className="font-normal">
                          {lastDecision.action}
                        </Badge>
                        {lastDecision.tool_id && (
                          <Badge variant="outline" className="font-mono font-normal">
                            {lastDecision.tool_id}
                            {lastDecision.operation ? `/${lastDecision.operation}` : ""}
                          </Badge>
                        )}
                      </div>
                      <p className="text-muted-foreground">{lastDecision.reason}</p>
                    </div>
                  ) : (
                    <p className="text-muted-foreground text-xs">{t("No decision recorded yet.")}</p>
                  )}
                </div>
              </div>
              <div className="flex flex-col gap-1 rounded-md border p-3">
                <span className="font-medium text-xs uppercase tracking-wide">
                  {t("Strategy operations not selected")}
                </span>
                {unavailable.length === 0 ? (
                  <p className="text-muted-foreground text-xs">
                    {t("None: every planned operation was selected, or no plan exists.")}
                  </p>
                ) : (
                  <ul className="flex flex-col gap-1 text-xs">
                    {unavailable.map((sel) => (
                      <li key={`${sel.tool_id}/${sel.operation}`} className="flex flex-wrap items-center gap-2">
                        <Badge variant="outline" className="font-mono font-normal text-[10px]">
                          {sel.tool_id}/{sel.operation}
                        </Badge>
                        <span className="text-muted-foreground">{sel.skip_reason || sel.status}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
