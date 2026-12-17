"use client";

import * as React from "react";

import {
  ActivityIcon,
  CrosshairIcon,
  ExternalLinkIcon,
  HeartPulseIcon,
  PauseIcon,
  PlayIcon,
  RefreshCwIcon,
  SaveIcon,
  Settings2Icon,
  ShieldAlertIcon,
  SquareIcon,
  WorkflowIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import type {
  AdvancedChainPlan,
  AdvancedChainSelection,
  AdvancedTool,
  AdvancedToolHealth,
  AdvancedToolOperation,
  AdvancedToolRun,
  EffectiveRuntimeReport,
  Task,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const SYSTEM_SCOPE = "__system__";

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : t("Request failed");
}

function capabilityBadgeVariant(state: string): "default" | "secondary" | "destructive" | "outline" {
  if (state === "ready") return "outline";
  if (state === "unsupported" || state === "blocked_by_policy") return "destructive";
  return "secondary";
}

// Human-readable capability state. The raw machine state stays in the API; the
// card should read as a status, not as an error code.
function capabilityStateLabel(state: string): string {
  switch (state) {
    case "requires_authorization":
      return "ready · authorization required";
    case "requires_configuration":
      return "needs configuration";
    case "requires_privilege":
      return "needs privileges";
    case "blocked_by_policy":
      return "blocked";
    default:
      return state;
  }
}

function schemaInput(schema?: Record<string, unknown>): Record<string, unknown> {
  const props = (schema?.properties ?? {}) as Record<string, Record<string, unknown>>;
  const out: Record<string, unknown> = {};
  for (const [key, field] of Object.entries(props)) {
    if (field && "default" in field && field.default != null) {
      out[key] = field.default;
    } else if (field?.type === "array") {
      out[key] = [];
    }
  }
  return out;
}

function schemaHints(schema?: Record<string, unknown>): { name: string; required: boolean; description: string }[] {
  const props = (schema?.properties ?? {}) as Record<string, Record<string, unknown>>;
  const required = new Set<string>(((schema?.required as string[]) ?? []).filter(Boolean));
  return Object.entries(props).map(([name, field]) => ({
    name,
    required: required.has(name),
    description: String(field?.description ?? ""),
  }));
}

function statusTone(status: string): string {
  switch (status) {
    case "completed":
      return "text-emerald-600 dark:text-emerald-400";
    case "running":
    case "queued":
      return "text-amber-600 dark:text-amber-400";
    case "failed":
    case "rejected":
      return "text-red-600 dark:text-red-400";
    case "cancelled":
      return "text-muted-foreground";
    default:
      return "";
  }
}

function chainStatusTone(status: string): string {
  switch (status) {
    case "selected":
      return "text-emerald-600 dark:text-emerald-400";
    case "operator_only":
      return "text-amber-600 dark:text-amber-400";
    case "blocked":
      return "text-red-600 dark:text-red-400";
    default:
      return "text-muted-foreground";
  }
}

function ChainProfileChips({ profile }: { profile: AdvancedChainPlan["profile"] }) {
  const signals = [
    ...(profile.kinds ?? []),
    ...(profile.technologies ?? []),
    ...(profile.services ?? []),
    ...(profile.endpoints ?? []),
  ];
  if (signals.length === 0) {
    return (
      <span className="text-muted-foreground text-xs">
        {t("No target signals yet — run discovery first or refine the profile through the agent.")}
      </span>
    );
  }
  return (
    <>
      {signals.map((signal, index) => (
        <Badge key={`${signal}-${index}`} variant="outline" className="font-normal text-[10px]">
          {signal}
        </Badge>
      ))}
    </>
  );
}

function ChainSelectionRow({ sel, ordered }: { sel: AdvancedChainSelection; ordered?: boolean }) {
  return (
    <div className="flex flex-col gap-1 px-3 py-2 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        {ordered && (
          <Badge variant="outline" className="font-mono">
            {sel.order}
          </Badge>
        )}
        <span className="font-medium text-sm">{sel.tool_name}</span>
        <span className="text-muted-foreground">{sel.operation}</span>
        {sel.phase && (
          <Badge variant="secondary" className="font-normal text-[10px]">
            {sel.phase}
          </Badge>
        )}
        <span className={cn("font-medium", chainStatusTone(sel.status))}>{sel.status.replace(/_/g, " ")}</span>
        <span className="ml-auto text-muted-foreground">score {sel.score}</span>
      </div>
      {sel.title && <div className="text-muted-foreground">{sel.title}</div>}
      {sel.requires_authorization && (
        <div className="text-amber-600 dark:text-amber-400">{t("Requires explicit operator authorization")}</div>
      )}
      {sel.requires_privilege && (
        <div className="text-red-600 dark:text-red-400">{t("Requires privileges the executor does not have")}</div>
      )}
      {(sel.prior_runs ?? 0) > 0 && <div className="text-muted-foreground">{sel.prior_runs}× prior run</div>}
      {(sel.reasons ?? []).length > 0 && (
        <ul className="list-disc pl-4 text-muted-foreground">
          {(sel.reasons ?? []).map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      )}
      {sel.skip_reason && <div className="text-muted-foreground">{sel.skip_reason}</div>}
      {sel.status === "selected" && (
        <div className="text-muted-foreground">
          {t("Selected by the agent; dispatch still requires the normal run flow.")}
        </div>
      )}
    </div>
  );
}

function fmtTime(value?: string): string {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString();
}

function fmtDuration(ms: number): string {
  if (!ms) return "—";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

function pretty(value: unknown): string {
  if (value == null) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export default function AdvancedToolsPage() {
  const [tools, setTools] = React.useState<AdvancedTool[]>([]);
  const [categories, setCategories] = React.useState<string[]>([]);
  const [notes, setNotes] = React.useState<string[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState<string>("");

  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [scope, setScope] = React.useState<string>(SYSTEM_SCOPE);

  const [health, setHealth] = React.useState<Record<string, AdvancedToolHealth>>({});
  const [runtimeCfg, setRuntimeCfg] = React.useState<EffectiveRuntimeReport | null>(null);

  const [configTool, setConfigTool] = React.useState<AdvancedTool | null>(null);
  const [configDraft, setConfigDraft] = React.useState<Record<string, string>>({});

  const [runTool, setRunTool] = React.useState<AdvancedTool | null>(null);
  const [runOp, setRunOp] = React.useState<string>("");
  const [runInput, setRunInput] = React.useState<string>("{}");
  const [runAuthorize, setRunAuthorize] = React.useState(false);
  const [runError, setRunError] = React.useState("");

  const [runs, setRuns] = React.useState<AdvancedToolRun[]>([]);
  const [runsLoading, setRunsLoading] = React.useState(true);
  const [detail, setDetail] = React.useState<AdvancedToolRun | null>(null);

  const [plan, setPlan] = React.useState<AdvancedChainPlan | null>(null);
  const [planLoading, setPlanLoading] = React.useState(false);
  const [planError, setPlanError] = React.useState("");
  const [controlBusy, setControlBusy] = React.useState(false);

  const scopeTaskID = scope === SYSTEM_SCOPE ? undefined : scope;

  const loadTools = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const r = await api.advancedTools();
      setTools(r.tools);
      setCategories(r.categories ?? []);
      setNotes(r.notes ?? []);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setLoading(false);
    }
  }, []);

  const loadRuns = React.useCallback(
    async (quiet = false) => {
      if (!quiet) setRunsLoading(true);
      try {
        const r = await api.advancedRuns({ taskId: scopeTaskID, limit: 50 });
        setRuns(r.runs ?? []);
      } catch (err) {
        if (!quiet) toast.error(errorText(err));
      } finally {
        if (!quiet) setRunsLoading(false);
      }
    },
    [scopeTaskID],
  );

  React.useEffect(() => {
    void loadTools();
    api
      .tasks()
      .then((r) => setTasks(r.tasks))
      .catch(() => setTasks([]));
    api
      .effectiveConfig()
      .then(setRuntimeCfg)
      .catch(() => setRuntimeCfg(null));
  }, [loadTools]);

  const loadPlan = React.useCallback(
    async (quiet = false) => {
      if (!scopeTaskID) {
        setPlan(null);
        setPlanError("");
        return;
      }
      if (!quiet) setPlanLoading(true);
      setPlanError("");
      try {
        const r = await api.advancedPlan(scopeTaskID);
        setPlan(r.plan ?? null);
      } catch (err) {
        if (!quiet) setPlanError(errorText(err));
      } finally {
        if (!quiet) setPlanLoading(false);
      }
    },
    [scopeTaskID],
  );

  React.useEffect(() => {
    void loadRuns();
    void loadPlan();
  }, [loadRuns, loadPlan]);

  // While a run is in flight, refresh the list and the plan periodically so
  // status changes, results and the next decision appear without a manual refresh.
  const pending = runs.some((r) => r.status === "queued" || r.status === "running");
  React.useEffect(() => {
    if (!pending) return;
    const id = window.setInterval(() => {
      void loadRuns(true);
      void loadPlan(true);
    }, 3000);
    return () => window.clearInterval(id);
  }, [pending, loadRuns, loadPlan]);

  const scopedTask = scopeTaskID ? tasks.find((task) => task.id === scopeTaskID) : undefined;
  const taskPaused = scopedTask?.paused ?? false;
  const activeRuns = runs.filter((r) => r.status === "queued" || r.status === "running");

  const grouped = React.useMemo(() => {
    const order = categories.length > 0 ? categories : Array.from(new Set(tools.map((x) => x.category)));
    return order
      .map((category) => ({ category, items: tools.filter((tool) => tool.category === category) }))
      .filter((group) => group.items.length > 0);
  }, [tools, categories]);

  async function toggleTool(tool: AdvancedTool, enabled: boolean) {
    setBusy(tool.id);
    setTools((prev) => prev.map((x) => (x.id === tool.id ? { ...x, enabled } : x)));
    try {
      const updated = await api.updateAdvancedTool(tool.id, { enabled });
      setTools((prev) => prev.map((x) => (x.id === tool.id ? updated : x)));
      toast.success(
        enabled ? t("{name} enabled").replace("{name}", tool.name) : t("{name} disabled").replace("{name}", tool.name),
      );
    } catch (err) {
      setTools((prev) => prev.map((x) => (x.id === tool.id ? { ...x, enabled: !enabled } : x)));
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function checkHealth(tool: AdvancedTool) {
    setBusy(tool.id);
    try {
      const r = await api.advancedToolHealth(tool.id);
      setHealth((prev) => ({ ...prev, [tool.id]: r.health }));
      if (!r.health.available) toast.warning(r.health.error || t("Tool is not available on this host"));
      else toast.success(t("Health check complete"));
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  function openConfig(tool: AdvancedTool) {
    setConfigTool(tool);
    setConfigDraft({ ...tool.config });
  }

  async function saveConfig() {
    if (!configTool) return;
    setBusy(configTool.id);
    try {
      const updated = await api.updateAdvancedTool(configTool.id, { config: configDraft });
      setTools((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
      setConfigTool(null);
      toast.success(t("Configuration saved"));
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  function openRun(tool: AdvancedTool) {
    const first = tool.operations?.[0];
    setRunTool(tool);
    setRunOp(first?.id ?? "");
    setRunInput(JSON.stringify(schemaInput(first?.schema), null, 2));
    setRunAuthorize(false);
    setRunError("");
  }

  function changeOperation(op: AdvancedToolOperation) {
    setRunOp(op.id);
    setRunInput(JSON.stringify(schemaInput(op.schema), null, 2));
    setRunAuthorize(false);
    setRunError("");
  }

  const currentOp = runTool?.operations?.find((op) => op.id === runOp);
  const currentCap = runTool?.capabilities?.find((cap) => cap.operation === runOp);
  const currentOpBlocked =
    !!currentCap && currentCap.state !== "ready" && currentCap.state !== "requires_authorization";

  async function submitRun() {
    if (!runTool || !currentOp) return;
    let input: Record<string, unknown>;
    try {
      const parsed = JSON.parse(runInput || "{}");
      if (parsed == null || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error(t("Input must be a JSON object"));
      }
      input = parsed as Record<string, unknown>;
    } catch (err) {
      setRunError(errorText(err));
      return;
    }
    if (currentOp.kind === "network" && !scopeTaskID) {
      setRunError(t("Network operations need a task: pick one in the scope selector so the target gate applies."));
      return;
    }
    setBusy(runTool.id);
    setRunError("");
    try {
      const r = await api.runAdvancedTool(
        runTool.id,
        { operation: currentOp.id, input, authorize: runAuthorize },
        scopeTaskID,
      );
      toast.success(r.deduplicated ? t("An identical run is already in progress") : t("Run queued"));
      setRunTool(null);
      void loadRuns();
    } catch (err) {
      if (err instanceof ApiError) setRunError(err.message);
      else setRunError(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function openDetail(run: AdvancedToolRun) {
    try {
      const r = await api.advancedRun(run.id, run.task_id ? String(run.task_id) : undefined);
      setDetail(r.run);
    } catch (err) {
      toast.error(errorText(err));
    }
  }

  async function refreshDetail(run: AdvancedToolRun) {
    await openDetail(run);
  }

  async function cancelRun(run: AdvancedToolRun) {
    setBusy(run.id);
    try {
      await api.cancelAdvancedRun(run.id, run.task_id ? String(run.task_id) : undefined);
      toast.success(t("Cancellation requested"));
      void loadRuns(true);
      if (detail?.id === run.id) await refreshDetail(run);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  // Operator controls over the chain: pause/resume the task's engine and cancel
  // every queued/running advanced run in this scope. Both use existing task APIs.
  async function togglePause() {
    if (!scopeTaskID) return;
    setControlBusy(true);
    try {
      await api.controlTask(scopeTaskID, taskPaused ? "resume" : "pause");
      toast.success(taskPaused ? t("Exploration resumed") : t("Exploration paused"));
      const r = await api.tasks();
      setTasks(r.tasks);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setControlBusy(false);
    }
  }

  async function cancelActiveRuns() {
    if (activeRuns.length === 0) return;
    setBusy("__chain__");
    try {
      for (const run of activeRuns) {
        await api.cancelAdvancedRun(run.id, run.task_id ? String(run.task_id) : undefined);
      }
      toast.success(t("Cancellation requested"));
      await Promise.all([loadRuns(true), loadPlan(true)]);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function launchStarkiller() {
    try {
      const r = await api.starkillerLaunch();
      window.open(r.url, "_blank", "noopener,noreferrer");
    } catch (err) {
      toast.error(errorText(err));
    }
  }

  const runtimeFlags = runtimeCfg
    ? [
        { label: t("Autonomous planning"), on: runtimeCfg.effective.autonomous_planning },
        { label: t("Autonomous execution"), on: runtimeCfg.effective.autonomous_execution },
        { label: t("Adaptive chaining"), on: runtimeCfg.effective.adaptive_chaining },
        { label: t("Tool execution"), on: runtimeCfg.effective.tool_execution },
        { label: t("Intrusive verification"), on: runtimeCfg.effective.intrusive_verification },
        { label: t("Isolated proof"), on: runtimeCfg.effective.isolated_proof },
        { label: t("Remediation retest"), on: runtimeCfg.effective.remediation_retest },
        { label: t("Detection validation"), on: runtimeCfg.effective.detection_validation },
      ]
    : [];
  const runtimeSources = runtimeCfg
    ? Object.entries(runtimeCfg.sources ?? {}).filter(([, source]) => source !== "default")
    : [];

  return (
    <div className="mx-auto flex w-full max-w-screen-2xl flex-col gap-6 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="font-semibold text-xl tracking-tight">{t("Advanced Tools")}</h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "Installed penetration-testing toolchain: discover, configure, health-check and run each tool through the existing authorization model.",
            )}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select value={scope} onValueChange={setScope}>
            <SelectTrigger size="sm" className="w-72 max-w-full">
              <SelectValue placeholder={t("Scope")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={SYSTEM_SCOPE}>{t("System (no task)")}</SelectItem>
              {tasks.map((task) => (
                <SelectItem key={task.id} value={task.id}>
                  {task.description || task.id}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void loadTools();
              void loadRuns();
            }}
            disabled={loading}
          >
            <RefreshCwIcon className="size-4" />
            {t("Refresh")}
          </Button>
        </div>
      </div>

      <div className="rounded-lg border bg-muted/40 p-3 text-muted-foreground text-xs">
        <div className="mb-1 flex items-center gap-1.5 font-medium text-foreground">
          <ShieldAlertIcon className="size-3.5" />
          {t("Safety")}
        </div>
        <ul className="list-disc space-y-0.5 pl-5">
          {notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
          <li>
            {t(
              "Tool output is an observation, not a confirmed finding. Nothing here creates payloads, listeners or sessions.",
            )}
          </li>
          <li>
            {t(
              "Network operations pass the selected task's target gate and scope before anything is executed. Authorization-gated operations (credential testing, exploit, implant, server start) are auto-authorized for agent and campaign runs while autonomous execution is enabled; dashboard runs need the explicit switch.",
            )}
          </li>
        </ul>
      </div>

      {runtimeCfg && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <Settings2Icon className="size-4" />
              {t("Effective runtime configuration")}
            </CardTitle>
            <CardDescription className="text-xs">
              {t(
                "Resolved from built-in defaults, config.json runtime and DEVNOX_* environment variables at startup. Changes take effect on restart.",
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex flex-wrap gap-1.5">
              {runtimeFlags.map((flag) => (
                <Badge key={flag.label} variant={flag.on ? "outline" : "destructive"} className="font-normal">
                  {flag.label}: {flag.on ? t("on") : t("off")}
                </Badge>
              ))}
            </div>
            <div className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <span className="text-muted-foreground">{t("Campaign budget")}: </span>
                {runtimeCfg.effective.campaign_budget}
              </div>
              <div>
                <span className="text-muted-foreground">{t("Execution depth")}: </span>
                {runtimeCfg.effective.execution_depth}
              </div>
              <div>
                <span className="text-muted-foreground">{t("Verification level")}: </span>
                {runtimeCfg.effective.verification_level}
              </div>
              <div>
                <span className="text-muted-foreground">{t("Tool timeout (s)")}: </span>
                {runtimeCfg.effective.tool_timeout_seconds}
              </div>
              <div>
                <span className="text-muted-foreground">{t("Tool concurrency")}: </span>
                {runtimeCfg.effective.tool_concurrency}
              </div>
              <div>
                <span className="text-muted-foreground">{t("Tool retries")}: </span>
                {runtimeCfg.effective.tool_retries}
              </div>
              <div>
                <span className="text-muted-foreground">{t("Tool rate limit (ms)")}: </span>
                {runtimeCfg.effective.tool_rate_limit_ms}
              </div>
            </div>
            {(runtimeCfg.issues ?? []).length > 0 && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-xs">
                <div className="mb-1 font-medium">{t("Configuration issues")}</div>
                <ul className="list-disc space-y-0.5 pl-5">
                  {(runtimeCfg.issues ?? []).map((issue, idx) => (
                    <li key={`${issue.source}-${idx}`}>
                      {issue.source}: {issue.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {runtimeSources.length > 0 && (
              <details className="rounded-md border">
                <summary className="cursor-pointer px-3 py-2 font-medium text-xs">{t("Value sources")}</summary>
                <ul className="list-disc space-y-0.5 border-t px-8 py-2 text-xs">
                  {runtimeSources.map(([key, source]) => (
                    <li key={key}>
                      {key}: {source}
                    </li>
                  ))}
                </ul>
              </details>
            )}
            <details className="rounded-md border">
              <summary className="cursor-pointer px-3 py-2 font-medium text-xs">
                {t("Unconfigurable security controls")}
              </summary>
              <ul className="list-disc space-y-0.5 border-t px-8 py-2 text-xs">
                {runtimeCfg.mandatory_controls.map((control) => (
                  <li key={control}>{control}</li>
                ))}
              </ul>
            </details>
          </CardContent>
        </Card>
      )}

      <section className="flex flex-col gap-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex flex-col gap-1">
            <h2 className="flex items-center gap-2 font-medium text-sm uppercase tracking-wide">
              <WorkflowIcon className="size-4" />
              {t("Autonomous chain")}
            </h2>
            <p className="max-w-3xl text-muted-foreground text-xs">
              {t(
                "The agent's deterministic next-tool decisions for this task, derived from its observed profile and shared run history.",
              )}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {scopeTaskID && (
              <Button size="sm" variant="outline" onClick={() => void togglePause()} disabled={controlBusy}>
                {taskPaused ? <PlayIcon className="size-4" /> : <PauseIcon className="size-4" />}
                {taskPaused ? t("Resume") : t("Pause")}
              </Button>
            )}
            {scopeTaskID && activeRuns.length > 0 && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => void cancelActiveRuns()}
                disabled={busy === "__chain__"}
              >
                <SquareIcon className="size-4" />
                {t("Cancel active runs")}
              </Button>
            )}
            <Button size="sm" variant="outline" onClick={() => void loadPlan()} disabled={!scopeTaskID || planLoading}>
              <RefreshCwIcon className="size-4" />
              {t("Refresh")}
            </Button>
          </div>
        </div>
        <Card>
          <CardContent className="flex flex-col gap-4 pt-6">
            {!scopeTaskID ? (
              <p className="text-muted-foreground text-sm">
                {t("Select a task in the scope to view the autonomous chain plan.")}
              </p>
            ) : planLoading ? (
              <div className="flex items-center gap-2 text-muted-foreground text-sm">
                <Spinner /> {t("Loading plan…")}
              </div>
            ) : planError ? (
              <div className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-destructive text-sm">
                {planError}
              </div>
            ) : plan ? (
              <>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <Badge variant="secondary" className="font-normal">
                    {t("Executed {done} of {max} depth")
                      .replace("{done}", String(plan.executed))
                      .replace("{max}", String(plan.max_depth))}
                  </Badge>
                  <Badge variant="secondary" className="font-normal">
                    {t("Selected {selected} of {budget} budget")
                      .replace("{selected}", String((plan.selected ?? []).length))
                      .replace("{budget}", String(plan.budget))}
                  </Badge>
                  <span className="text-muted-foreground">{fmtTime(plan.generated_at)}</span>
                  {taskPaused && (
                    <Badge variant="outline" className="font-normal">
                      {t("paused")}
                    </Badge>
                  )}
                </div>

                <div className="flex flex-wrap gap-1">
                  <ChainProfileChips profile={plan.profile} />
                </div>

                {plan.stop_reason && (
                  <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-sm">
                    <span className="font-medium">{t("Stop reason")}: </span>
                    {plan.stop_reason}
                  </div>
                )}

                {(plan.next || plan.guidance) && (
                  <div className="text-sm">
                    {plan.next && (
                      <div>
                        <span className="font-medium">{t("Next action")}: </span>
                        {plan.next}
                      </div>
                    )}
                    {plan.guidance && <p className="mt-1 text-muted-foreground text-xs">{plan.guidance}</p>}
                  </div>
                )}

                <div className="flex flex-col gap-2">
                  <h3 className="font-medium text-xs text-muted-foreground uppercase tracking-wide">
                    {t("Planned tools")}
                  </h3>
                  <div className="divide-y rounded-md border">
                    {(plan.selected ?? []).length === 0 ? (
                      <p className="p-3 text-muted-foreground text-xs">
                        {t("No tool matches the current signals; see the skipped list below.")}
                      </p>
                    ) : (
                      (plan.selected ?? []).map((sel) => (
                        <ChainSelectionRow key={`${sel.tool_id}/${sel.operation}`} sel={sel} ordered />
                      ))
                    )}
                  </div>
                </div>

                <details className="rounded-md border">
                  <summary className="cursor-pointer px-3 py-2 font-medium text-xs">
                    {t("Skipped tools ({count})").replace("{count}", String((plan.skipped ?? []).length))}
                  </summary>
                  <div className="divide-y border-t">
                    {(plan.skipped ?? []).map((sel) => (
                      <ChainSelectionRow key={`${sel.tool_id}/${sel.operation}`} sel={sel} />
                    ))}
                  </div>
                </details>

                <p className="text-muted-foreground text-xs">
                  {t(
                    "Planning never executes a tool: every dispatch still passes the target gate, scope and authorization checks.",
                  )}
                </p>
              </>
            ) : null}
          </CardContent>
        </Card>
      </section>

      {error && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-destructive text-sm">
          {error}
        </div>
      )}

      {loading ? (
        <div className="flex items-center gap-2 p-8 text-muted-foreground text-sm">
          <Spinner /> {t("Loading tools…")}
        </div>
      ) : (
        grouped.map((group) => (
          <section key={group.category} className="flex flex-col gap-3">
            <h2 className="font-medium text-sm text-muted-foreground uppercase tracking-wide">{t(group.category)}</h2>
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {group.items.map((tool) => {
                const h = health[tool.id];
                return (
                  <Card key={tool.id} className="flex flex-col">
                    <CardHeader className="gap-1 pb-3">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                            {tool.name}
                            {tool.pinned_version && (
                              <Badge variant="outline" className="font-normal">
                                {tool.pinned_version}
                              </Badge>
                            )}
                          </CardTitle>
                          <CardDescription className="mt-1 line-clamp-3 text-xs">{tool.description}</CardDescription>
                        </div>
                        <div className="flex flex-col items-end gap-1">
                          <Switch
                            checked={tool.enabled}
                            disabled={busy === tool.id}
                            onCheckedChange={(v) => void toggleTool(tool, v)}
                            aria-label={t("Enabled")}
                          />
                          <span className="text-[10px] text-muted-foreground uppercase">
                            {tool.enabled ? t("Enabled") : t("Disabled")}
                          </span>
                        </div>
                      </div>
                    </CardHeader>
                    <CardContent className="flex flex-1 flex-col gap-3 pt-0">
                      {(tool.capabilities ?? []).length > 0 ? (
                        <div className="flex flex-col gap-1">
                          {(tool.capabilities ?? []).map((cap) => (
                            <div key={cap.operation} className="flex flex-col gap-0.5 text-[11px]">
                              <div className="flex items-center justify-between gap-2" title={cap.detail ?? cap.title}>
                                <span className="flex min-w-0 items-center gap-1">
                                  <span className="truncate font-mono">{cap.operation}</span>
                                  {cap.implemented && (
                                    <span className="shrink-0 text-muted-foreground">[{cap.adapter}]</span>
                                  )}
                                </span>
                                <span className="flex shrink-0 items-center gap-1">
                                  {cap.runs?.verified && (
                                    <Badge variant="outline" className="font-normal text-[10px]">
                                      {t("verified")}
                                    </Badge>
                                  )}
                                  {cap.runs?.executed && !cap.runs?.verified && (
                                    <Badge variant="secondary" className="font-normal text-[10px]">
                                      {t("executed")}
                                    </Badge>
                                  )}
                                  <Badge
                                    variant={capabilityBadgeVariant(cap.state)}
                                    className="font-normal text-[10px]"
                                  >
                                    {t(capabilityStateLabel(cap.state))}
                                  </Badge>
                                </span>
                              </div>
                              {cap.state !== "ready" && cap.detail && (
                                <p className="pl-0 text-[10px] text-muted-foreground">{cap.detail}</p>
                              )}
                            </div>
                          ))}
                          {tool.capability_summary && (
                            <div className="mt-1 text-[10px] text-muted-foreground">
                              {tool.capability_summary.implemented}/{tool.capability_summary.total} {t("implemented")} ·{" "}
                              {tool.capability_summary.ready} {t("ready")} · {tool.capability_summary.unsupported}{" "}
                              {t("unsupported")}
                              {tool.capability_summary.requires_authorization > 0 &&
                                ` · ${tool.capability_summary.requires_authorization} ${t("authorization required")}`}
                              {tool.capability_summary.requires_configuration > 0 &&
                                ` · ${tool.capability_summary.requires_configuration} ${t("needs configuration")}`}
                            </div>
                          )}
                        </div>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {(tool.operations ?? []).map((op) => (
                            <Badge key={op.id} variant="secondary" className="font-normal text-[10px]">
                              {op.id}
                            </Badge>
                          ))}
                        </div>
                      )}

                      {h && (
                        <div className="rounded-md border p-2 text-xs">
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge variant={h.available ? "outline" : "destructive"} className="font-normal">
                              {h.available ? t("Available") : t("Unavailable")}
                            </Badge>
                            {h.version && <span className="text-muted-foreground">v{h.version}</span>}
                            {h.version_source && <span className="text-muted-foreground">({h.version_source})</span>}
                          </div>
                          {h.binary_path && (
                            <div className="mt-1 truncate text-muted-foreground" title={h.binary_path}>
                              {h.binary_path}
                            </div>
                          )}
                          {h.error && <div className="mt-1 text-red-600 dark:text-red-400">{h.error}</div>}
                          {(h.assets ?? []).map((asset) => (
                            <div key={asset.key} className="mt-1 flex items-center justify-between gap-2">
                              <span className="truncate" title={asset.path}>
                                {asset.label}: {asset.path || t("not configured")}
                              </span>
                              <span
                                className={
                                  asset.available
                                    ? "text-emerald-600 dark:text-emerald-400"
                                    : "text-red-600 dark:text-red-400"
                                }
                              >
                                {asset.available ? t("ready") : t("missing")}
                              </span>
                            </div>
                          ))}
                          {(h.notes ?? []).slice(0, 2).map((note) => (
                            <div key={note} className="mt-1 text-muted-foreground">
                              {note}
                            </div>
                          ))}
                          {(h.limitations ?? []).slice(0, 2).map((limitation) => (
                            <div key={limitation} className="mt-1 text-amber-600 dark:text-amber-400">
                              {limitation}
                            </div>
                          ))}
                        </div>
                      )}

                      <div className="mt-auto flex flex-wrap gap-2">
                        <Button size="sm" onClick={() => openRun(tool)} disabled={!tool.enabled}>
                          <PlayIcon className="size-4" />
                          {t("Run")}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => void checkHealth(tool)}
                          disabled={busy === tool.id}
                        >
                          {busy === tool.id ? <Spinner /> : <HeartPulseIcon className="size-4" />}
                          {t("Health")}
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => openConfig(tool)}>
                          <Settings2Icon className="size-4" />
                          {t("Configure")}
                        </Button>
                        {tool.id === "starkiller" && (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => void launchStarkiller()}
                            disabled={!tool.enabled}
                          >
                            <ExternalLinkIcon className="size-4" />
                            {t("Open GUI")}
                          </Button>
                        )}
                      </div>
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          </section>
        ))
      )}

      <section className="flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <h2 className="flex items-center gap-2 font-medium text-sm uppercase tracking-wide">
            <ActivityIcon className="size-4" />
            {t("Run history")}
          </h2>
          <span className="text-muted-foreground text-xs">
            {scope === SYSTEM_SCOPE ? t("System scope") : t("Task scope")}
          </span>
        </div>
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-14">{t("ID")}</TableHead>
                  <TableHead>{t("Tool")}</TableHead>
                  <TableHead>{t("Operation")}</TableHead>
                  <TableHead>{t("Status")}</TableHead>
                  <TableHead>{t("Target")}</TableHead>
                  <TableHead>{t("Started")}</TableHead>
                  <TableHead className="text-right">{t("Duration")}</TableHead>
                  <TableHead className="w-40 text-right">{t("Actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runsLoading && (
                  <TableRow>
                    <TableCell colSpan={8} className="h-20 text-center text-muted-foreground text-sm">
                      <Spinner className="mx-auto" />
                    </TableCell>
                  </TableRow>
                )}
                {!runsLoading && runs.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={8} className="h-20 text-center text-muted-foreground text-sm">
                      {t("No runs in this scope yet")}
                    </TableCell>
                  </TableRow>
                )}
                {!runsLoading &&
                  runs.map((run) => (
                    <TableRow key={run.id}>
                      <TableCell className="font-mono text-xs">{run.id}</TableCell>
                      <TableCell className="text-sm">{run.tool_id}</TableCell>
                      <TableCell className="text-sm">{run.operation}</TableCell>
                      <TableCell className={cn("font-medium text-sm", statusTone(run.status))}>{run.status}</TableCell>
                      <TableCell className="max-w-56 truncate text-xs" title={run.target}>
                        {run.target || "—"}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs">
                        {fmtTime(run.started_at || run.created_at)}
                      </TableCell>
                      <TableCell className="text-right text-xs">{fmtDuration(run.duration_ms)}</TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end gap-1">
                          <Button size="sm" variant="ghost" onClick={() => void openDetail(run)}>
                            {t("View")}
                          </Button>
                          {(run.status === "queued" || run.status === "running") && (
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => void cancelRun(run)}
                              disabled={busy === run.id}
                            >
                              <SquareIcon className="size-3.5" />
                              {t("Cancel")}
                            </Button>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </section>

      {/* Configure */}
      <Dialog open={configTool != null} onOpenChange={(open) => !open && setConfigTool(null)}>
        <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("Configure {name}").replace("{name}", configTool?.name ?? "")}</DialogTitle>
            <DialogDescription>
              {t(
                "Only the allow-listed config keys are stored. Paths must exist on the DEVNOX HUNTER host (or in the container image).",
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-4">
            {(configTool?.config_fields ?? []).length === 0 && (
              <p className="text-muted-foreground text-sm">{t("This tool has no configurable keys.")}</p>
            )}
            {(configTool?.config_fields ?? []).map((field) => (
              <div key={field.key} className="flex flex-col gap-1.5">
                <Label htmlFor={`cfg-${field.key}`}>{field.label || field.key}</Label>
                <Input
                  id={`cfg-${field.key}`}
                  value={configDraft[field.key] ?? ""}
                  placeholder={field.default || ""}
                  onChange={(e) => setConfigDraft((prev) => ({ ...prev, [field.key]: e.target.value }))}
                />
                {field.description && <p className="text-muted-foreground text-xs">{field.description}</p>}
              </div>
            ))}
            <Separator />
            <div className="text-muted-foreground text-xs">
              {t("Environment variables and image defaults apply when a value is left empty.")}
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfigTool(null)}>
              {t("Cancel")}
            </Button>
            <Button onClick={() => void saveConfig()} disabled={busy === configTool?.id}>
              <SaveIcon className="size-4" />
              {t("Save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Run */}
      <Dialog open={runTool != null} onOpenChange={(open) => !open && setRunTool(null)}>
        <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <CrosshairIcon className="size-4" />
              {t("Run {name}").replace("{name}", runTool?.name ?? "")}
            </DialogTitle>
            <DialogDescription>
              {scope === SYSTEM_SCOPE
                ? t("Scope: system (no task). Only local/token/status operations can run here.")
                : t("Scope: the selected task. Network operations pass its target gate before execution.")}
            </DialogDescription>
          </DialogHeader>

          <div className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <Label>{t("Operation")}</Label>
              <Select
                value={runOp}
                onValueChange={(value) => {
                  const op = runTool?.operations?.find((x) => x.id === value);
                  if (op) changeOperation(op);
                }}
              >
                <SelectTrigger>
                  <SelectValue placeholder={t("Select an operation")} />
                </SelectTrigger>
                <SelectContent>
                  {(runTool?.operations ?? []).map((op) => (
                    <SelectItem key={op.id} value={op.id}>
                      {op.title} ({op.id})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {currentOp?.description && <p className="text-muted-foreground text-xs">{currentOp.description}</p>}
              <div className="flex flex-wrap gap-2 text-[10px] text-muted-foreground">
                <Badge variant="outline" className="font-normal">
                  {currentOp?.kind ?? "—"}
                </Badge>
                {currentCap && currentCap.state !== "ready" && (
                  <Badge variant={capabilityBadgeVariant(currentCap.state)} className="font-normal">
                    {currentCap.state}
                  </Badge>
                )}
                {currentOp?.timeout_seconds ? (
                  <Badge variant="outline" className="font-normal">
                    {t("timeout")}: {currentOp.timeout_seconds}s
                  </Badge>
                ) : null}
                {currentOp?.requires_privilege && (
                  <Badge variant="destructive" className="font-normal">
                    {t("needs CAP_NET_RAW")}
                  </Badge>
                )}
                {currentOp?.requires_authorization && (
                  <Badge variant="destructive" className="font-normal">
                    {t("operator authorization required")}
                  </Badge>
                )}
              </div>
              {currentOpBlocked && currentCap?.detail && (
                <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-amber-700 text-xs dark:text-amber-400">
                  {currentCap.detail}
                </div>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between">
                <Label htmlFor="adv-run-input">{t("Input (JSON)")}</Label>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setRunInput(JSON.stringify(schemaInput(currentOp?.schema), null, 2))}
                >
                  {t("Reset to defaults")}
                </Button>
              </div>
              <Textarea
                id="adv-run-input"
                className="min-h-40 font-mono text-xs"
                value={runInput}
                onChange={(e) => setRunInput(e.target.value)}
                spellCheck={false}
              />
              <div className="flex flex-col gap-0.5 text-xs">
                {schemaHints(currentOp?.schema).map((hint) => (
                  <div key={hint.name} className="text-muted-foreground">
                    <span className="font-mono text-foreground">{hint.name}</span>
                    {hint.required && <span className="text-red-600 dark:text-red-400"> *</span>}
                    {hint.description ? ` — ${hint.description}` : ""}
                  </div>
                ))}
              </div>
            </div>

            {currentOp?.requires_authorization && (
              <div className="flex items-start gap-2 rounded-md border p-3 text-sm">
                <Switch
                  checked={runAuthorize}
                  onCheckedChange={setRunAuthorize}
                  aria-label={t("Authorize this test")}
                />
                <span>
                  {t("I confirm I have explicit authorization for this test against the selected target.")}
                  <span className="mt-0.5 block text-muted-foreground text-xs">
                    {t("The authorization flag is recorded on the run row. Agent and campaign runs are auto-authorized while autonomous execution is enabled.")}
                  </span>
                </span>
              </div>
            )}

            {currentOp?.kind === "network" && !scopeTaskID && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-amber-700 text-xs dark:text-amber-400">
                {t(
                  "Network operations need a task. Pick one in the scope selector first so the target gate and task scope apply.",
                )}
              </div>
            )}

            {runError && (
              <div className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-destructive text-xs">
                {runError}
              </div>
            )}
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setRunTool(null)}>
              {t("Cancel")}
            </Button>
            <Button
              onClick={() => void submitRun()}
              disabled={
                !currentOp ||
                currentOpBlocked ||
                (currentOp.requires_authorization && !runAuthorize) ||
                busy === runTool?.id ||
                (currentOp.kind === "network" && !scopeTaskID)
              }
            >
              <PlayIcon className="size-4" />
              {t("Run")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Run detail */}
      <Sheet open={detail != null} onOpenChange={(open) => !open && setDetail(null)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-3xl">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-2">
              {t("Run")} <span className="font-mono">#{detail?.id}</span>
              {detail && <Badge variant="outline">{detail.status}</Badge>}
            </SheetTitle>
            <SheetDescription>
              {detail ? `${detail.tool_id} · ${detail.operation} · ${detail.source}` : ""}
            </SheetDescription>
          </SheetHeader>
          {detail && (
            <div className="flex flex-col gap-4 px-4 pb-6">
              <div className="flex flex-wrap items-center gap-2">
                {(detail.status === "queued" || detail.status === "running") && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void cancelRun(detail)}
                    disabled={busy === detail.id}
                  >
                    <SquareIcon className="size-4" />
                    {t("Cancel run")}
                  </Button>
                )}
                <Button size="sm" variant="ghost" onClick={() => void refreshDetail(detail)}>
                  <RefreshCwIcon className="size-4" />
                  {t("Refresh")}
                </Button>
                {detail.target && (
                  <span className="flex items-center gap-1 text-muted-foreground text-xs">
                    {t("Target")}: <span className="max-w-72 truncate font-mono">{detail.target}</span>
                  </span>
                )}
              </div>

              <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
                <dt className="text-muted-foreground">{t("Created")}</dt>
                <dd>{fmtTime(detail.created_at)}</dd>
                <dt className="text-muted-foreground">{t("Started")}</dt>
                <dd>{fmtTime(detail.started_at)}</dd>
                <dt className="text-muted-foreground">{t("Completed")}</dt>
                <dd>{fmtTime(detail.completed_at)}</dd>
                <dt className="text-muted-foreground">{t("Duration")}</dt>
                <dd>{fmtDuration(detail.duration_ms)}</dd>
                <dt className="text-muted-foreground">{t("Exit code")}</dt>
                <dd>{detail.exit_code ?? "—"}</dd>
                <dt className="text-muted-foreground">{t("Requested by")}</dt>
                <dd>{detail.requested_by || "—"}</dd>
              </dl>

              {detail.error && (
                <div className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-destructive text-xs">
                  {detail.error}
                </div>
              )}
              {detail.note && <p className="text-muted-foreground text-xs">{detail.note}</p>}

              {Array.isArray(detail.command) && detail.command.length > 0 && (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-sm">{t("Command")}</span>
                    <CopyButton text={detail.command.join(" ")} />
                  </div>
                  <pre className="max-h-40 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-xs">
                    {detail.command.join(" ")}
                  </pre>
                </div>
              )}

              {detail.summary != null && (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-sm">{t("Structured result")}</span>
                    <CopyButton text={pretty(detail.summary)} />
                  </div>
                  <pre className="max-h-80 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-xs">
                    {pretty(detail.summary)}
                  </pre>
                </div>
              )}

              {Array.isArray(detail.observations) && detail.observations.length > 0 && (
                <div className="flex flex-col gap-1">
                  <span className="font-medium text-sm">
                    {t("Observations")} ({detail.observations.length})
                  </span>
                  <pre className="max-h-80 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-xs">
                    {pretty(detail.observations)}
                  </pre>
                </div>
              )}

              {detail.stdout && (
                <div className="flex flex-col gap-1">
                  <span className="font-medium text-sm">stdout</span>
                  <pre className="max-h-64 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-xs">
                    {detail.stdout}
                  </pre>
                </div>
              )}
              {detail.stderr && (
                <div className="flex flex-col gap-1">
                  <span className="font-medium text-sm">stderr</span>
                  <pre className="max-h-64 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-xs">
                    {detail.stderr}
                  </pre>
                </div>
              )}
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
