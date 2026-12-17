"use client";

import * as React from "react";

import {
  ActivityIcon,
  BrainIcon,
  CalendarClockIcon,
  CheckCircle2Icon,
  DownloadIcon,
  FileSearchIcon,
  HeartPulseIcon,
  KeyRoundIcon,
  NetworkIcon,
  PlayIcon,
  RefreshCwIcon,
  RouteIcon,
  ShieldCheckIcon,
  SirenIcon,
  TimerResetIcon,
  WrenchIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import type {
  AttackPathEventRow,
  DetectionConnector,
  DetectionConnectorSettings,
  DetectionConnectorsPayload,
  DetectionEvaluatePayload,
  DetectionHealthPayload,
  DetectionQueryPayload,
  DetectionQueryRow,
  DetectionTelemetryEvent,
  FindingRemediationPayload,
  IntelChangeRow,
  RemediationOverviewItem,
  RemediationRetestView,
  RemediationState,
  RetestScheduleKind,
  TaskAttackPathsPayload,
  TaskDetectionsPayload,
  TaskIntelligencePayload,
  TaskRemediationPayload,
  TaskRetestsPayload,
  VerificationAdapter,
  VerificationSelfTestResult,
} from "@/lib/types";
import { cn } from "@/lib/utils";

function errorText(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  return err instanceof Error ? err.message : t("Unknown error");
}

function fmtTime(value?: string): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString();
}

const DETECTION_PRODUCTS = ["elastic", "splunk", "sentinel", "defender"] as const;

function connectorSettings(c: DetectionConnector | undefined): DetectionConnectorSettings {
  const raw = c?.config;
  if (raw && typeof raw === "object" && !Array.isArray(raw)) return raw as DetectionConnectorSettings;
  return {};
}

function downloadJson(filename: string, payload: unknown) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const STATE_TONE: Record<string, string> = {
  validated: "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  partially_validated: "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  hypothesized: "border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  rejected: "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300",
  blocked: "border-border bg-muted text-muted-foreground",
  unknown: "border-border bg-muted text-muted-foreground",
  confirmed: "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  likely: "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  detected: "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  partially_detected: "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  not_detected: "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300",
  telemetry_missing: "border-orange-500/50 bg-orange-500/10 text-orange-700 dark:text-orange-300",
  integration_unavailable: "border-slate-500/50 bg-slate-500/10 text-slate-700 dark:text-slate-300",
  inconclusive: "border-border bg-muted text-muted-foreground",
  resolved: "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  applied: "border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  verification_pending: "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  risk_accepted: "border-violet-500/50 bg-violet-500/10 text-violet-700 dark:text-violet-300",
  unable_to_verify: "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300",
  scheduled: "border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  ready: "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  running: "border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  completed: "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  cancelled: "border-border bg-muted text-muted-foreground",
  expired: "border-border bg-muted text-muted-foreground",
  failed: "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300",
  fixed: "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  partially_fixed: "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  still_vulnerable: "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300",
};

function tone(state: string): string {
  return STATE_TONE[state] ?? "border-border bg-muted text-muted-foreground";
}

function StateBadge({ state }: { state: string }) {
  return (
    <Badge variant="outline" className={cn("font-normal capitalize", tone(state))}>
      {state.replace(/_/g, " ")}
    </Badge>
  );
}

const INTEL_CLASSES = ["confirmed", "strong_inference", "weak_inference", "contradicted", "unknown"] as const;

function IntelChanges({ rows, empty }: { rows: IntelChangeRow[]; empty: string }) {
  if (rows.length === 0) return <p className="text-muted-foreground text-sm">{empty}</p>;
  return (
    <div className="rounded-md border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t("Item")}</TableHead>
            <TableHead>{t("Change")}</TableHead>
            <TableHead>{t("Class")}</TableHead>
            <TableHead>{t("Why")}</TableHead>
            <TableHead>{t("Strategy relevant")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => (
            <TableRow key={`${row.item_id}-${row.change}`}>
              <TableCell className="max-w-64 text-xs">
                <div className="font-mono text-[11px] break-all">{row.value}</div>
                <div className="text-muted-foreground">{row.kind}</div>
              </TableCell>
              <TableCell className="text-xs capitalize">{row.change.replace(/_/g, " ")}</TableCell>
              <TableCell className="text-xs">
                <span className="capitalize">{row.class.replace(/_/g, " ")}</span>
                {row.previous_class && row.previous_class !== row.class && (
                  <span className="text-muted-foreground"> ← {row.previous_class.replace(/_/g, " ")}</span>
                )}
              </TableCell>
              <TableCell className="max-w-80 text-xs">{row.why}</TableCell>
              <TableCell className="text-xs">{row.strategy_relevant ? t("Yes") : t("No")}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

const TRANSITION_ACTIONS: Record<RemediationState, string[]> = {
  open: ["recommend", "risk_accept"],
  recommended: ["approve", "apply", "risk_accept"],
  approved: ["start", "apply", "risk_accept"],
  in_progress: ["apply", "schedule_verification", "risk_accept"],
  applied: ["schedule_verification", "reopen", "risk_accept"],
  verification_pending: ["verify", "reopen", "risk_accept"],
  resolved: ["reopen"],
  partially_resolved: ["reopen"],
  reopened: ["recommend", "start", "apply", "risk_accept"],
  risk_accepted: ["reopen"],
  unable_to_verify: ["reopen"],
};

export default function ContinuousValidationPage() {
  const [tasks, setTasks] = React.useState<{ id: string; description?: string }[]>([]);
  const [scope, setScope] = React.useState("");
  const [tab, setTab] = React.useState("intelligence");
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState("");
  const [error, setError] = React.useState("");

  const [intel, setIntel] = React.useState<TaskIntelligencePayload | null>(null);
  const [paths, setPaths] = React.useState<TaskAttackPathsPayload | null>(null);
  const [pathEvents, setPathEvents] = React.useState<AttackPathEventRow[]>([]);
  const [adapters, setAdapters] = React.useState<VerificationAdapter[]>([]);
  const [selfTest, setSelfTest] = React.useState<VerificationSelfTestResult | null>(null);
  const [selfTesting, setSelfTesting] = React.useState(false);
  const [selfTestError, setSelfTestError] = React.useState("");
  const [remediation, setRemediation] = React.useState<TaskRemediationPayload | null>(null);
  const [selectedFinding, setSelectedFinding] = React.useState<number | null>(null);
  const [findingDetail, setFindingDetail] = React.useState<FindingRemediationPayload | null>(null);
  const [connectors, setConnectors] = React.useState<DetectionConnectorsPayload | null>(null);
  const [detections, setDetections] = React.useState<TaskDetectionsPayload | null>(null);

  // Durable retests (Milestone D.1): jobs are executed by the server worker,
  // never by this page. The panel only creates, steers and observes them.
  const [retests, setRetests] = React.useState<TaskRetestsPayload | null>(null);
  const [retestsLoading, setRetestsLoading] = React.useState(false);
  const [retestsError, setRetestsError] = React.useState("");
  const [retestKind, setRetestKind] = React.useState<RetestScheduleKind>("immediate");
  const [retestDelay, setRetestDelay] = React.useState("600");
  const [retestInterval, setRetestInterval] = React.useState("3600");
  const [retestAdapter, setRetestAdapter] = React.useState("auto");
  const [retestURL, setRetestURL] = React.useState("");
  const [retestParam, setRetestParam] = React.useState("");
  const [retestParamIn, setRetestParamIn] = React.useState<"query" | "body" | "header">("query");
  const [retestHeader, setRetestHeader] = React.useState("");
  const [retestMarker, setRetestMarker] = React.useState("");
  const [retestIntrusive, setRetestIntrusive] = React.useState(false);

  const [connName, setConnName] = React.useState("");
  const [connKind, setConnKind] = React.useState("siem");
  const [connEnabled, setConnEnabled] = React.useState(true);
  const [connCaps, setConnCaps] = React.useState("");
  const [connProduct, setConnProduct] = React.useState("elastic");
  const [connBaseURL, setConnBaseURL] = React.useState("");
  const [connIndex, setConnIndex] = React.useState("logs-*");
  const [connTable, setConnTable] = React.useState("");
  const [connWorkspace, setConnWorkspace] = React.useState("");
  const [connInsecure, setConnInsecure] = React.useState(false);
  const [credName, setCredName] = React.useState("");
  const [credToken, setCredToken] = React.useState("");
  const [credAPIKey, setCredAPIKey] = React.useState("");
  const [credUser, setCredUser] = React.useState("");
  const [credPass, setCredPass] = React.useState("");
  const [connHealth, setConnHealth] = React.useState<Record<string, DetectionHealthPayload>>({});
  const [queries, setQueries] = React.useState<DetectionQueryRow[]>([]);
  const [queriesError, setQueriesError] = React.useState("");
  const [setupErrors, setSetupErrors] = React.useState<string[]>([]);
  const [liveResult, setLiveResult] = React.useState<DetectionQueryPayload | null>(null);
  const [liveWindow, setLiveWindow] = React.useState("15");
  const [liveLimit, setLiveLimit] = React.useState("500");

  const [scenarioID, setScenarioID] = React.useState("");
  const [evalConnector, setEvalConnector] = React.useState("");
  const [evalExecuted, setEvalExecuted] = React.useState(true);
  const [evalMarker, setEvalMarker] = React.useState("devnox-validation");
  const [evalEvents, setEvalEvents] = React.useState("[]");
  const [evalResult, setEvalResult] = React.useState<DetectionEvaluatePayload | null>(null);

  React.useEffect(() => {
    let alive = true;
    const failures: string[] = [];
    void Promise.all([
      api
        .tasks()
        .then((r) => {
          setTasks(r.tasks);
          setScope((current) => current || r.tasks[0]?.id || "");
        })
        .catch((err) => {
          setTasks([]);
          failures.push(`${t("Tasks")}: ${errorText(err)}`);
        }),
      api
        .verificationAdapters()
        .then((r) => setAdapters(r.adapters ?? []))
        .catch((err) => {
          setAdapters([]);
          failures.push(`${t("Verification adapters")}: ${errorText(err)}`);
        }),
      api
        .detectionConnectors()
        .then((r) => {
          setConnectors(r);
          setScenarioID((current) => current || r.scenarios[0]?.id || "");
        })
        .catch((err) => {
          setConnectors(null);
          failures.push(`${t("Detection")}: ${errorText(err)}`);
        }),
    ]).then(() => {
      if (alive) setSetupErrors(failures);
    });
    return () => {
      alive = false;
    };
  }, []);

  const runSelfTest = React.useCallback(async () => {
    setSelfTesting(true);
    setSelfTestError("");
    try {
      setSelfTest(await api.verificationSelfTest());
    } catch (err) {
      setSelfTestError(errorText(err));
    } finally {
      setSelfTesting(false);
    }
  }, []);

  const load = React.useCallback(async (taskId: string, quiet = false) => {
    if (!taskId) return;
    if (!quiet) setLoading(true);
    setError("");
    try {
      const [i, p, ev, rem, det, qh] = await Promise.all([
        api.taskIntelligence(taskId),
        api.taskAttackPaths(taskId),
        api.taskAttackPathEvents(taskId, 50),
        api.taskRemediation(taskId),
        api.taskDetections(taskId, 200),
        api
          .taskDetectionQueries(taskId, 100)
          .then((r) => {
            setQueriesError("");
            return r;
          })
          .catch((err) => {
            setQueriesError(errorText(err));
            return { task_id: 0, queries: [], note: "" };
          }),
      ]);
      setIntel(i);
      setPaths(p);
      setPathEvents(ev.events ?? []);
      setRemediation(rem);
      setDetections(det);
      setQueries(qh.queries ?? []);
    } catch (err) {
      if (!quiet) {
        setError(errorText(err));
        toast.error(t("Could not load the validation data."));
      }
    } finally {
      if (!quiet) setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (scope) void load(scope);
  }, [scope, load]);

  const loadFinding = React.useCallback(async (taskId: string, findingId: number) => {
    try {
      const detail = await api.findingRemediation(taskId, findingId);
      setFindingDetail(detail);
    } catch (err) {
      toast.error(errorText(err));
    }
  }, []);

  React.useEffect(() => {
    if (scope && selectedFinding) void loadFinding(scope, selectedFinding);
  }, [scope, selectedFinding, loadFinding]);

  const loadRetests = React.useCallback(async (taskId: string) => {
    if (!taskId) return;
    setRetestsLoading(true);
    setRetestsError("");
    try {
      setRetests(await api.taskRetests(taskId));
    } catch (err) {
      setRetests(null);
      setRetestsError(errorText(err));
    } finally {
      setRetestsLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (scope) void loadRetests(scope);
  }, [scope, loadRetests]);

  const selectedRetestAdapter = adapters.find((a) => a.id === retestAdapter);

  async function createRetest() {
    if (!scope || !selectedFinding) return;
    if (!retestURL.trim()) {
      toast.error(t("Enter the baseline URL first."));
      return;
    }
    setBusy("retest-create");
    try {
      const res = await api.createRetest(scope, selectedFinding, {
        schedule_kind: retestKind,
        delay_seconds: retestKind === "delayed" ? Math.max(0, Number(retestDelay) || 0) : undefined,
        interval_seconds: retestKind === "recurring" ? Math.max(0, Number(retestInterval) || 0) : undefined,
        plan: {
          adapter: retestAdapter === "auto" ? undefined : retestAdapter,
          probe: retestAdapter === "auto" ? undefined : selectedRetestAdapter?.probe,
          vuln_class: remediation?.items.find((i) => i.finding_id === selectedFinding)?.vuln_class,
          baseline: { method: "GET", url: retestURL.trim() },
          parameter: retestParam.trim() || undefined,
          parameter_in: retestParamIn,
          header: retestParamIn === "header" ? retestHeader.trim() || undefined : undefined,
          marker: retestMarker.trim() || undefined,
          approve_intrusive: retestIntrusive,
        },
      });
      if (res.note) toast.info(res.note);
      toast.success(
        res.created ? t("The retest is queued.") : t("An active retest already exists; it is shown below."),
      );
      await loadRetests(scope);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function steerRetest(job: RemediationRetestView, action: "run" | "cancel" | "reschedule") {
    if (!scope) return;
    setBusy(`retest-${job.id}`);
    try {
      const res =
        action === "run"
          ? await api.runRetest(scope, job.id)
          : action === "cancel"
            ? await api.cancelRetest(scope, job.id, "cancelled from the validation dashboard")
            : await api.rescheduleRetest(scope, job.id, { delay_seconds: 3600 });
      if (res.note) toast.info(res.note);
      toast.success(t("Retest updated."));
      await loadRetests(scope);
      await load(scope, true);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function refreshIntel() {
    if (!scope) return;
    setBusy("intel");
    try {
      const res = await api.refreshTaskIntelligence(scope);
      setIntel(res);
      toast.success(
        res.created ? t("A new intelligence snapshot was stored.") : t("No new evidence: no snapshot was created."),
      );
      await load(scope, true);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function refreshPaths() {
    if (!scope) return;
    setBusy("paths");
    try {
      const res = await api.refreshTaskAttackPaths(scope);
      toast.success(t("Stored {count} route states.").replace("{count}", String(res.paths?.length ?? 0)));
      await load(scope, true);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function saveConnector() {
    if (!connName.trim()) {
      toast.error(t("Name the connector first."));
      return;
    }
    setBusy("connector");
    try {
      const capabilities = connCaps
        .split(",")
        .map((c) => c.trim())
        .filter(Boolean);
      const config: DetectionConnectorSettings = {};
      if (connProduct.trim()) config.product = connProduct.trim();
      if (connBaseURL.trim()) config.base_url = connBaseURL.trim();
      if (connProduct === "elastic" && connIndex.trim()) config.index = connIndex.trim();
      if (connProduct === "sentinel") {
        if (connTable.trim()) config.table = connTable.trim();
        if (connWorkspace.trim()) config.workspace_id = connWorkspace.trim();
      }
      if (connInsecure) config.allow_insecure_http = true;
      const res = await api.saveDetectionConnector(connName.trim(), {
        kind: connKind,
        enabled: connEnabled,
        capabilities: capabilities.length > 0 ? capabilities : undefined,
        config,
      });
      const hasCredential = [credToken, credAPIKey, credUser, credPass].some((v) => v.trim() !== "");
      if (hasCredential) {
        await api.saveDetectionConnectorCredentials(connName.trim(), {
          token: credToken.trim() || undefined,
          api_key: credAPIKey.trim() || undefined,
          username: credUser.trim() || undefined,
          password: credPass || undefined,
        });
        toast.success(t("Connector and credentials saved."));
      } else {
        toast.success(t("Connector saved."));
      }
      setConnName("");
      setConnCaps("");
      setCredName("");
      setCredToken("");
      setCredAPIKey("");
      setCredUser("");
      setCredPass("");
      const all = await api.detectionConnectors();
      setConnectors(all);
      if (res.connector?.name) setEvalConnector(res.connector.name);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function probeConnectorHealth(name: string) {
    setBusy(`health-${name}`);
    try {
      const res = await api.checkDetectionConnectorHealth(name);
      setConnHealth((prev) => ({ ...prev, [name]: res }));
      if (res.health.ok) {
        toast.success(t("Connector probe succeeded."));
      } else {
        toast.warning(res.health.detail || t("The connector is unavailable."));
      }
      const all = await api.detectionConnectors();
      setConnectors(all);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  function editConnector(c: DetectionConnector) {
    const cfg = connectorSettings(c);
    setConnName(c.name);
    setConnKind(c.kind);
    setConnEnabled(c.enabled);
    setConnCaps((c.capabilities ?? []).join(", "));
    setConnProduct(cfg.product ?? "elastic");
    setConnBaseURL(cfg.base_url ?? "");
    setConnIndex(cfg.index ?? "logs-*");
    setConnTable(cfg.table ?? "");
    setConnWorkspace(cfg.workspace_id ?? "");
    setConnInsecure(Boolean(cfg.allow_insecure_http));
    setCredName(c.name);
    setCredToken("");
    setCredAPIKey("");
    setCredUser("");
    setCredPass("");
  }

  async function runLiveQuery() {
    if (!scope || !scenarioID || !evalConnector) {
      toast.error(t("Pick a scenario and a connector first."));
      return;
    }
    setBusy("live");
    try {
      const now = new Date();
      const minutes = Math.max(1, Math.min(1440, Number(liveWindow) || 15));
      const start = new Date(now.getTime() - minutes * 60_000);
      const res = await api.queryTaskDetection(scope, {
        scenario_id: scenarioID,
        connector_name: evalConnector,
        activity: {
          ref: "operator-live-query",
          executed: evalExecuted,
          started_at: start.toISOString(),
          ended_at: now.toISOString(),
          marker: evalMarker || undefined,
        },
        limit: Math.max(1, Math.min(2000, Number(liveLimit) || 500)),
      });
      setLiveResult(res);
      toast.success(t("Query stored with its audit row."));
      await load(scope, true);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  function exportDetectionReport() {
    if (!detections) return;
    downloadJson(`detection-validation-${detections.task_id}.json`, {
      exported_at: new Date().toISOString(),
      task_id: detections.task_id,
      coverage: detections.coverage,
      runs: detections.runs,
      queries,
    });
  }

  async function evaluateDetection() {
    if (!scope || !scenarioID) return;
    let events: DetectionTelemetryEvent[];
    try {
      const parsed = JSON.parse(evalEvents || "[]");
      if (!Array.isArray(parsed)) throw new Error("events must be a JSON array");
      events = parsed as DetectionTelemetryEvent[];
    } catch (err) {
      toast.error(`${t("The telemetry must be a JSON array of events.")} ${errorText(err)}`);
      return;
    }
    setBusy("evaluate");
    try {
      const now = new Date();
      const start = new Date(now.getTime() - 60_000);
      const res = await api.evaluateTaskDetection(scope, {
        scenario_id: scenarioID,
        connector_name: evalConnector || undefined,
        activity: {
          ref: "operator-import",
          executed: evalExecuted,
          started_at: start.toISOString(),
          ended_at: now.toISOString(),
          marker: evalMarker || undefined,
        },
        events,
      });
      setEvalResult(res);
      toast.success(t("Detection result stored."));
      await load(scope, true);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function transition(item: RemediationOverviewItem, action: string) {
    if (!scope) return;
    setBusy(`rem-${item.finding_id}`);
    try {
      if (action === "verify") {
        await api.verifyRemediation(scope, item.finding_id, { reason: "operator retest comparison" });
      } else {
        const res = await api.transitionRemediation(scope, item.finding_id, { action });
        if (res.note) toast.info(res.note);
      }
      toast.success(t("State updated."));
      await load(scope, true);
      if (selectedFinding === item.finding_id) await loadFinding(scope, item.finding_id);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  const selectedTask = tasks.find((x) => x.id === scope);
  const selectedRemediationItem = remediation?.items.find((i) => i.finding_id === selectedFinding) ?? null;

  return (
    <div className="mx-auto flex w-full max-w-screen-2xl flex-col gap-6 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
            <ShieldCheckIcon className="size-5" />
            {t("Continuous Validation")}
          </h1>
          <p className="max-w-3xl text-muted-foreground text-sm">
            {t(
              "Evidence-provenanced intelligence, attack-path states, verification adapters, the remediation lifecycle and detection coverage for one task. Reads never execute anything; a refresh stores a deterministic derivation and never upgrades a path or a finding on its own.",
            )}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select value={scope} onValueChange={setScope}>
            <SelectTrigger size="sm" className="w-72 max-w-full">
              <SelectValue placeholder={t("Task")} />
            </SelectTrigger>
            <SelectContent>
              {tasks.map((task) => (
                <SelectItem key={task.id} value={task.id}>
                  {task.description || task.id}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              void load(scope);
              void loadRetests(scope);
            }}
            disabled={!scope || loading}
          >
            <RefreshCwIcon className="size-4" />
            {t("Refresh")}
          </Button>
        </div>
      </div>

      {setupErrors.length > 0 && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-amber-700 text-xs dark:text-amber-400">
          <div className="mb-1 font-medium">{t("Could not load one or more setup sources")}</div>
          <ul className="list-disc space-y-0.5 pl-5">
            {setupErrors.map((message) => (
              <li key={message}>{message}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="rounded-lg border bg-muted/40 p-3 text-muted-foreground text-xs">
        <div className="mb-1 flex items-center gap-1.5 font-medium text-foreground">
          <ShieldCheckIcon className="size-3.5" />
          {t("Safety")}
        </div>
        <ul className="list-disc space-y-0.5 pl-5">
          <li>
            {t(
              "A path is validated only when every weakness edge on it is verified; existing vulnerabilities alone never validate a route.",
            )}
          </li>
          <li>
            {t(
              "Marking a fix applied is an operator statement. Only an independent before/after retest resolves a finding.",
            )}
          </li>
          <li>
            {t(
              "A missing connector or an empty telemetry import is reported as unavailable or telemetry missing, never as a failed detection.",
            )}
          </li>
        </ul>
      </div>

      {!scope ? (
        <Card>
          <CardContent className="p-6 text-muted-foreground text-sm">
            {t("Select a task to view its validation state.")}
          </CardContent>
        </Card>
      ) : loading ? (
        <div className="flex items-center gap-2 text-muted-foreground text-sm">
          <Spinner /> {t("Loading validation data…")}
        </div>
      ) : error ? (
        <div className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-destructive text-sm">
          {error}
        </div>
      ) : (
        <Tabs value={tab} onValueChange={setTab} className="flex flex-col gap-4">
          <TabsList className="flex w-full flex-wrap justify-start">
            <TabsTrigger value="intelligence">
              <BrainIcon className="size-4" />
              {t("Intelligence")}
            </TabsTrigger>
            <TabsTrigger value="paths">
              <RouteIcon className="size-4" />
              {t("Attack Paths")}
            </TabsTrigger>
            <TabsTrigger value="verification">
              <FileSearchIcon className="size-4" />
              {t("Verification")}
            </TabsTrigger>
            <TabsTrigger value="remediation">
              <WrenchIcon className="size-4" />
              {t("Remediation")}
            </TabsTrigger>
            <TabsTrigger value="detection">
              <SirenIcon className="size-4" />
              {t("Detection")}
            </TabsTrigger>
          </TabsList>

          <TabsContent value="intelligence" className="flex flex-col gap-4">
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <BrainIcon className="size-4" />
                    {t("Target intelligence")}
                  </CardTitle>
                  {intel?.stored && (
                    <Badge variant="outline" className="font-normal">
                      {intel.stored.same_as_live ? t("Matches live evidence") : t("Evidence changed since")}
                    </Badge>
                  )}
                  <Button
                    size="sm"
                    variant="outline"
                    className="ml-auto"
                    onClick={() => void refreshIntel()}
                    disabled={busy === "intel"}
                  >
                    <RefreshCwIcon className="size-4" />
                    {t("Record snapshot")}
                  </Button>
                </div>
                <CardDescription>
                  {t(
                    "The digest is stable across re-observations; only a change that can alter a decision warrants a new strategy version.",
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <Badge variant="secondary" className="font-normal">
                    {t("Items {count}").replace("{count}", String(intel?.understanding.items.length ?? 0))}
                  </Badge>
                  {INTEL_CLASSES.map((cls) =>
                    (intel?.understanding.counts?.[cls] ?? 0) > 0 ? (
                      <Badge key={cls} variant="outline" className="font-normal">
                        {cls.replace(/_/g, " ")}: {intel?.understanding.counts[cls]}
                      </Badge>
                    ) : null,
                  )}
                  <span className="ml-auto font-mono text-[10px] text-muted-foreground break-all">
                    {t("Digest {digest}").replace("{digest}", intel?.understanding.digest ?? "—")}
                  </span>
                </div>

                {intel?.stored ? (
                  <div className="rounded-md border bg-muted/20 p-3 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{t("Stored snapshot")}</span>
                      <span className="text-muted-foreground">#{intel.stored.id}</span>
                      <span className="text-muted-foreground">{fmtTime(intel.stored.created_at)}</span>
                      <Badge variant="outline" className="ml-auto font-normal">
                        {intel.stored.same_as_live ? t("Matches live evidence") : t("Evidence changed since")}
                      </Badge>
                    </div>
                  </div>
                ) : (
                  <p className="text-muted-foreground text-sm">{t("No snapshot has been stored for this task yet.")}</p>
                )}

                <div className="flex flex-col gap-2">
                  <h4 className="font-medium text-xs uppercase tracking-wide">
                    {t("Evolution since the last snapshot")}
                  </h4>
                  <IntelChanges rows={intel?.changes ?? []} empty={t("No changes recorded.")} />
                </div>
                <div className="flex flex-col gap-2">
                  <h4 className="font-medium text-xs uppercase tracking-wide">{t("Changes that alter a decision")}</h4>
                  <IntelChanges rows={intel?.relevant_changes ?? []} empty={t("No strategy-relevant change.")} />
                </div>

                <details className="rounded-md border">
                  <summary className="cursor-pointer px-3 py-2 font-medium text-xs">
                    {t("Recorded items ({count})").replace("{count}", String(intel?.understanding.items.length ?? 0))}
                  </summary>
                  <div className="max-h-96 overflow-y-auto border-t">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("Kind")}</TableHead>
                          <TableHead>{t("Value")}</TableHead>
                          <TableHead>{t("Class")}</TableHead>
                          <TableHead>{t("Source")}</TableHead>
                          <TableHead>{t("Confidence")}</TableHead>
                          <TableHead>{t("Last seen")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {(intel?.understanding.items ?? []).map((item) => (
                          <TableRow key={item.id}>
                            <TableCell className="text-xs">{item.kind}</TableCell>
                            <TableCell className="max-w-64 font-mono text-[11px] break-all">{item.value}</TableCell>
                            <TableCell className="text-xs capitalize">{item.class.replace(/_/g, " ")}</TableCell>
                            <TableCell className="text-xs">{item.source || "—"}</TableCell>
                            <TableCell className="text-xs">{Math.round(item.confidence * 100)}%</TableCell>
                            <TableCell className="text-xs">{fmtTime(item.last_seen)}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                </details>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="paths" className="flex flex-col gap-4">
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <RouteIcon className="size-4" />
                    {t("Evidence-backed attack paths")}
                  </CardTitle>
                  <Button
                    size="sm"
                    variant="outline"
                    className="ml-auto"
                    onClick={() => void refreshPaths()}
                    disabled={busy === "paths"}
                  >
                    <RefreshCwIcon className="size-4" />
                    {t("Recompute and store")}
                  </Button>
                </div>
                <CardDescription>
                  {t(
                    "Risk is a weighted score over recorded evidence. Every state is explained; a scan finding alone is a hypothesis.",
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <Badge variant="secondary" className="font-normal">
                    {t("Routes {count}").replace("{count}", String(paths?.summary.total ?? 0))}
                  </Badge>
                  {(
                    [
                      ["validated", paths?.summary.validated],
                      ["partially_validated", paths?.summary.partially_validated],
                      ["hypothesized", paths?.summary.hypothesized],
                      ["rejected", paths?.summary.rejected],
                      ["blocked", paths?.summary.blocked],
                    ] as [string, number | undefined][]
                  ).map(([state, count]) =>
                    (count ?? 0) > 0 ? (
                      <Badge key={state} variant="outline" className={cn("font-normal capitalize", tone(state))}>
                        {state.replace(/_/g, " ")}: {count}
                      </Badge>
                    ) : null,
                  )}
                </div>

                {(paths?.assessments ?? []).length === 0 ? (
                  <p className="text-muted-foreground text-sm">
                    {t("No route is derivable from the recorded evidence yet.")}
                  </p>
                ) : (
                  <div className="flex flex-col gap-2">
                    {(paths?.assessments ?? []).map((path) => {
                      const stored = paths?.stored?.[path.signature];
                      return (
                        <div key={path.signature} className="flex flex-col gap-2 rounded-md border p-3 text-xs">
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge variant="outline" className="font-mono">
                              #{path.rank}
                            </Badge>
                            <span className="font-medium text-sm">{path.entry_label || path.entry}</span>
                            <span className="text-muted-foreground">→</span>
                            <span className="font-medium text-sm">{path.target_label || path.target}</span>
                            <StateBadge state={path.state} />
                            <span className="ml-auto text-muted-foreground">
                              {t("risk {risk}").replace("{risk}", path.risk.toFixed(1))} ·{" "}
                              {t("confidence {value}").replace("{value}", `${Math.round(path.confidence * 100)}%`)}
                            </span>
                          </div>
                          <p className="text-muted-foreground">{path.why}</p>
                          <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                            {(path.findings ?? []).length > 0 && (
                              <span>
                                {t("Findings: {list}").replace(
                                  "{list}",
                                  (path.findings ?? []).map((f) => `#${f}`).join(", "),
                                )}
                              </span>
                            )}
                            {(path.verified_findings ?? []).length > 0 && (
                              <span className="text-emerald-600 dark:text-emerald-400">
                                {t("Verified: {list}").replace(
                                  "{list}",
                                  (path.verified_findings ?? []).map((f) => `#${f}`).join(", "),
                                )}
                              </span>
                            )}
                            {stored && (
                              <span className="ml-auto">
                                {t("Stored #{id} · first seen {time}")
                                  .replace("{id}", String(stored.id))
                                  .replace("{time}", fmtTime(stored.first_seen))}
                              </span>
                            )}
                          </div>
                          {(path.score_breakdown ?? []).length > 0 && (
                            <div className="flex flex-wrap gap-1">
                              {(path.score_breakdown ?? []).map((factor) => (
                                <Badge key={factor.name} variant="secondary" className="font-normal text-[10px]">
                                  {factor.name} {factor.effect >= 0 ? "+" : ""}
                                  {factor.effect}
                                </Badge>
                              ))}
                            </div>
                          )}
                          {(path.missing_evidence ?? []).length > 0 && (
                            <div className="text-orange-600 dark:text-orange-400">
                              {t("Missing evidence")}: {(path.missing_evidence ?? []).join(", ")}
                            </div>
                          )}
                          {(path.prerequisites ?? []).length > 0 && (
                            <div className="text-muted-foreground">
                              {t("Prerequisites")}: {(path.prerequisites ?? []).join(", ")}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                <details className="rounded-md border">
                  <summary className="cursor-pointer px-3 py-2 font-medium text-xs">
                    {t("State history ({count})").replace("{count}", String(pathEvents.length))}
                  </summary>
                  <div className="max-h-72 overflow-y-auto border-t">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("When")}</TableHead>
                          <TableHead>{t("Route")}</TableHead>
                          <TableHead>{t("Kind")}</TableHead>
                          <TableHead>{t("State")}</TableHead>
                          <TableHead>{t("Reason")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {pathEvents.map((ev) => (
                          <TableRow key={ev.id}>
                            <TableCell className="text-xs">{fmtTime(ev.created_at)}</TableCell>
                            <TableCell className="max-w-64 font-mono text-[10px] break-all">{ev.signature}</TableCell>
                            <TableCell className="text-xs">{ev.kind}</TableCell>
                            <TableCell className="text-xs">
                              {ev.previous_state && (
                                <span className="text-muted-foreground">{ev.previous_state} → </span>
                              )}
                              {ev.state}
                            </TableCell>
                            <TableCell className="max-w-80 text-xs">{ev.reason}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                </details>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="verification" className="flex flex-col gap-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <FileSearchIcon className="size-4" />
                  {t("Verification adapters")}
                </CardTitle>
                <CardDescription>
                  {t(
                    "An adapter describes what a check can prove, its risk and prerequisites. The verification engine still decides the verdict; this page never runs a probe.",
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <div className="rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("Adapter")}</TableHead>
                        <TableHead>{t("Method")}</TableHead>
                        <TableHead>{t("Risk")}</TableHead>
                        <TableHead>{t("Authorization")}</TableHead>
                        <TableHead>{t("Agent")}</TableHead>
                        <TableHead>{t("Bounds")}</TableHead>
                        <TableHead>{t("Confidence")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {adapters.map((a) => (
                        <TableRow key={a.id}>
                          <TableCell className="max-w-96 text-xs">
                            <div className="flex flex-wrap items-center gap-1">
                              <span className="font-medium">{a.name}</span>
                              <span className="text-muted-foreground font-mono text-[10px]">
                                {a.id} v{a.version || "—"}
                              </span>
                              {!a.supported && (
                                <Badge variant="outline" className="border-destructive/50 font-normal text-destructive">
                                  {t("Unsupported")}
                                </Badge>
                              )}
                            </div>
                            <div className="text-muted-foreground">{a.description}</div>
                            {a.safe_profile && (
                              <div className="text-muted-foreground mt-1">
                                {t("Safe profile: {profile}", { profile: a.safe_profile })}
                              </div>
                            )}
                            {!a.supported && a.unsupported_reason && (
                              <div className="text-destructive mt-1">{a.unsupported_reason}</div>
                            )}
                          </TableCell>
                          <TableCell className="text-xs">
                            <Badge variant="outline" className="font-normal">
                              {a.method.replace(/_/g, " ")}
                            </Badge>
                            {a.intrusive && (
                              <Badge
                                variant="outline"
                                className="ml-1 border-amber-500/50 font-normal text-amber-700 dark:text-amber-300"
                              >
                                {t("intrusive")}
                              </Badge>
                            )}
                          </TableCell>
                          <TableCell className="text-xs capitalize">{a.risk}</TableCell>
                          <TableCell className="text-xs">
                            {a.requires_authorization ? t("Required") : "—"}
                            {a.requires_fixture ? ` · ${t("Fixture")}` : ""}
                          </TableCell>
                          <TableCell className="text-xs">
                            {a.allowed_for_agent ? t("Allowed") : t("Operator only")}
                          </TableCell>
                          <TableCell className="text-xs">
                            {a.resources && a.resources.max_requests > 0
                              ? t("{requests} req · {seconds}s", {
                                  requests: a.resources.max_requests,
                                  seconds: a.resources.timeout_seconds || a.timeout_seconds,
                                })
                              : t("No traffic")}
                          </TableCell>
                          <TableCell className="text-xs">{Math.round(a.confidence * 100)}%</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                <p className="text-muted-foreground text-xs">
                  {t(
                    "Outcomes are explicit: confirmed, likely, not reproduced, inconclusive, blocked, requires approval, unsupported and failed. A refused, unsupported or failed check is never treated as proof that a weakness is absent.",
                  )}
                </p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <ShieldCheckIcon className="size-4" />
                  {t("Detection engine self-test")}
                </CardTitle>
                <CardDescription>
                  {t(
                    "Runs real adapters against an in-process loopback fixture to prove this deployment's detection engine. No configured target, finding or stored evidence is touched.",
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Button size="sm" onClick={runSelfTest} disabled={selfTesting}>
                    {selfTesting ? <Spinner className="size-4" /> : null}
                    {selfTesting ? t("Running self-test") : t("Run self-test")}
                  </Button>
                  {selfTest && (
                    <Badge
                      variant="outline"
                      className={
                        selfTest.ok
                          ? "border-emerald-500/50 font-normal text-emerald-700 dark:text-emerald-300"
                          : "border-destructive/50 font-normal text-destructive"
                      }
                    >
                      {selfTest.ok ? t("All checks passed") : t("Some checks failed")}
                    </Badge>
                  )}
                  {selfTestError ? <p className="text-destructive text-xs">{selfTestError}</p> : null}
                </div>
                {selfTest && (
                  <>
                    <div className="text-muted-foreground text-xs">
                      {t("Fixture {url} · {count} checks · {adapters} adapters · {ms} ms", {
                        url: selfTest.fixture_url,
                        count: selfTest.checks.length,
                        adapters: selfTest.adapters,
                        ms: selfTest.duration_ms,
                      })}
                    </div>
                    <div className="rounded-md border">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t("Check")}</TableHead>
                            <TableHead>{t("Adapter")}</TableHead>
                            <TableHead>{t("Expected")}</TableHead>
                            <TableHead>{t("Outcome")}</TableHead>
                            <TableHead>{t("Requests")}</TableHead>
                            <TableHead>{t("Evidence")}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {selfTest.checks.map((c) => (
                            <TableRow key={c.name}>
                              <TableCell className="text-xs">
                                <div className="flex items-center gap-1">
                                  <CheckCircle2Icon
                                    className={
                                      c.passed
                                        ? "size-3.5 text-emerald-600 dark:text-emerald-400"
                                        : "text-destructive size-3.5"
                                    }
                                  />
                                  {c.name}
                                </div>
                                {c.reasoning && (
                                  <div className="text-muted-foreground mt-1 max-w-md">{c.reasoning}</div>
                                )}
                              </TableCell>
                              <TableCell className="font-mono text-[11px]">{c.adapter}</TableCell>
                              <TableCell className="text-xs">{c.expected_outcome.replace(/_/g, " ")}</TableCell>
                              <TableCell
                                className={c.passed ? "text-xs capitalize" : "text-destructive text-xs capitalize"}
                              >
                                {c.outcome ? c.outcome.replace(/_/g, " ") : "—"}
                              </TableCell>
                              <TableCell className="text-xs">{c.requests}</TableCell>
                              <TableCell className="font-mono text-[10px]">
                                {c.evidence_digest ? `${c.evidence_digest.slice(0, 16)}…` : "—"}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                    <p className="text-muted-foreground text-xs">{selfTest.note}</p>
                  </>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="remediation" className="flex flex-col gap-4">
            <div className="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <WrenchIcon className="size-4" />
                    {t("Remediation lifecycle")}
                  </CardTitle>
                  <CardDescription>{remediation?.note}</CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-2">
                  {(remediation?.items ?? []).length === 0 ? (
                    <p className="text-muted-foreground text-sm">{t("No findings to remediate.")}</p>
                  ) : (
                    (remediation?.items ?? []).map((item) => (
                      <div
                        key={item.finding_id}
                        className={cn(
                          "flex flex-col gap-2 rounded-md border p-3 text-xs",
                          selectedFinding === item.finding_id && "border-primary/60 bg-primary/5",
                        )}
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-sm">
                            #{item.finding_id} {item.name}
                          </span>
                          <Badge variant="outline" className="font-normal">
                            {item.severity}
                          </Badge>
                          <StateBadge state={item.state} />
                          <Button
                            size="sm"
                            variant="ghost"
                            className="ml-auto"
                            onClick={() =>
                              setSelectedFinding((cur) => (cur === item.finding_id ? null : item.finding_id))
                            }
                          >
                            {selectedFinding === item.finding_id ? t("Hide history") : t("Show history")}
                          </Button>
                        </div>
                        {item.recommendation?.title && (
                          <div className="text-muted-foreground">{item.recommendation.title}</div>
                        )}
                        <div className="flex flex-wrap gap-1">
                          {(TRANSITION_ACTIONS[item.state] ?? []).map((action) => (
                            <Button
                              key={action}
                              size="sm"
                              variant={action === "apply" || action === "verify" ? "default" : "outline"}
                              className="h-7 px-2 text-[11px]"
                              disabled={busy === `rem-${item.finding_id}`}
                              onClick={() => void transition(item, action)}
                            >
                              {action.replace(/_/g, " ")}
                            </Button>
                          ))}
                        </div>
                        {item.state === "verification_pending" && (
                          <p className="text-muted-foreground">
                            {t(
                              "Verification compares the newest two independent runs. Record a post-fix run through the normal verification flow first.",
                            )}
                          </p>
                        )}
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <ActivityIcon className="size-4" />
                    {t("Finding history")}
                  </CardTitle>
                  <CardDescription>
                    {selectedFinding
                      ? t("Independent comparisons and the append-only lifecycle log.")
                      : t("Select a finding to inspect its history.")}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-3">
                  {!findingDetail ? (
                    <p className="text-muted-foreground text-sm">{t("Nothing selected.")}</p>
                  ) : (
                    <>
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-medium">#{findingDetail.finding_id}</span>
                        {findingDetail.record ? (
                          <StateBadge state={findingDetail.record.state} />
                        ) : (
                          <Badge variant="outline" className="font-normal">
                            {t("No record")}
                          </Badge>
                        )}
                        {findingDetail.record?.applied_at && (
                          <span className="text-muted-foreground">
                            {t("Applied {time}").replace("{time}", fmtTime(findingDetail.record.applied_at))}
                          </span>
                        )}
                        {findingDetail.record?.resolved_at && (
                          <span className="text-emerald-600 dark:text-emerald-400">
                            {t("Resolved {time}").replace("{time}", fmtTime(findingDetail.record.resolved_at))}
                          </span>
                        )}
                      </div>

                      <div className="flex flex-col gap-1">
                        <h4 className="font-medium text-xs uppercase tracking-wide">{t("Comparisons")}</h4>
                        {findingDetail.verifications.length === 0 ? (
                          <p className="text-muted-foreground text-xs">{t("No comparison recorded.")}</p>
                        ) : (
                          findingDetail.verifications.map((v) => (
                            <div key={v.id} className="rounded-md border px-3 py-2 text-xs">
                              <div className="flex flex-wrap items-center gap-2">
                                <Badge variant="outline" className="font-normal capitalize">
                                  {v.outcome.replace(/_/g, " ")}
                                </Badge>
                                <span className="text-muted-foreground">
                                  #{v.before_verification_id ?? "—"} → #{v.after_verification_id ?? "—"}
                                </span>
                                <span className="ml-auto text-muted-foreground">{fmtTime(v.created_at)}</span>
                              </div>
                              {v.reason && <div className="text-muted-foreground">{v.reason}</div>}
                            </div>
                          ))
                        )}
                      </div>

                      <div className="flex flex-col gap-1">
                        <h4 className="font-medium text-xs uppercase tracking-wide">{t("Lifecycle log")}</h4>
                        {findingDetail.events.length === 0 ? (
                          <p className="text-muted-foreground text-xs">{t("No events recorded.")}</p>
                        ) : (
                          <ol className="flex flex-col gap-2 border-l pl-4">
                            {findingDetail.events.map((ev) => (
                              <li key={ev.id} className="relative text-xs">
                                <span className="absolute top-1.5 -left-[21px] size-2 rounded-full bg-muted-foreground" />
                                <div className="flex flex-wrap items-center gap-2">
                                  <Badge variant="outline" className="font-normal">
                                    {ev.action}
                                  </Badge>
                                  <span className="text-muted-foreground">
                                    {ev.from_state} → {ev.to_state}
                                  </span>
                                  <span className="ml-auto text-muted-foreground">{fmtTime(ev.created_at)}</span>
                                </div>
                                {ev.reason && <div className="text-muted-foreground">{ev.reason}</div>}
                                {ev.created_by && <div className="text-muted-foreground">{ev.created_by}</div>}
                              </li>
                            ))}
                          </ol>
                        )}
                      </div>
                    </>
                  )}
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <CalendarClockIcon className="size-4" />
                  {t("Scheduled retests")}
                </CardTitle>
                <CardDescription>
                  {t(
                    "An independent re-check run by the server worker from a durable job. A retest can resolve the finding only through a stored before/after comparison; a blocked, failed or inconclusive run never does.",
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                {!selectedFinding ? (
                  <p className="text-muted-foreground text-sm">{t("Select a finding above to schedule a retest.")}</p>
                ) : (
                  <div className="flex flex-col gap-3 rounded-md border p-3">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-medium">#{selectedFinding}</span>
                      {selectedRemediationItem?.name && <span>{selectedRemediationItem.name}</span>}
                      {selectedRemediationItem && <StateBadge state={selectedRemediationItem.state} />}
                    </div>
                    <div className="grid gap-3 md:grid-cols-3">
                      <div className="flex flex-col gap-1">
                        <Label className="text-xs">{t("Schedule kind")}</Label>
                        <Select value={retestKind} onValueChange={(v) => setRetestKind(v as RetestScheduleKind)}>
                          <SelectTrigger size="sm" className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="immediate">{t("Immediate")}</SelectItem>
                            <SelectItem value="delayed">{t("Delayed")}</SelectItem>
                            <SelectItem value="recurring">{t("Recurring")}</SelectItem>
                            <SelectItem value="manual">{t("Manual")}</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      {retestKind === "delayed" && (
                        <div className="flex flex-col gap-1">
                          <Label htmlFor="retest-delay" className="text-xs">
                            {t("Delay (seconds)")}
                          </Label>
                          <Input
                            id="retest-delay"
                            inputMode="numeric"
                            value={retestDelay}
                            onChange={(e) => setRetestDelay(e.target.value)}
                          />
                        </div>
                      )}
                      {retestKind === "recurring" && (
                        <div className="flex flex-col gap-1">
                          <Label htmlFor="retest-interval" className="text-xs">
                            {t("Interval (seconds)")}
                          </Label>
                          <Input
                            id="retest-interval"
                            inputMode="numeric"
                            value={retestInterval}
                            onChange={(e) => setRetestInterval(e.target.value)}
                          />
                        </div>
                      )}
                      <div className="flex flex-col gap-1">
                        <Label className="text-xs">{t("Adapter")}</Label>
                        <Select value={retestAdapter} onValueChange={setRetestAdapter}>
                          <SelectTrigger size="sm" className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="auto">{t("Automatic by class")}</SelectItem>
                            {adapters
                              .filter((a) => a.supported && a.probe && !a.requires_fixture)
                              .map((a) => (
                                <SelectItem key={a.id} value={a.id}>
                                  {a.id}
                                </SelectItem>
                              ))}
                          </SelectContent>
                        </Select>
                      </div>
                      <div className="flex flex-col gap-1 md:col-span-3">
                        <Label htmlFor="retest-url" className="text-xs">
                          {t("Baseline URL")}
                        </Label>
                        <Input
                          id="retest-url"
                          value={retestURL}
                          onChange={(e) => setRetestURL(e.target.value)}
                          placeholder="https://lab.target.example/search?q=hello"
                        />
                      </div>
                      <div className="flex flex-col gap-1">
                        <Label htmlFor="retest-param" className="text-xs">
                          {t("Parameter")}
                        </Label>
                        <Input
                          id="retest-param"
                          value={retestParam}
                          onChange={(e) => setRetestParam(e.target.value)}
                          placeholder="q"
                        />
                      </div>
                      <div className="flex flex-col gap-1">
                        <Label className="text-xs">{t("Injection point")}</Label>
                        <Select
                          value={retestParamIn}
                          onValueChange={(v) => setRetestParamIn(v as "query" | "body" | "header")}
                        >
                          <SelectTrigger size="sm" className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="query">{t("Query")}</SelectItem>
                            <SelectItem value="body">{t("Body")}</SelectItem>
                            <SelectItem value="header">{t("Header")}</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      {retestParamIn === "header" ? (
                        <div className="flex flex-col gap-1">
                          <Label htmlFor="retest-header" className="text-xs">
                            {t("Header name")}
                          </Label>
                          <Input
                            id="retest-header"
                            value={retestHeader}
                            onChange={(e) => setRetestHeader(e.target.value)}
                            placeholder="X-Forwarded-Host"
                          />
                        </div>
                      ) : (
                        <div className="flex flex-col gap-1">
                          <Label htmlFor="retest-marker" className="text-xs">
                            {t("Marker (optional)")}
                          </Label>
                          <Input
                            id="retest-marker"
                            value={retestMarker}
                            onChange={(e) => setRetestMarker(e.target.value)}
                            placeholder="<retest-marker>"
                          />
                        </div>
                      )}
                    </div>
                    {selectedRetestAdapter?.requires_authorization && (
                      <div className="flex items-center justify-between gap-3 rounded-md border p-2">
                        <span className="text-sm">{t("Approve the intrusive payload")}</span>
                        <Switch checked={retestIntrusive} onCheckedChange={setRetestIntrusive} />
                      </div>
                    )}
                    <Button
                      size="sm"
                      className="self-start"
                      onClick={() => void createRetest()}
                      disabled={busy === "retest-create"}
                    >
                      <CalendarClockIcon className="size-4" />
                      {t("Schedule retest")}
                    </Button>
                    <p className="text-muted-foreground text-xs">
                      {t(
                        "The plan is stored sealed; credential headers are never returned. The worker revalidates the task, finding, lifecycle state and target gate on every execution.",
                      )}
                    </p>
                  </div>
                )}

                <div className="flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="font-medium text-xs uppercase tracking-wide">{t("Retest jobs")}</h4>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-[11px]"
                      onClick={() => void loadRetests(scope)}
                      disabled={!scope || retestsLoading}
                    >
                      <RefreshCwIcon className="size-3.5" />
                      {t("Refresh")}
                    </Button>
                  </div>
                  {retestsError ? (
                    <p className="text-destructive text-xs">{retestsError}</p>
                  ) : retestsLoading && !retests ? (
                    <p className="flex items-center gap-2 text-muted-foreground text-xs">
                      <Spinner />
                      {t("Loading…")}
                    </p>
                  ) : (retests?.retests ?? []).length === 0 ? (
                    <p className="text-muted-foreground text-sm">{t("No retests scheduled for this task.")}</p>
                  ) : (
                    (retests?.retests ?? []).map((job) => (
                      <div key={job.id} className="flex flex-col gap-2 rounded-md border p-3 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium">#{job.finding_id}</span>
                          <Badge variant="outline" className="font-normal capitalize">
                            {job.schedule_kind}
                          </Badge>
                          <StateBadge state={job.state} />
                          {job.last_outcome && <StateBadge state={job.last_outcome} />}
                          <span className="text-muted-foreground">
                            {t("Attempts")} {job.attempt}/{job.max_attempts}
                          </span>
                          <span className="ml-auto text-muted-foreground">
                            {t("Next run")}: {fmtTime(job.next_run_at)}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                          <span className="font-mono text-[11px] break-all">{job.plan.adapter || "—"}</span>
                          {job.plan.baseline_url && (
                            <span className="font-mono text-[11px] break-all">{job.plan.baseline_url}</span>
                          )}
                          {job.plan.parameter && (
                            <span>
                              {t("Parameter")}: {job.plan.parameter}
                            </span>
                          )}
                        </div>
                        {job.last_reason && <div className="text-muted-foreground">{job.last_reason}</div>}
                        {job.last_error && <div className="text-destructive">{job.last_error}</div>}
                        <div className="flex flex-wrap gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-[11px]"
                            disabled={busy === `retest-${job.id}` || job.state === "running"}
                            onClick={() => void steerRetest(job, "run")}
                          >
                            <PlayIcon className="size-3" />
                            {t("Run now")}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-[11px]"
                            disabled={busy === `retest-${job.id}` || job.state === "running"}
                            onClick={() => void steerRetest(job, "reschedule")}
                          >
                            <TimerResetIcon className="size-3" />
                            {t("Reschedule in 1 hour")}
                          </Button>
                          {["scheduled", "ready", "running", "awaiting_approval"].includes(job.state) && (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 px-2 text-[11px]"
                              disabled={busy === `retest-${job.id}`}
                              onClick={() => void steerRetest(job, "cancel")}
                            >
                              <XIcon className="size-3" />
                              {t("Cancel")}
                            </Button>
                          )}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="detection" className="flex flex-col gap-4">
            <div className="grid gap-4 xl:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <NetworkIcon className="size-4" />
                    {t("Telemetry connectors")}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      "Configuration is non-secret metadata only. Store credentials in the secret store; a disabled connector is unavailable, never clean.",
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-4">
                  <div className="grid gap-3 md:grid-cols-2">
                    <div className="flex flex-col gap-1">
                      <Label htmlFor="conn-name" className="text-xs">
                        {t("Name")}
                      </Label>
                      <Input
                        id="conn-name"
                        value={connName}
                        onChange={(e) => setConnName(e.target.value)}
                        placeholder="corp-siem"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <Label className="text-xs">{t("Kind")}</Label>
                      <Select value={connKind} onValueChange={setConnKind}>
                        <SelectTrigger size="sm" className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {(connectors?.kinds ?? []).map((k) => (
                            <SelectItem key={k.kind} value={k.kind}>
                              {k.kind}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="flex flex-col gap-1 md:col-span-2">
                      <Label htmlFor="conn-caps" className="text-xs">
                        {t("Capabilities (comma separated, empty = kind defaults)")}
                      </Label>
                      <Input
                        id="conn-caps"
                        value={connCaps}
                        onChange={(e) => setConnCaps(e.target.value)}
                        placeholder="web_alerts, auth_events"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <Label className="text-xs">{t("Product")}</Label>
                      <Select value={connProduct} onValueChange={setConnProduct}>
                        <SelectTrigger size="sm" className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {DETECTION_PRODUCTS.map((p) => (
                            <SelectItem key={p} value={p}>
                              {p}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="flex flex-col gap-1">
                      <Label htmlFor="conn-url" className="text-xs">
                        {t("Base URL")}
                      </Label>
                      <Input
                        id="conn-url"
                        value={connBaseURL}
                        onChange={(e) => setConnBaseURL(e.target.value)}
                        placeholder="https://splunk.corp:8089"
                      />
                    </div>
                    {connProduct === "elastic" && (
                      <div className="flex flex-col gap-1 md:col-span-2">
                        <Label htmlFor="conn-index" className="text-xs">
                          {t("Index pattern")}
                        </Label>
                        <Input
                          id="conn-index"
                          value={connIndex}
                          onChange={(e) => setConnIndex(e.target.value)}
                          placeholder="logs-*"
                        />
                      </div>
                    )}
                    {connProduct === "sentinel" && (
                      <>
                        <div className="flex flex-col gap-1">
                          <Label htmlFor="conn-table" className="text-xs">
                            {t("Log Analytics table")}
                          </Label>
                          <Input
                            id="conn-table"
                            value={connTable}
                            onChange={(e) => setConnTable(e.target.value)}
                            placeholder="SecurityEvent"
                          />
                        </div>
                        <div className="flex flex-col gap-1">
                          <Label htmlFor="conn-workspace" className="text-xs">
                            {t("Workspace ID")}
                          </Label>
                          <Input
                            id="conn-workspace"
                            value={connWorkspace}
                            onChange={(e) => setConnWorkspace(e.target.value)}
                            placeholder="00000000-0000-0000-0000-000000000000"
                          />
                        </div>
                      </>
                    )}
                  </div>
                  <div className="flex items-center justify-between gap-3 rounded-md border p-2">
                    <div className="flex flex-col">
                      <span className="text-sm">{t("Allow plain HTTP (isolated lab only)")}</span>
                      <span className="text-muted-foreground text-xs">
                        {t("Production connectors must use https; the server refuses otherwise.")}
                      </span>
                    </div>
                    <Switch checked={connInsecure} onCheckedChange={setConnInsecure} />
                  </div>

                  <div className="flex flex-col gap-3 rounded-md border p-3">
                    <div className="flex items-center gap-2 text-sm">
                      <KeyRoundIcon className="size-4" />
                      {t("Read-only credentials")}
                      <span className="text-muted-foreground text-xs">
                        {t("Write-only: sealed at rest and never returned.")}
                      </span>
                    </div>
                    <div className="grid gap-3 md:grid-cols-2">
                      <div className="flex flex-col gap-1">
                        <Label htmlFor="conn-token" className="text-xs">
                          {t("Bearer token")}
                        </Label>
                        <Input
                          id="conn-token"
                          type="password"
                          autoComplete="off"
                          value={credToken}
                          onChange={(e) => setCredToken(e.target.value)}
                          placeholder={t("sentinel, defender, splunk")}
                        />
                      </div>
                      <div className="flex flex-col gap-1">
                        <Label htmlFor="conn-apikey" className="text-xs">
                          {t("API key")}
                        </Label>
                        <Input
                          id="conn-apikey"
                          type="password"
                          autoComplete="off"
                          value={credAPIKey}
                          onChange={(e) => setCredAPIKey(e.target.value)}
                          placeholder={t("elastic")}
                        />
                      </div>
                      <div className="flex flex-col gap-1">
                        <Label htmlFor="conn-user" className="text-xs">
                          {t("Username")}
                        </Label>
                        <Input
                          id="conn-user"
                          autoComplete="off"
                          value={credUser}
                          onChange={(e) => setCredUser(e.target.value)}
                        />
                      </div>
                      <div className="flex flex-col gap-1">
                        <Label htmlFor="conn-pass" className="text-xs">
                          {t("Password")}
                        </Label>
                        <Input
                          id="conn-pass"
                          type="password"
                          autoComplete="new-password"
                          value={credPass}
                          onChange={(e) => setCredPass(e.target.value)}
                        />
                      </div>
                    </div>
                    {credName && (
                      <p className="text-muted-foreground text-xs">
                        {t("Editing")}: {credName}
                      </p>
                    )}
                  </div>

                  <div className="flex items-center justify-between gap-3 rounded-md border p-2">
                    <span className="text-sm">{t("Enabled")}</span>
                    <Switch checked={connEnabled} onCheckedChange={setConnEnabled} />
                  </div>
                  <Button size="sm" onClick={() => void saveConnector()} disabled={busy === "connector"}>
                    <CheckCircle2Icon className="size-4" />
                    {t("Save connector")}
                  </Button>

                  <div className="rounded-md border">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("Connector")}</TableHead>
                          <TableHead>{t("Kind")}</TableHead>
                          <TableHead>{t("Product")}</TableHead>
                          <TableHead>{t("Credentials")}</TableHead>
                          <TableHead>{t("Health")}</TableHead>
                          <TableHead className="text-right">{t("Actions")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {(connectors?.connectors ?? []).map((c) => {
                          const cfg = connectorSettings(c);
                          const live = connHealth[c.name]?.health;
                          const lastOK = live ? live.ok : c.last_health_ok;
                          const lastDetail = live?.detail || c.last_health_error;
                          return (
                            <TableRow key={c.id}>
                              <TableCell className="text-xs font-medium">
                                {c.name}
                                <span className="text-muted-foreground">
                                  {" "}
                                  ({c.enabled ? t("enabled") : t("disabled")})
                                </span>
                              </TableCell>
                              <TableCell className="text-xs">{c.kind}</TableCell>
                              <TableCell className="text-xs">{cfg.product ?? "—"}</TableCell>
                              <TableCell className="text-xs">
                                {c.has_credentials ? (
                                  t("stored")
                                ) : (
                                  <span className="text-amber-600 dark:text-amber-400">{t("missing")}</span>
                                )}
                              </TableCell>
                              <TableCell className="max-w-56 text-xs">
                                {lastOK === undefined ? (
                                  <span className="text-muted-foreground">{t("never probed")}</span>
                                ) : (
                                  <span
                                    className={
                                      lastOK
                                        ? "text-emerald-600 dark:text-emerald-400"
                                        : "text-red-600 dark:text-red-400"
                                    }
                                  >
                                    {lastOK ? t("healthy") : t("unavailable")}
                                  </span>
                                )}
                                {lastDetail && !lastOK && (
                                  <div className="text-muted-foreground truncate">{lastDetail}</div>
                                )}
                              </TableCell>
                              <TableCell className="text-right">
                                <div className="flex justify-end gap-1">
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    className="h-7 px-2 text-[11px]"
                                    disabled={busy === `health-${c.name}`}
                                    onClick={() => void probeConnectorHealth(c.name)}
                                  >
                                    <HeartPulseIcon className="size-3" />
                                    {t("Probe")}
                                  </Button>
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    className="h-7 px-2 text-[11px]"
                                    onClick={() => editConnector(c)}
                                  >
                                    <KeyRoundIcon className="size-3" />
                                    {t("Edit")}
                                  </Button>
                                </div>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  </div>

                  {(connectors?.adapters ?? []).length > 0 && (
                    <div className="flex flex-col gap-2">
                      <p className="text-muted-foreground text-xs">{connectors?.live_note}</p>
                      <div className="grid gap-2 md:grid-cols-2">
                        {(connectors?.adapters ?? []).map((a) => (
                          <div key={a.product} className="rounded-md border p-2 text-xs">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium">{a.product}</span>
                              <Badge
                                variant="outline"
                                className={cn(
                                  "font-normal",
                                  a.live_verified ? tone("detected") : tone("telemetry_missing"),
                                )}
                              >
                                {a.live_verified ? t("live verified") : t("live unverified")}
                              </Badge>
                            </div>
                            <div className="text-muted-foreground">{a.least_privilege}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <SirenIcon className="size-4" />
                    {t("Detection coverage")}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      "Detection rate counts only runs where telemetry was available; unavailable, missing and inconclusive runs are excluded from the basis.",
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-3">
                  <div className="grid grid-cols-2 gap-2 text-xs md:grid-cols-3 xl:grid-cols-6">
                    <div className="rounded-md border p-2">
                      <div className="text-muted-foreground">{t("Runs")}</div>
                      <div className="font-semibold text-lg">{detections?.coverage.runs ?? 0}</div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-muted-foreground">{t("Detected")}</div>
                      <div className="font-semibold text-lg">{detections?.coverage.detected ?? 0}</div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-muted-foreground">{t("Detection rate")}</div>
                      <div className="font-semibold text-lg">{detections?.coverage.detection_rate ?? 0}%</div>
                      <div className="text-[10px] text-muted-foreground">
                        {t("basis {count}").replace("{count}", String(detections?.coverage.detection_rate_basis ?? 0))}
                      </div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-muted-foreground">{t("Latency")}</div>
                      <div className="font-semibold text-lg">
                        {detections?.coverage.average_latency_ms
                          ? `${Math.round(detections.coverage.average_latency_ms / 1000)}s`
                          : "—"}
                      </div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-muted-foreground">{t("Blocked")}</div>
                      <div className="font-semibold text-lg">{detections?.coverage.blocked ?? 0}</div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-muted-foreground">{t("Failed")}</div>
                      <div className="font-semibold text-lg">{detections?.coverage.failed ?? 0}</div>
                    </div>
                  </div>
                  <div className="flex justify-end">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={exportDetectionReport}
                      disabled={!detections || (detections.runs ?? []).length === 0}
                    >
                      <DownloadIcon className="size-4" />
                      {t("Export report (JSON)")}
                    </Button>
                  </div>

                  {(detections?.coverage.techniques ?? []).length > 0 && (
                    <div className="rounded-md border">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t("Technique")}</TableHead>
                            <TableHead>{t("State")}</TableHead>
                            <TableHead>{t("Detected")}</TableHead>
                            <TableHead>{t("Missed")}</TableHead>
                            <TableHead>{t("Missing")}</TableHead>
                            <TableHead>{t("Blocked")}</TableHead>
                            <TableHead>{t("Failed")}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {(detections?.coverage.techniques ?? []).map((tech) => (
                            <TableRow key={tech.technique}>
                              <TableCell className="text-xs font-mono">{tech.technique}</TableCell>
                              <TableCell className="text-xs">
                                <StateBadge state={tech.state} />
                              </TableCell>
                              <TableCell className="text-xs">{tech.detected}</TableCell>
                              <TableCell className="text-xs">{tech.not_detected}</TableCell>
                              <TableCell className="text-xs">{tech.telemetry_missing}</TableCell>
                              <TableCell className="text-xs">{tech.blocked ?? 0}</TableCell>
                              <TableCell className="text-xs">{tech.failed ?? 0}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                  )}

                  {(detections?.coverage.missing_telemetry ?? []).length > 0 && (
                    <div className="text-xs text-orange-600 dark:text-orange-400">
                      {t("Missing telemetry")}: {(detections?.coverage.missing_telemetry ?? []).join(", ")}
                    </div>
                  )}
                  {(detections?.coverage.repeated_failures ?? []).length > 0 && (
                    <div className="text-xs text-red-600 dark:text-red-400">
                      {t("Repeated failures")}: {(detections?.coverage.repeated_failures ?? []).join(", ")}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <ActivityIcon className="size-4" />
                  {t("Import telemetry and evaluate")}
                </CardTitle>
                <CardDescription>
                  {t(
                    "Supply an operator export; the package correlates it with the recorded activity window. Nothing here queries a SIEM or runs an attack.",
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <div className="grid gap-3 md:grid-cols-3">
                  <div className="flex flex-col gap-1">
                    <Label className="text-xs">{t("Scenario")}</Label>
                    <Select value={scenarioID} onValueChange={setScenarioID}>
                      <SelectTrigger size="sm" className="w-full">
                        <SelectValue placeholder={t("Scenario")} />
                      </SelectTrigger>
                      <SelectContent>
                        {(connectors?.scenarios ?? []).map((s) => (
                          <SelectItem key={s.id} value={s.id}>
                            {s.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label className="text-xs">{t("Connector (optional)")}</Label>
                    <Select value={evalConnector} onValueChange={setEvalConnector}>
                      <SelectTrigger size="sm" className="w-full">
                        <SelectValue placeholder={t("No connector")} />
                      </SelectTrigger>
                      <SelectContent>
                        {(connectors?.connectors ?? []).map((c) => (
                          <SelectItem key={c.name} value={c.name}>
                            {c.name} ({c.kind})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="eval-marker" className="text-xs">
                      {t("Test marker")}
                    </Label>
                    <Input id="eval-marker" value={evalMarker} onChange={(e) => setEvalMarker(e.target.value)} />
                  </div>
                </div>
                {scenarioID && (
                  <p className="text-muted-foreground text-xs">
                    {(connectors?.scenarios ?? []).find((s) => s.id === scenarioID)?.description}
                  </p>
                )}
                <div className="flex items-center justify-between gap-3 rounded-md border p-2">
                  <div className="flex flex-col">
                    <span className="text-sm">{t("The test activity was executed")}</span>
                    <span className="text-muted-foreground text-xs">
                      {t("Without executed activity the result is inconclusive, not a detection failure.")}
                    </span>
                  </div>
                  <Switch checked={evalExecuted} onCheckedChange={setEvalExecuted} />
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="eval-events" className="text-xs">
                    {t("Telemetry events (JSON array)")}
                  </Label>
                  <Textarea
                    id="eval-events"
                    value={evalEvents}
                    onChange={(e) => setEvalEvents(e.target.value)}
                    className="min-h-28 font-mono text-xs"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    onClick={() => void evaluateDetection()}
                    disabled={busy === "evaluate" || !scenarioID}
                  >
                    <SirenIcon className="size-4" />
                    {t("Evaluate")}
                  </Button>
                  {evalResult && (
                    <>
                      <StateBadge state={evalResult.result.status} />
                      <span className="text-muted-foreground text-xs">{evalResult.result.reason}</span>
                    </>
                  )}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <PlayIcon className="size-4" />
                  {t("Run a read-only connector query")}
                </CardTitle>
                <CardDescription>
                  {t(
                    "The server queries the selected connector once, bounded to the window and row limit, then correlates the result with the activity exactly like an import. A refused or failed query is recorded as such, never as a missed detection.",
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <div className="grid gap-3 md:grid-cols-4">
                  <div className="flex flex-col gap-1">
                    <Label className="text-xs">{t("Scenario")}</Label>
                    <Select value={scenarioID} onValueChange={setScenarioID}>
                      <SelectTrigger size="sm" className="w-full">
                        <SelectValue placeholder={t("Scenario")} />
                      </SelectTrigger>
                      <SelectContent>
                        {(connectors?.scenarios ?? []).map((s) => (
                          <SelectItem key={s.id} value={s.id}>
                            {s.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label className="text-xs">{t("Connector")}</Label>
                    <Select value={evalConnector} onValueChange={setEvalConnector}>
                      <SelectTrigger size="sm" className="w-full">
                        <SelectValue placeholder={t("Pick a connector")} />
                      </SelectTrigger>
                      <SelectContent>
                        {(connectors?.connectors ?? []).map((c) => (
                          <SelectItem key={c.name} value={c.name}>
                            {c.name} ({c.kind})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="live-window" className="text-xs">
                      {t("Window (minutes, max 1440)")}
                    </Label>
                    <Input id="live-window" value={liveWindow} onChange={(e) => setLiveWindow(e.target.value)} />
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="live-limit" className="text-xs">
                      {t("Max events")}
                    </Label>
                    <Input id="live-limit" value={liveLimit} onChange={(e) => setLiveLimit(e.target.value)} />
                  </div>
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="live-marker" className="text-xs">
                      {t("Test marker")}
                    </Label>
                    <Input id="live-marker" value={evalMarker} onChange={(e) => setEvalMarker(e.target.value)} />
                  </div>
                  <div className="flex items-center justify-between gap-3 rounded-md border p-2">
                    <span className="text-sm">{t("The test activity was executed")}</span>
                    <Switch checked={evalExecuted} onCheckedChange={setEvalExecuted} />
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    onClick={() => void runLiveQuery()}
                    disabled={busy === "live" || !scenarioID || !evalConnector}
                  >
                    <PlayIcon className="size-4" />
                    {t("Run query")}
                  </Button>
                  {liveResult && (
                    <>
                      <StateBadge state={liveResult.result.status} />
                      <span className="text-muted-foreground text-xs">
                        {t("pages {pages} · requests {requests} · events {events}")
                          .replace("{pages}", String(liveResult.query.pages))
                          .replace("{requests}", String(liveResult.query.requests))
                          .replace("{events}", String(liveResult.query.events))}
                      </span>
                    </>
                  )}
                </div>
                {liveResult && (
                  <div className="rounded-md border p-2 text-xs">
                    <div>{liveResult.result.reason}</div>
                    {(liveResult.result.expected ?? []).length > 0 && (
                      <div className="text-muted-foreground">
                        {t("Expected")}: {(liveResult.result.expected ?? []).join(", ")}
                        {(liveResult.result.missing ?? []).length > 0
                          ? ` · ${t("Missing")}: ${(liveResult.result.missing ?? []).join(", ")}`
                          : ""}
                      </div>
                    )}
                    {(liveResult.result.indicator_hits ?? []).length > 0 && (
                      <div className="text-muted-foreground">
                        {t("Indicator hits (supporting only, never decisive)")}:{" "}
                        {(liveResult.result.indicator_hits ?? []).join(", ")}
                      </div>
                    )}
                    {liveResult.query.error && (
                      <div className="text-red-600 dark:text-red-400">{liveResult.query.error}</div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <FileSearchIcon className="size-4" />
                  {t("Connector query history")}
                </CardTitle>
                <CardDescription>
                  {t("Every read-only query is audited, including refused and failed ones.")}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {queriesError && (
                  <p className="mb-2 rounded-md border border-destructive/40 bg-destructive/5 p-2 text-destructive text-xs">
                    {queriesError}
                  </p>
                )}
                {queries.length === 0 ? (
                  <p className="text-muted-foreground text-sm">{t("No connector queries recorded.")}</p>
                ) : (
                  <div className="rounded-md border">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("When")}</TableHead>
                          <TableHead>{t("Connector")}</TableHead>
                          <TableHead>{t("Scenario")}</TableHead>
                          <TableHead>{t("Window")}</TableHead>
                          <TableHead>{t("State")}</TableHead>
                          <TableHead>{t("Pages")}</TableHead>
                          <TableHead>{t("Requests")}</TableHead>
                          <TableHead>{t("Events")}</TableHead>
                          <TableHead>{t("Duration")}</TableHead>
                          <TableHead>{t("Error")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {queries.map((q) => (
                          <TableRow key={q.id}>
                            <TableCell className="text-xs">{fmtTime(q.created_at)}</TableCell>
                            <TableCell className="text-xs">{q.connector_name}</TableCell>
                            <TableCell className="text-xs">{q.scenario_id}</TableCell>
                            <TableCell className="text-xs">
                              {q.window_start ? `${fmtTime(q.window_start)} → ${fmtTime(q.window_end)}` : "—"}
                            </TableCell>
                            <TableCell className="text-xs">
                              <StateBadge state={q.state} />
                            </TableCell>
                            <TableCell className="text-xs">{q.pages}</TableCell>
                            <TableCell className="text-xs">{q.requests}</TableCell>
                            <TableCell className="text-xs">{q.events}</TableCell>
                            <TableCell className="text-xs">{q.duration_ms}ms</TableCell>
                            <TableCell className="max-w-64 truncate text-xs text-red-600 dark:text-red-400">
                              {q.error || "—"}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <ActivityIcon className="size-4" />
                  {t("Detection runs")}
                </CardTitle>
                <CardDescription>
                  {t("Newest first. A verdict comes only from the supplied telemetry.")}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {(detections?.runs ?? []).length === 0 ? (
                  <p className="text-muted-foreground text-sm">{t("No detection runs recorded.")}</p>
                ) : (
                  <div className="rounded-md border">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("When")}</TableHead>
                          <TableHead>{t("Scenario")}</TableHead>
                          <TableHead>{t("Version")}</TableHead>
                          <TableHead>{t("Technique")}</TableHead>
                          <TableHead>{t("Connector")}</TableHead>
                          <TableHead>{t("Query")}</TableHead>
                          <TableHead>{t("Status")}</TableHead>
                          <TableHead>{t("Confidence")}</TableHead>
                          <TableHead>{t("Reason")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {(detections?.runs ?? []).map((run) => (
                          <TableRow key={run.id}>
                            <TableCell className="text-xs">{fmtTime(run.created_at)}</TableCell>
                            <TableCell className="text-xs">{run.scenario_id}</TableCell>
                            <TableCell className="text-xs">{run.scenario_version || "—"}</TableCell>
                            <TableCell className="font-mono text-xs">{run.technique}</TableCell>
                            <TableCell className="text-xs">{run.connector_name || "—"}</TableCell>
                            <TableCell className="text-xs">
                              {run.query_requests
                                ? `${run.query_pages ?? 0}p / ${run.query_requests}r${run.truncated ? " ✂" : ""}`
                                : "—"}
                            </TableCell>
                            <TableCell className="text-xs">
                              <StateBadge state={run.status} />
                            </TableCell>
                            <TableCell className="text-xs">{Math.round(run.confidence * 100)}%</TableCell>
                            <TableCell className="max-w-96 text-xs text-muted-foreground">{run.reason}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      )}

      {selectedTask && busy ? (
        <div className="text-muted-foreground text-xs">
          <Spinner /> {t("Working…")}
        </div>
      ) : null}
    </div>
  );
}
