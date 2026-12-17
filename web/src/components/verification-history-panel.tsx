"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronRightIcon, HistoryIcon, PlayIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react";

import { OperationJobCard } from "@/components/operation-status";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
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
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { type Tone, toneClasses } from "@/lib/status";
import type { OperationJob, VerificationRun, VerificationRunState, VerifyOperationRequest } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATE_TONE: Record<VerificationRunState, Tone> = {
  confirmed: "green",
  likely: "green",
  suspected: "amber",
  rejected: "red",
  inconclusive: "slate",
  not_tested: "slate",
  verification_failed: "red",
};

const STATE_LABEL: Record<VerificationRunState, string> = {
  confirmed: t("Confirmed"),
  likely: t("Likely"),
  suspected: t("Suspected"),
  rejected: t("Rejected"),
  inconclusive: t("Inconclusive"),
  not_tested: t("Not tested"),
  verification_failed: t("Verification failed"),
};

function fmtTime(ts: string) {
  if (!ts) return "—";
  return new Date(ts).toLocaleString(intlLocale, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function shortHash(h: string) {
  if (!h) return "—";
  return h.length > 20 ? `${h.slice(0, 12)}…${h.slice(-6)}` : h;
}

function limitationsText(v: unknown): string[] {
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === "string" && x.trim() !== "");
  if (typeof v === "string" && v.trim()) {
    try {
      const parsed: unknown = JSON.parse(v);
      if (Array.isArray(parsed)) return parsed.filter((x): x is string => typeof x === "string");
    } catch {
      return [v];
    }
  }
  return [];
}

function comparisonText(v: unknown): string {
  if (v == null) return "";
  if (typeof v === "string") {
    try {
      return JSON.stringify(JSON.parse(v), null, 2);
    } catch {
      return v;
    }
  }
  return JSON.stringify(v, null, 2);
}

function RunRow({ run }: { run: VerificationRun }) {
  const [open, setOpen] = React.useState(false);
  const limitations = limitationsText(run.limitations);
  const comparison = comparisonText(run.comparison);
  const tone = STATE_TONE[run.state] ?? "slate";

  return (
    <div className="rounded-lg border">
      <button
        type="button"
        className="flex w-full items-center gap-2 px-3 py-2 text-left"
        onClick={() => setOpen((v) => !v)}
      >
        {open ? <ChevronDownIcon className="size-4 shrink-0" /> : <ChevronRightIcon className="size-4 shrink-0" />}
        <span className={cn("rounded-md border px-2 py-0.5 font-medium text-xs", toneClasses[tone])}>
          {STATE_LABEL[run.state] ?? run.state}
        </span>
        <Badge variant="outline" className="font-mono text-[11px]">
          POE {run.poe}
        </Badge>
        <span className="truncate text-muted-foreground text-xs">
          {run.probe || t("no probe")} · {t("{count} requests", { count: run.requests })}
        </span>
        {run.error && <span className="shrink-0 text-red-500 text-xs">{t("error")}</span>}
        <span className="ml-auto shrink-0 text-muted-foreground text-xs tabular-nums">{fmtTime(run.created_at)}</span>
      </button>
      {open && (
        <div className="flex flex-col gap-3 border-t px-3 py-3">
          {run.reasoning && (
            <div>
              <div className="font-medium text-muted-foreground text-xs">{t("Reasoning")}</div>
              <p className="mt-1 whitespace-pre-wrap break-words text-sm">{run.reasoning}</p>
            </div>
          )}
          {run.error && (
            <div>
              <div className="font-medium text-muted-foreground text-xs">{t("Error")}</div>
              <p className="mt-1 break-words font-mono text-red-600 text-xs dark:text-red-400">{run.error}</p>
            </div>
          )}
          {limitations.length > 0 && (
            <div>
              <div className="font-medium text-muted-foreground text-xs">{t("Limitations")}</div>
              <ul className="mt-1 list-disc pl-5 text-sm">
                {limitations.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
              </ul>
            </div>
          )}
          {run.evidence.length > 0 && (
            <div>
              <div className="font-medium text-muted-foreground text-xs">{t("Evidence exchanges (metadata only)")}</div>
              <div className="mt-1 flex flex-col gap-1">
                {run.evidence.map((e, i) => (
                  <div key={i} className="rounded-md bg-muted/50 px-2 py-1.5 font-mono text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold uppercase">{e.method || "?"}</span>
                      <span className="min-w-0 flex-1 truncate" title={e.url}>
                        {e.url || "—"}
                      </span>
                      {e.side && (
                        <Badge variant="outline" className="text-[10px]">
                          {e.side}
                        </Badge>
                      )}
                      {e.response_status ? <Badge variant="secondary">{e.response_status}</Badge> : null}
                      {e.duration_ms ? <span className="text-muted-foreground">{e.duration_ms}ms</span> : null}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 text-muted-foreground">
                      <span title={e.request_sha256}>
                        {t("req")} {shortHash(e.request_sha256)}
                      </span>
                      <span title={e.response_sha256}>
                        {t("resp")} {shortHash(e.response_sha256)}
                      </span>
                      <span>
                        {t("req bytes")} {e.request_body_bytes ?? 0}
                      </span>
                      <span>
                        {t("resp bytes")} {e.response_body_bytes ?? 0}
                      </span>
                      {e.final_url && e.final_url !== e.url && (
                        <span className="truncate" title={e.final_url}>
                          → {e.final_url}
                        </span>
                      )}
                      {e.error && <span className="text-red-500">{e.error}</span>}
                    </div>
                  </div>
                ))}
              </div>
              <p className="mt-1 text-[11px] text-muted-foreground">
                {t("Request headers and bodies are withheld; only hashes, sizes and exchange metadata are shown.")}
              </p>
            </div>
          )}
          {comparison && (
            <details className="text-xs">
              <summary className="cursor-pointer select-none text-muted-foreground">{t("Comparison")}</summary>
              <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-2 font-mono text-[11px]">
                {comparison}
              </pre>
            </details>
          )}
        </div>
      )}
    </div>
  );
}

const PROBES = ["", "reflection", "open_redirect", "error_differential", "timing", "differential", "oob"] as const;
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"] as const;

/** Dispatches the existing verify_finding tool; the backend gates every request. */
function VerifyFindingDialog({
  taskId,
  findingId,
  vulnClass,
  onStarted,
  onClose,
}: {
  taskId: string;
  findingId: string;
  vulnClass: string;
  onStarted: (job: OperationJob) => void;
  onClose: () => void;
}) {
  const [baselineURL, setBaselineURL] = React.useState("");
  const [baselineMethod, setBaselineMethod] = React.useState<string>("GET");
  const [testURL, setTestURL] = React.useState("");
  const [testMethod, setTestMethod] = React.useState<string>("GET");
  const [probe, setProbe] = React.useState<string>("");
  const [cls, setCls] = React.useState(vulnClass);
  const [parameter, setParameter] = React.useState("");
  const [payload, setPayload] = React.useState("");
  const [marker, setMarker] = React.useState("");
  const [approveIntrusive, setApproveIntrusive] = React.useState(false);
  const [approveOOB, setApproveOOB] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState("");

  const submit = async () => {
    setSubmitting(true);
    setError("");
    try {
      const input: VerifyOperationRequest = {};
      if (baselineURL.trim()) {
        input.baseline = { method: baselineMethod, url: baselineURL.trim() };
      }
      if (testURL.trim()) {
        input.test = { method: testMethod, url: testURL.trim() };
      }
      if (probe) input.probe = probe;
      if (cls.trim()) input.vuln_class = cls.trim();
      if (parameter.trim()) input.parameter = parameter.trim();
      if (payload) input.payload = payload;
      if (marker.trim()) input.marker = marker.trim();
      if (approveIntrusive) input.approve_intrusive = true;
      if (approveOOB) input.approve_oob = true;
      const started = await api.verifyFindingOperation(taskId, findingId, input);
      onStarted(await api.operation(taskId, started.job_id));
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Failed to start verification"));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{t("Verify finding #{id}", { id: findingId })}</DialogTitle>
          <DialogDescription>
            {t(
              "This dispatches the existing verify_finding tool as a tracked job. Every request goes through the task's target scope and egress policy; only run it against a target you are authorized to test.",
            )}
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="verify-baseline">{t("Baseline URL (blank = derive from bound proof traffic)")}</Label>
            <div className="flex gap-2">
              <Select value={baselineMethod} onValueChange={setBaselineMethod}>
                <SelectTrigger size="sm" className="w-28">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {METHODS.map((m) => (
                    <SelectItem key={m} value={m}>
                      {m}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                id="verify-baseline"
                placeholder="https://authorized-target/path"
                value={baselineURL}
                onChange={(e) => setBaselineURL(e.target.value)}
              />
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="verify-test">{t("Test URL (optional; required by differential probes)")}</Label>
            <div className="flex gap-2">
              <Select value={testMethod} onValueChange={setTestMethod}>
                <SelectTrigger size="sm" className="w-28">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {METHODS.map((m) => (
                    <SelectItem key={m} value={m}>
                      {m}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                id="verify-test"
                placeholder="https://authorized-target/path?param=payload"
                value={testURL}
                onChange={(e) => setTestURL(e.target.value)}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="flex flex-col gap-1.5">
              <Label>{t("Probe")}</Label>
              <Select value={probe || "auto"} onValueChange={(v) => setProbe(v === "auto" ? "" : v)}>
                <SelectTrigger size="sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="auto">{t("Auto from vulnerability class")}</SelectItem>
                  {PROBES.filter(Boolean).map((p) => (
                    <SelectItem key={p} value={p}>
                      {p}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="verify-class">{t("Vulnerability class")}</Label>
              <Input id="verify-class" value={cls} onChange={(e) => setCls(e.target.value)} />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="verify-param">{t("Parameter")}</Label>
              <Input id="verify-param" value={parameter} onChange={(e) => setParameter(e.target.value)} />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="verify-marker">{t("Marker")}</Label>
              <Input id="verify-marker" value={marker} onChange={(e) => setMarker(e.target.value)} />
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="verify-payload">{t("Payload (optional)")}</Label>
            <Textarea
              id="verify-payload"
              rows={2}
              value={payload}
              onChange={(e) => setPayload(e.target.value)}
              placeholder={t("Sent verbatim to the authorized target")}
            />
          </div>

          <div className="flex flex-col gap-2">
            <div className="flex items-center gap-2 text-sm">
              <Checkbox
                aria-label={t("I approve an intrusive probe against this authorized target")}
                checked={approveIntrusive}
                onCheckedChange={(v) => setApproveIntrusive(v === true)}
              />
              {t("I approve an intrusive probe against this authorized target")}
            </div>
            <div className="flex items-center gap-2 text-sm">
              <Checkbox
                aria-label={t("I approve an out-of-band callback probe")}
                checked={approveOOB}
                onCheckedChange={(v) => setApproveOOB(v === true)}
              />
              {t("I approve an out-of-band callback probe")}
            </div>
          </div>

          {error && <p className="text-red-600 text-xs dark:text-red-400">{error}</p>}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={submitting}>
            {t("Cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={submitting}>
            {submitting ? <Spinner /> : <PlayIcon />}
            {submitting ? t("Starting…") : t("Run verification")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * VerificationHistoryPanel renders one finding's stored verification runs from
 * the real backend. It never infers a verdict: the finding's current machine
 * status is shown by the caller, and this panel only lists recorded runs.
 */
export function VerificationHistoryPanel({
  findingId,
  taskId,
  vulnClass,
  inherited = false,
  compact = false,
  reloadKey = 0,
}: {
  findingId: string;
  taskId?: string;
  vulnClass?: string;
  inherited?: boolean;
  compact?: boolean;
  reloadKey?: number;
}) {
  const [runs, setRuns] = React.useState<VerificationRun[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [loaded, setLoaded] = React.useState(false);
  const [verifyOpen, setVerifyOpen] = React.useState(false);
  const [job, setJob] = React.useState<OperationJob | null>(null);
  const [historyKey, setHistoryKey] = React.useState(0);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setRuns(await api.findingVerifications(findingId));
      setLoaded(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Failed to load verification history"));
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey is the manual refresh trigger.
  React.useEffect(() => {
    void load();
  }, [load, reloadKey, historyKey]);

  const canVerify = Boolean(taskId) && !inherited;

  const body = (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="outline" className="h-7" disabled={loading} onClick={() => void load()}>
          <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          {t("Refresh")}
        </Button>
        {canVerify && (
          <Button
            size="sm"
            className="h-7"
            onClick={() => {
              setJob(null);
              setVerifyOpen(true);
            }}
          >
            <PlayIcon className="size-3.5" />
            {t("Verify finding")}
          </Button>
        )}
        <span className="text-muted-foreground text-xs tabular-nums">
          {t("{count} recorded runs", { count: runs.length })}
        </span>
      </div>
      {job && taskId && (
        <OperationJobCard taskId={taskId} initial={job} onTerminal={() => setHistoryKey((k) => k + 1)} />
      )}
      {error && (
        <div className="rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-red-600 text-xs dark:text-red-400">
          {error}
        </div>
      )}
      {loading && !loaded ? (
        <div className="py-6 text-center">
          <Spinner className="mx-auto" />
        </div>
      ) : runs.length === 0 && loaded && !error ? (
        <p className="text-muted-foreground text-sm">
          {t(
            "No verification run has been recorded for this finding. A finding without a recorded run is not evidence of exploitation.",
          )}
        </p>
      ) : (
        <div className="flex flex-col gap-1.5">
          {runs.map((run) => (
            <RunRow key={run.id} run={run} />
          ))}
        </div>
      )}
      {verifyOpen && taskId && (
        <VerifyFindingDialog
          taskId={taskId}
          findingId={findingId}
          vulnClass={vulnClass ?? ""}
          onStarted={setJob}
          onClose={() => setVerifyOpen(false)}
        />
      )}
    </div>
  );

  if (compact) return body;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-emerald-500" />
          {t("Verification history")}
        </CardTitle>
        <CardDescription>
          {t(
            "Recorded automated verification runs, newest first. This is a history of what the backend actually executed; it does not turn an unverified finding into a confirmed one.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent>{body}</CardContent>
    </Card>
  );
}

/** Standalone verification page: pick a finding and inspect its recorded runs. */
export function VerificationWorkbench() {
  const [tasks, setTasks] = React.useState<{ id: string; label: string }[]>([]);
  const [tasksError, setTasksError] = React.useState("");
  const [task, setTask] = React.useState("");
  const [findings, setFindings] = React.useState<{ id: string; label: string; severity: string; vulnClass: string }[]>(
    [],
  );
  const [findingsError, setFindingsError] = React.useState("");
  const [findingId, setFindingId] = React.useState("");
  const [loadingFindings, setLoadingFindings] = React.useState(false);
  const [verifyOpen, setVerifyOpen] = React.useState(false);
  const [job, setJob] = React.useState<OperationJob | null>(null);
  const [historyKey, setHistoryKey] = React.useState(0);

  React.useEffect(() => {
    void api
      .tasks()
      .then((r) => {
        const opts = r.tasks.map((x) => ({ id: x.id, label: x.name || x.description || `#${x.id}` }));
        setTasks(opts);
        setTasksError("");
        if (opts.length > 0) setTask((cur) => cur || opts[0].id);
      })
      .catch((e) => {
        setTasks([]);
        setTasksError(e instanceof Error ? e.message : t("Failed to load"));
      });
  }, []);

  React.useEffect(() => {
    let alive = true;
    if (!task) {
      setFindings([]);
      setFindingId("");
      return;
    }
    setLoadingFindings(true);
    setFindingsError("");
    api
      .findings(task)
      .then((list) => {
        if (!alive) return;
        const opts = list
          .filter((f) => f.finding_id)
          .map((f) => ({
            id: String(f.finding_id),
            label: `${f.name || f.vulnclass} (#${f.finding_id})`,
            severity: f.severity,
            vulnClass: f.vulnclass,
          }));
        setFindings(opts);
        setFindingId(opts[0]?.id ?? "");
      })
      .catch((e) => {
        if (alive) {
          setFindings([]);
          setFindingId("");
          setFindingsError(e instanceof Error ? e.message : t("Failed to load"));
        }
      })
      .finally(() => alive && setLoadingFindings(false));
    return () => {
      alive = false;
    };
  }, [task]);

  return (
    <div className="flex flex-col gap-4">
      <Alert>
        <ShieldCheckIcon />
        <AlertTitle>{t("Verification runs reuse the agent's verify_finding tool")}</AlertTitle>
        <AlertDescription>
          {t(
            "Starting a verification here dispatches the same probe the agent uses, as a tracked job. The backend checks task ownership, derives the baseline from bound proof traffic when you leave it blank, and sends every request through the task's target scope, target gate and egress policy.",
          )}
        </AlertDescription>
      </Alert>
      <div className="flex flex-wrap items-center gap-2">
        <Select value={task} onValueChange={setTask}>
          <SelectTrigger size="sm" className="w-72">
            <SelectValue placeholder={t("Select a task")} />
          </SelectTrigger>
          <SelectContent>
            {tasks.map((x) => (
              <SelectItem key={x.id} value={x.id}>
                {x.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={findingId} onValueChange={setFindingId} disabled={!task || loadingFindings}>
          <SelectTrigger size="sm" className="w-[28rem] max-w-full">
            <SelectValue placeholder={loadingFindings ? t("Loading findings…") : t("Select a finding")} />
          </SelectTrigger>
          <SelectContent>
            {findings.map((x) => (
              <SelectItem key={x.id} value={x.id}>
                [{x.severity}] {x.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {findingId && (
          <Badge variant="secondary" className="font-mono">
            #{findingId}
          </Badge>
        )}
        <Button
          size="sm"
          disabled={!task || !findingId}
          onClick={() => {
            setJob(null);
            setVerifyOpen(true);
          }}
        >
          <PlayIcon /> {t("Verify finding")}
        </Button>
        <span className="text-muted-foreground text-xs">
          {t("{count} findings with a row id in this task", { count: findings.length })}
        </span>
      </div>
      {tasksError && (
        <p className="text-red-600 text-xs dark:text-red-400">
          {t("Could not load tasks")}: {tasksError}
        </p>
      )}
      {findingsError && (
        <p className="text-red-600 text-xs dark:text-red-400">
          {t("Failed to load")}: {findingsError}
        </p>
      )}
      <Separator />
      {job && task && <OperationJobCard taskId={task} initial={job} onTerminal={() => setHistoryKey((k) => k + 1)} />}
      {findingId ? (
        <VerificationHistoryPanel key={findingId} findingId={findingId} reloadKey={historyKey} />
      ) : (
        <Card>
          <CardContent className="flex flex-col items-center gap-2 py-16 text-muted-foreground text-sm">
            <HistoryIcon className="size-6" />
            {t("Choose a task and finding to inspect its recorded verification history.")}
          </CardContent>
        </Card>
      )}
      {verifyOpen && task && findingId && (
        <VerifyFindingDialog
          taskId={task}
          findingId={findingId}
          vulnClass={findings.find((f) => f.id === findingId)?.vulnClass ?? ""}
          onStarted={setJob}
          onClose={() => setVerifyOpen(false)}
        />
      )}
    </div>
  );
}
