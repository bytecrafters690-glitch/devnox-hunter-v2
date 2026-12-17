"use client";

import * as React from "react";

import Link from "next/link";

import {
  ChevronRightIcon,
  CircleCheckIcon,
  CookieIcon,
  EyeIcon,
  Link2Icon,
  ListOrderedIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  TagIcon,
  Trash2Icon,
  TriangleAlertIcon,
} from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { OperationJobCard } from "@/components/operation-status";
import { TablePagination } from "@/components/table-pagination";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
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
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  CommandRecord,
  HTTPSequenceRun,
  HTTPSequenceStepInput,
  HTTPSequenceStepRun,
  OperationJob,
  SavedHTTPSequence,
  SavedHTTPSequenceSpec,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// Safely parsed view of the recorded tool input. Header, body and variable
// VALUES are deliberately dropped here: they can carry credentials, and the
// dashboard must never render them. Only the method, the templated URL and the
// names of declared variables/extractions are kept.
interface SafeStepInput {
  method: string;
  url: string;
  extract: string[];
}

interface SafeSequenceInput {
  steps: SafeStepInput[];
  variableNames: string[];
  timeoutMs?: number;
}

function parseInput(raw: string): SafeSequenceInput {
  try {
    const obj = JSON.parse(raw) as {
      steps?: Array<{ method?: unknown; url?: unknown; extract?: Record<string, unknown> }>;
      variables?: Record<string, unknown>;
      timeout_ms?: unknown;
    };
    const steps: SafeStepInput[] = Array.isArray(obj.steps)
      ? obj.steps.map((s) => ({
          method: typeof s?.method === "string" && s.method ? s.method.toUpperCase() : "GET",
          url: typeof s?.url === "string" ? s.url : "",
          extract: s?.extract && typeof s.extract === "object" ? Object.keys(s.extract) : [],
        }))
      : [];
    const variableNames = obj.variables && typeof obj.variables === "object" ? Object.keys(obj.variables) : [];
    const timeoutMs = typeof obj.timeout_ms === "number" ? obj.timeout_ms : undefined;
    return { steps, variableNames, timeoutMs };
  } catch {
    return { steps: [], variableNames: [] };
  }
}

// parseOutput keeps only the documented StepRun fields; the backend already
// redacts previews and returns variable NAMES (not values).
function parseOutput(raw: string): HTTPSequenceRun | null {
  try {
    const obj = JSON.parse(raw) as Partial<HTTPSequenceRun> & { steps?: unknown };
    if (!obj || typeof obj !== "object" || !Array.isArray(obj.steps)) return null;
    const steps: HTTPSequenceStepRun[] = obj.steps.map((s) => {
      const step = s as Partial<HTTPSequenceStepRun>;
      return {
        index: typeof step.index === "number" ? step.index : 0,
        method: typeof step.method === "string" ? step.method : "",
        url: typeof step.url === "string" ? step.url : "",
        status: typeof step.status === "number" ? step.status : undefined,
        duration_ms: typeof step.duration_ms === "number" ? step.duration_ms : undefined,
        content_type: typeof step.content_type === "string" ? step.content_type : undefined,
        location: typeof step.location === "string" ? step.location : undefined,
        body_bytes: typeof step.body_bytes === "number" ? step.body_bytes : 0,
        body_truncated: step.body_truncated === true,
        preview: typeof step.preview === "string" ? step.preview : undefined,
        cookies_set: Array.isArray(step.cookies_set) ? step.cookies_set.filter((v) => typeof v === "string") : [],
        extracted: Array.isArray(step.extracted) ? step.extracted.filter((v) => typeof v === "string") : [],
        traffic_id: typeof step.traffic_id === "string" ? step.traffic_id : undefined,
        recorded: step.recorded === true,
        error: typeof step.error === "string" ? step.error : undefined,
      };
    });
    return {
      completed: obj.completed === true,
      steps,
      variables: Array.isArray(obj.variables) ? obj.variables.filter((v) => typeof v === "string") : [],
      stopped_at: typeof obj.stopped_at === "number" ? obj.stopped_at : undefined,
      error: typeof obj.error === "string" ? obj.error : undefined,
    };
  } catch {
    return null;
  }
}

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString(intlLocale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function statusTone(code?: number): string {
  if (code === undefined) return "text-muted-foreground";
  if (code >= 500) return "text-red-600 dark:text-red-400";
  if (code >= 400) return "text-amber-600 dark:text-amber-400";
  if (code >= 300) return "text-blue-600 dark:text-blue-400";
  return "text-emerald-600 dark:text-emerald-400";
}

interface SequenceRow {
  record: CommandRecord;
  input: SafeSequenceInput;
  output: HTTPSequenceRun | null;
}

const PAGE_SIZES = [25, 50, 100];

export default function HttpSequencesPage() {
  const [page, setPage] = React.useState(1);
  const [size, setSize] = React.useState(25);
  const [taskFilter, setTaskFilter] = React.useState("");
  const [rows, setRows] = React.useState<SequenceRow[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [selected, setSelected] = React.useState<SequenceRow | null>(null);
  const [reloadKey, setReloadKey] = React.useState(0);

  // Saved sequences (Phase 9): created and dispatched through the dashboard.
  const [tasks, setTasks] = React.useState<{ id: string; label: string }[]>([]);
  const [tasksError, setTasksError] = React.useState("");
  const [seqTask, setSeqTask] = React.useState("");
  const [saved, setSaved] = React.useState<SavedHTTPSequence[]>([]);
  const [savedLoading, setSavedLoading] = React.useState(false);
  const [savedError, setSavedError] = React.useState("");
  const [createOpen, setCreateOpen] = React.useState(false);
  const [viewSeq, setViewSeq] = React.useState<SavedHTTPSequence | null>(null);
  const [runSeq, setRunSeq] = React.useState<SavedHTTPSequence | null>(null);
  const [deleteSeq, setDeleteSeq] = React.useState<SavedHTTPSequence | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [job, setJob] = React.useState<OperationJob | null>(null);

  React.useEffect(() => {
    void api
      .tasks()
      .then((r) => {
        const opts = r.tasks.map((x) => ({ id: x.id, label: x.name || x.description || `#${x.id}` }));
        setTasks(opts);
        setTasksError("");
        if (opts.length > 0) setSeqTask((cur) => cur || opts[0].id);
      })
      .catch((e) => {
        setTasks([]);
        setTasksError(e instanceof Error ? e.message : t("Failed to load"));
      });
  }, []);

  const loadSaved = React.useCallback(async () => {
    if (!seqTask) {
      setSaved([]);
      return;
    }
    setSavedLoading(true);
    setSavedError("");
    try {
      setSaved(await api.httpSequences(seqTask));
    } catch (e) {
      setSaved([]);
      setSavedError(e instanceof Error ? e.message : t("Failed to load"));
    } finally {
      setSavedLoading(false);
    }
  }, [seqTask]);

  React.useEffect(() => {
    void loadSaved();
  }, [loadSaved]);

  const removeSequence = async () => {
    if (!deleteSeq || !seqTask) return;
    setDeleting(true);
    try {
      await api.deleteHTTPSequence(seqTask, deleteSeq.id);
      setDeleteSeq(null);
      await loadSaved();
    } catch {
      // Keep the dialog open; loadSaved below reports the current server state.
    } finally {
      setDeleting(false);
    }
  };

  // biome-ignore lint/correctness/useExhaustiveDependencies: filter changes intentionally reset the page.
  React.useEffect(() => {
    setPage(1);
  }, [taskFilter, size]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey is the manual refresh trigger.
  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    setError("");
    api
      .commands({ task: taskFilter || undefined, q: "http_sequence", page: page - 1, size })
      .then((r) => {
        if (!alive) return;
        const mapped = (r.commands ?? [])
          .filter((c) => c.tool === "http_sequence")
          .map((record) => ({
            record,
            input: parseInput(record.command),
            output: parseOutput(record.output),
          }));
        setRows(mapped);
        setTotal(r.total ?? 0);
      })
      .catch((e) => {
        if (!alive) return;
        setRows([]);
        setTotal(0);
        setError(e instanceof Error ? e.message : t("Failed to load"));
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [page, size, taskFilter, reloadKey]);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <ListOrderedIcon className="h-5 w-5 text-teal-500" />
          <h1 className="font-semibold text-xl tracking-tight">{t("HTTP sequences")}</h1>
          <Badge variant="secondary">{total}</Badge>
        </div>
        <Button size="sm" variant="outline" onClick={() => setReloadKey((k) => k + 1)} disabled={loading}>
          <RefreshCwIcon className={cn(loading && "animate-spin")} /> {t("Refresh")}
        </Button>
      </div>

      <Alert>
        <ListOrderedIcon />
        <AlertTitle>{t("Sequences run the same agent tool, as a tracked job")}</AlertTitle>
        <AlertDescription>
          {t(
            "A saved sequence dispatches the existing http_sequence tool: one cookie jar, steps in order, every request through the task's target gate and egress policy. Each step is recorded as traffic evidence. Saved specs are sealed at rest; header values, bodies and extracted/cookie values are never displayed here.",
          )}
        </AlertDescription>
      </Alert>

      <Card className="gap-3 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="font-semibold text-sm">{t("Saved sequences")}</h2>
          <Select value={seqTask} onValueChange={setSeqTask}>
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
          <Button size="sm" variant="outline" onClick={() => void loadSaved()} disabled={savedLoading}>
            <RefreshCwIcon className={cn("size-3.5", savedLoading && "animate-spin")} /> {t("Refresh")}
          </Button>
          <Button size="sm" className="ml-auto" onClick={() => setCreateOpen(true)} disabled={!seqTask}>
            <PlusIcon /> {t("New sequence")}
          </Button>
        </div>

        {tasksError && (
          <div className="rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-red-600 text-xs dark:text-red-400">
            {t("Could not load tasks")}: {tasksError}
          </div>
        )}

        {savedError && (
          <div className="rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-red-600 text-xs dark:text-red-400">
            {savedError}
          </div>
        )}

        {savedLoading && saved.length === 0 ? (
          <div className="py-4 text-center">
            <Spinner className="mx-auto size-4 text-muted-foreground" />
          </div>
        ) : saved.length === 0 ? (
          <p className="text-muted-foreground text-xs">
            {seqTask ? t("No saved sequence in this task yet.") : t("Select a task to see its saved sequences.")}
          </p>
        ) : (
          <div className="flex flex-col divide-y rounded-md border">
            {saved.map((seq) => (
              <div key={seq.id} className="flex flex-wrap items-center gap-2 px-3 py-2">
                <span className="font-medium text-sm">{seq.name}</span>
                <Badge variant="outline">{t("{count} steps", { count: seq.step_count })}</Badge>
                {seq.hosts && seq.hosts.length > 0 && (
                  <span className="max-w-72 truncate text-muted-foreground text-xs" title={seq.hosts.join(", ")}>
                    {seq.hosts.join(", ")}
                  </span>
                )}
                <span className="text-muted-foreground text-xs tabular-nums">{fmtTime(seq.updated_at)}</span>
                <div className="ml-auto flex items-center gap-1.5">
                  <Button size="sm" variant="outline" className="h-7" onClick={() => setViewSeq(seq)}>
                    <EyeIcon className="size-3.5" /> {t("View")}
                  </Button>
                  <Button size="sm" className="h-7" onClick={() => setRunSeq(seq)}>
                    <PlayIcon className="size-3.5" /> {t("Run")}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-red-600 dark:text-red-400"
                    onClick={() => setDeleteSeq(seq)}
                  >
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {job && (
        <>
          <OperationJobCard
            taskId={job.task_id}
            initial={job}
            title={t("HTTP sequence run")}
            showResult={false}
            onTerminal={() => setReloadKey((k) => k + 1)}
          />
          <SequenceRunResult result={job.result} taskId={job.task_id} />
        </>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Input
          placeholder={t("Task ID")}
          inputMode="numeric"
          className="h-8 w-32"
          value={taskFilter}
          onChange={(e) => setTaskFilter(e.target.value.replace(/\D/g, ""))}
        />
        <span className="text-muted-foreground text-xs">
          {t("Only executions of the http_sequence tool are listed. This history is read-only.")}
        </span>
      </div>

      <Card className="min-h-0 flex-1 overflow-hidden py-0">
        <div className="overflow-auto">
          <Table className="min-w-[62rem]">
            <TableHeader className="sticky top-0 z-10 bg-card">
              <TableRow>
                <TableHead className="w-8" />
                <TableHead className="w-36">{t("Time")}</TableHead>
                <TableHead className="w-20">{t("Task")}</TableHead>
                <TableHead className="w-28">{t("Worker")}</TableHead>
                <TableHead className="w-24">{t("Steps")}</TableHead>
                <TableHead>{t("Outcome")}</TableHead>
                <TableHead className="w-32">{t("Recorded")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="py-12 text-center">
                    <Spinner className="mx-auto size-5 text-muted-foreground" />
                  </TableCell>
                </TableRow>
              ) : error ? (
                <TableRow>
                  <TableCell colSpan={7} className="py-12 text-center text-destructive text-sm">
                    {t("Failed to load: {error}", { error })}
                  </TableCell>
                </TableRow>
              ) : rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="py-12 text-center text-muted-foreground text-sm">
                    {t("No http_sequence runs recorded yet")}
                  </TableCell>
                </TableRow>
              ) : (
                rows.map((row) => {
                  const out = row.output;
                  const stepCount = out?.steps.length ?? row.input.steps.length;
                  const recorded = out?.steps.filter((s) => s.recorded).length ?? 0;
                  return (
                    <TableRow key={row.record.id} className="cursor-pointer" onClick={() => setSelected(row)}>
                      <TableCell>
                        <ChevronRightIcon className="size-4 text-muted-foreground" />
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs tabular-nums">
                        {fmtTime(row.record.created_at)}
                      </TableCell>
                      <TableCell className="font-mono text-muted-foreground text-xs">
                        #{row.record.exploration_id}
                      </TableCell>
                      <TableCell className="text-xs">{row.record.worker}</TableCell>
                      <TableCell className="text-xs tabular-nums">{stepCount}</TableCell>
                      <TableCell>
                        <OutcomeBadge record={row.record} output={out} />
                      </TableCell>
                      <TableCell>
                        <Badge variant={recorded > 0 ? "secondary" : "outline"}>
                          {t("{count} steps", { count: recorded })}
                        </Badge>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </div>
        <TablePagination
          page={page}
          pageSize={size}
          total={total}
          pageSizeOptions={PAGE_SIZES}
          onPageChange={setPage}
          onPageSizeChange={setSize}
        />
      </Card>

      <SequenceSheet row={selected} onClose={() => setSelected(null)} />

      {createOpen && seqTask && (
        <CreateSequenceDialog
          taskId={seqTask}
          onCreated={() => {
            setCreateOpen(false);
            void loadSaved();
          }}
          onClose={() => setCreateOpen(false)}
        />
      )}
      {viewSeq && seqTask && <ViewSequenceSheet taskId={seqTask} sequence={viewSeq} onClose={() => setViewSeq(null)} />}
      {runSeq && seqTask && (
        <RunSequenceDialog taskId={seqTask} sequence={runSeq} onStarted={setJob} onClose={() => setRunSeq(null)} />
      )}
      <Dialog open={deleteSeq !== null} onOpenChange={(open) => !open && setDeleteSeq(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t("Delete sequence")}</DialogTitle>
            <DialogDescription>
              {t('Delete the saved sequence "{name}"? Recorded runs and their traffic evidence are kept.', {
                name: deleteSeq?.name ?? "",
              })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteSeq(null)} disabled={deleting}>
              {t("Cancel")}
            </Button>
            <Button variant="destructive" onClick={() => void removeSequence()} disabled={deleting}>
              {deleting ? <Spinner /> : <Trash2Icon />} {t("Delete")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

/** Maps the backend's sanitized sequence result back into the typed step view. */
function sequenceResultFromJob(result?: Record<string, unknown> | null): HTTPSequenceRun | null {
  if (!result || !Array.isArray(result.steps)) return null;
  const steps: HTTPSequenceStepRun[] = result.steps.map((raw) => {
    const s = (raw ?? {}) as Record<string, unknown>;
    const str = (k: string) => (typeof s[k] === "string" ? (s[k] as string) : undefined);
    const num = (k: string) => (typeof s[k] === "number" ? (s[k] as number) : undefined);
    return {
      index: num("index") ?? 0,
      method: str("method") ?? "",
      url: str("url") ?? "",
      status: num("status"),
      duration_ms: num("duration_ms"),
      content_type: str("content_type"),
      location: str("location"),
      body_bytes: num("body_bytes") ?? 0,
      body_truncated: s.body_truncated === true,
      preview: str("preview"),
      cookies_set: Array.isArray(s.cookies_set) ? s.cookies_set.filter((v): v is string => typeof v === "string") : [],
      extracted: Array.isArray(s.extracted) ? s.extracted.filter((v): v is string => typeof v === "string") : [],
      traffic_id: str("traffic_id"),
      recorded: s.recorded === true,
      error: str("error"),
    };
  });
  return {
    completed: result.completed === true,
    steps,
    variables: Array.isArray(result.variables)
      ? result.variables.filter((v): v is string => typeof v === "string")
      : [],
    stopped_at: typeof result.stopped_at === "number" ? result.stopped_at : undefined,
    error: typeof result.error === "string" ? result.error : undefined,
  };
}

/** Step-by-step result of a dashboard-run sequence, with traffic evidence ids. */
function SequenceRunResult({ result, taskId }: { result?: Record<string, unknown> | null; taskId: string }) {
  const run = sequenceResultFromJob(result);
  if (!run) return null;
  return (
    <Card className="gap-3 p-4">
      <div className="flex flex-wrap items-center gap-2">
        {run.completed ? (
          <span className="inline-flex items-center gap-1.5 text-emerald-600 text-xs dark:text-emerald-400">
            <CircleCheckIcon className="size-3.5" /> {t("Completed")}
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 text-amber-600 text-xs dark:text-amber-400">
            <TriangleAlertIcon className="size-3.5" />
            {run.stopped_at ? t("Stopped at step {n}", { n: run.stopped_at }) : t("Stopped")}
          </span>
        )}
        {run.variables && run.variables.length > 0 && (
          <span className="text-muted-foreground text-xs">
            {t("Variable names only: {names}", { names: run.variables.join(", ") })}
          </span>
        )}
        <Link href="/function/traffic" className="ml-auto text-primary text-xs hover:underline">
          {t("Open traffic")}
        </Link>
      </div>
      {run.error && <p className="text-red-600 text-xs dark:text-red-400">{run.error}</p>}
      <div className="flex flex-col gap-2">
        {run.steps.map((step) => (
          <div key={`${step.index}-${step.method}-${step.url}`} className="rounded-md border px-3 py-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="secondary" className="font-mono">
                {step.index}
              </Badge>
              <span className="font-mono font-semibold text-xs">{step.method || "GET"}</span>
              <span className="min-w-0 flex-1 truncate font-mono text-xs" title={step.url}>
                {step.url}
              </span>
              {step.status !== undefined && (
                <span className={cn("font-mono font-semibold text-xs", statusTone(step.status))}>{step.status}</span>
              )}
              {step.duration_ms !== undefined && (
                <span className="text-muted-foreground text-xs tabular-nums">{step.duration_ms} ms</span>
              )}
              {step.recorded ? (
                <Badge variant="secondary">{t("Recorded")}</Badge>
              ) : (
                <Badge variant="outline">{t("Not recorded")}</Badge>
              )}
            </div>
            <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
              <span>
                {t("Body {bytes} bytes", { bytes: step.body_bytes })}
                {step.body_truncated ? ` ${t("(truncated)")}` : ""}
              </span>
              {step.content_type && <span>{step.content_type}</span>}
              {step.cookies_set && step.cookies_set.length > 0 && (
                <span>{t("Cookie names set: {names}", { names: step.cookies_set.join(", ") })}</span>
              )}
              {step.extracted && step.extracted.length > 0 && (
                <span>{t("Extracted variables: {names}", { names: step.extracted.join(", ") })}</span>
              )}
            </div>
            {step.error && <p className="text-red-600 text-xs dark:text-red-400">{step.error}</p>}
            {step.traffic_id && (
              <div className="mt-1 flex items-center gap-2">
                <span className="text-[11px] text-muted-foreground">{t("Traffic evidence")}</span>
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">{step.traffic_id}</code>
                <CopyButton text={step.traffic_id} successMessage={t("Traffic ID copied")} />
              </div>
            )}
          </div>
        ))}
      </div>
      {run.steps.length === 0 && (
        <p className="text-muted-foreground text-xs">{t("The run reported no executed step.")}</p>
      )}
      <Link
        href={`/function/findings?task=${encodeURIComponent(taskId)}`}
        className="text-primary text-xs hover:underline"
      >
        {t("Bind these exchanges to a finding from its Traffic tab.")}
      </Link>
    </Card>
  );
}

const SEQUENCE_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"] as const;

interface DraftStep {
  method: string;
  url: string;
  headersText: string;
  body: string;
  extractText: string;
}

function emptyDraft(): DraftStep {
  return { method: "GET", url: "", headersText: "", body: "", extractText: "" };
}

function parseStringMap(text: string, label: string): Record<string, string> | undefined {
  const trimmed = text.trim();
  if (!trimmed) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error(t("{label} must be a JSON object of strings", { label }));
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(t("{label} must be a JSON object of strings", { label }));
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof v !== "string") throw new Error(t("{label} must be a JSON object of strings", { label }));
    out[k] = v;
  }
  return out;
}

/** Creates a saved sequence; the backend validates it with the tool's own limits. */
function CreateSequenceDialog({
  taskId,
  onCreated,
  onClose,
}: {
  taskId: string;
  onCreated: () => void;
  onClose: () => void;
}) {
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [timeoutMS, setTimeoutMS] = React.useState("15000");
  const [steps, setSteps] = React.useState<DraftStep[]>([emptyDraft()]);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");

  const patchStep = (i: number, patch: Partial<DraftStep>) =>
    setSteps((cur) => cur.map((s, idx) => (idx === i ? { ...s, ...patch } : s)));

  const submit = async () => {
    setError("");
    if (!name.trim()) {
      setError(t("Name is required"));
      return;
    }
    const parsed: HTTPSequenceStepInput[] = [];
    try {
      for (const s of steps) {
        if (!s.url.trim())
          throw new Error(t("Every step needs a URL (http:// or https://; {{name}} templates are allowed)"));
        const step: HTTPSequenceStepInput = { method: s.method, url: s.url.trim() };
        const headers = parseStringMap(s.headersText, t("Headers"));
        if (headers) step.headers = headers;
        if (s.body) step.body = s.body;
        const extract = parseStringMap(s.extractText, t("Extract"));
        if (extract) step.extract = extract;
        parsed.push(step);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return;
    }
    const timeout = Number.parseInt(timeoutMS, 10);
    setSaving(true);
    try {
      await api.createHTTPSequence(taskId, {
        name: name.trim(),
        description: description.trim() || undefined,
        timeout_ms: Number.isFinite(timeout) && timeout > 0 ? timeout : undefined,
        steps: parsed,
      });
      onCreated();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Failed to save the sequence"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("New HTTP sequence")}</DialogTitle>
          <DialogDescription>
            {t(
              "Steps run in order with one cookie jar. {{name}} placeholders are filled from run-time variables or extracted from earlier responses. Header and body values are sealed at rest and never shown back.",
            )}
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-3">
          <div className="grid grid-cols-3 gap-3">
            <div className="col-span-2 flex flex-col gap-1.5">
              <Label htmlFor="seq-name">{t("Name")}</Label>
              <Input id="seq-name" value={name} onChange={(e) => setName(e.target.value)} />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="seq-timeout">{t("Timeout (ms)")}</Label>
              <Input
                id="seq-timeout"
                inputMode="numeric"
                value={timeoutMS}
                onChange={(e) => setTimeoutMS(e.target.value.replace(/\D/g, ""))}
              />
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="seq-desc">{t("Description")}</Label>
            <Input id="seq-desc" value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>

          <div className="flex items-center justify-between">
            <span className="font-medium text-sm">{t("Steps")}</span>
            <Button
              size="sm"
              variant="outline"
              disabled={steps.length >= 20}
              onClick={() => setSteps((cur) => [...cur, emptyDraft()])}
            >
              <PlusIcon /> {t("Add step")}
            </Button>
          </div>

          {steps.map((step, i) => (
            <div key={i} className="flex flex-col gap-2 rounded-md border p-3">
              <div className="flex items-center gap-2">
                <Badge variant="secondary" className="font-mono">
                  {i + 1}
                </Badge>
                <Select value={step.method} onValueChange={(v) => patchStep(i, { method: v })}>
                  <SelectTrigger size="sm" className="w-28">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {SEQUENCE_METHODS.map((m) => (
                      <SelectItem key={m} value={m}>
                        {m}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Input
                  placeholder="https://authorized-target/login"
                  value={step.url}
                  onChange={(e) => patchStep(i, { url: e.target.value })}
                />
                <Button
                  size="sm"
                  variant="outline"
                  className="text-red-600 dark:text-red-400"
                  disabled={steps.length === 1}
                  onClick={() => setSteps((cur) => cur.filter((_, idx) => idx !== i))}
                >
                  <Trash2Icon className="size-3.5" />
                </Button>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="flex flex-col gap-1">
                  <Label className="text-[11px]">{t("Headers (JSON, values may use {{name}})")}</Label>
                  <Textarea
                    rows={2}
                    className="font-mono text-[11px]"
                    value={step.headersText}
                    onChange={(e) => patchStep(i, { headersText: e.target.value })}
                    placeholder={'{"Content-Type":"application/json"}'}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <Label className="text-[11px]">{t("Extract (JSON: name → regexp)")}</Label>
                  <Textarea
                    rows={2}
                    className="font-mono text-[11px]"
                    value={step.extractText}
                    onChange={(e) => patchStep(i, { extractText: e.target.value })}
                    placeholder={'{"csrf":"name=\\"csrf\\" value=\\"([^\\"]+)\\""}'}
                  />
                </div>
              </div>
              <div className="flex flex-col gap-1">
                <Label className="text-[11px]">{t("Body (optional, may use {{name}})")}</Label>
                <Textarea rows={2} value={step.body} onChange={(e) => patchStep(i, { body: e.target.value })} />
              </div>
            </div>
          ))}

          {error && <p className="text-red-600 text-xs dark:text-red-400">{error}</p>}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={saving}>
            {t("Cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={saving}>
            {saving ? <Spinner /> : null} {saving ? t("Saving…") : t("Save sequence")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** The sealed spec, as the backend allows it to be shown. */
function ViewSequenceSheet({
  taskId,
  sequence,
  onClose,
}: {
  taskId: string;
  sequence: SavedHTTPSequence;
  onClose: () => void;
}) {
  const [spec, setSpec] = React.useState<SavedHTTPSequenceSpec | null>(sequence.spec ?? null);
  const [loading, setLoading] = React.useState(!sequence.spec);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    if (sequence.spec) return;
    api
      .httpSequence(taskId, sequence.id)
      .then((full) => alive && setSpec(full.spec ?? null))
      .catch((e) => alive && setError(e instanceof Error ? e.message : t("Failed to load")))
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [taskId, sequence]);

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="flex w-full flex-col gap-0 overflow-hidden sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>{sequence.name}</SheetTitle>
          <SheetDescription>
            {/* biome-ignore lint/nursery/useNullishCoalescing: an empty description falls back to the step count. */}
            {sequence.description || t("{count} steps · values sealed", { count: sequence.step_count })}
          </SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto px-6 pb-6 text-sm">
          {loading && <Spinner className="mx-auto mt-6" />}
          {error && <p className="text-red-600 text-xs dark:text-red-400">{error}</p>}
          {spec?.unreadable && (
            <p className="text-red-600 text-xs dark:text-red-400">{t("The stored spec could not be read.")}</p>
          )}
          {spec?.steps.map((step, i) => (
            <div key={i} className="flex flex-col gap-1 rounded-md border px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="secondary" className="font-mono">
                  {i + 1}
                </Badge>
                <span className="font-mono font-semibold text-xs">{step.method || "GET"}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-xs" title={step.url}>
                  {step.url}
                </span>
                <span className="text-[11px] text-muted-foreground">
                  {t("Body {bytes} bytes", { bytes: step.body_bytes })}
                </span>
              </div>
              {step.headers.length > 0 && (
                <div className="text-[11px] text-muted-foreground">
                  {t("Headers (values sealed): {names}", { names: step.headers.join(", ") })}
                </div>
              )}
              {step.extract.length > 0 && (
                <div className="text-[11px] text-muted-foreground">
                  {t("Extract: {names}", { names: step.extract.join(", ") })}
                </div>
              )}
            </div>
          ))}
          {spec && !spec.unreadable && spec.steps.length === 0 && (
            <p className="text-muted-foreground text-xs">{t("No steps in this sequence.")}</p>
          )}
          {spec?.timeout_ms ? (
            <Badge variant="outline" className="w-fit">
              {t("Timeout {ms} ms", { ms: spec.timeout_ms })}
            </Badge>
          ) : null}
        </div>
      </SheetContent>
    </Sheet>
  );
}

/** Dispatches a saved sequence with run-time variables; values are never stored. */
function RunSequenceDialog({
  taskId,
  sequence,
  onStarted,
  onClose,
}: {
  taskId: string;
  sequence: SavedHTTPSequence;
  onStarted: (job: OperationJob) => void;
  onClose: () => void;
}) {
  const [variablesText, setVariablesText] = React.useState("{}");
  const [timeoutMS, setTimeoutMS] = React.useState("");
  const [starting, setStarting] = React.useState(false);
  const [error, setError] = React.useState("");

  const submit = async () => {
    setError("");
    let variables: Record<string, string> | undefined;
    try {
      variables = parseStringMap(variablesText, t("Variables"));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return;
    }
    const timeout = Number.parseInt(timeoutMS, 10);
    setStarting(true);
    try {
      const started = await api.runHTTPSequence(taskId, sequence.id, {
        variables,
        timeout_ms: Number.isFinite(timeout) && timeout > 0 ? timeout : undefined,
      });
      onStarted(await api.operation(taskId, started.job_id));
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Failed to start the sequence"));
    } finally {
      setStarting(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("Run {name}", { name: sequence.name })}</DialogTitle>
          <DialogDescription>
            {t(
              "The run needs traffic capture on, so each step is recorded as evidence. Variables are used only for this run and are not stored.",
            )}
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="run-vars">{t("Variables (JSON object of strings)")}</Label>
            <Textarea
              id="run-vars"
              rows={4}
              className="font-mono text-xs"
              value={variablesText}
              onChange={(e) => setVariablesText(e.target.value)}
              placeholder={'{"username":"test-user","password":"…"}'}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="run-timeout">{t("Per-request timeout (ms, optional)")}</Label>
            <Input
              id="run-timeout"
              inputMode="numeric"
              value={timeoutMS}
              onChange={(e) => setTimeoutMS(e.target.value.replace(/\D/g, ""))}
            />
          </div>
          {error && <p className="text-red-600 text-xs dark:text-red-400">{error}</p>}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={starting}>
            {t("Cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={starting}>
            {starting ? <Spinner /> : <PlayIcon />} {starting ? t("Starting…") : t("Run sequence")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function OutcomeBadge({ record, output }: { record: CommandRecord; output: HTTPSequenceRun | null }) {
  if (record.is_error) {
    return (
      <span className="inline-flex items-center gap-1.5 text-red-600 text-xs dark:text-red-400">
        <TriangleAlertIcon className="size-3.5" /> {t("Tool error")}
      </span>
    );
  }
  if (!output) {
    return <span className="text-muted-foreground text-xs">{t("No structured output")}</span>;
  }
  if (output.completed) {
    return (
      <span className="inline-flex items-center gap-1.5 text-emerald-600 text-xs dark:text-emerald-400">
        <CircleCheckIcon className="size-3.5" /> {t("Completed")}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-amber-600 text-xs dark:text-amber-400">
      <TriangleAlertIcon className="size-3.5" />
      {output.stopped_at ? t("Stopped at step {n}", { n: output.stopped_at }) : t("Stopped")}
    </span>
  );
}

function SequenceSheet({ row, onClose }: { row: SequenceRow | null; onClose: () => void }) {
  return (
    <Sheet open={row !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="flex w-full flex-col gap-0 overflow-hidden sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>{row ? t("HTTP sequence #{id}", { id: row.record.id }) : t("HTTP sequence")}</SheetTitle>
          <SheetDescription>
            {row
              ? `${t("Task")} #${row.record.exploration_id} · ${row.record.worker} · ${fmtTime(row.record.created_at)}`
              : ""}
          </SheetDescription>
        </SheetHeader>
        {row && <SequenceDetail row={row} />}
      </SheetContent>
    </Sheet>
  );
}

function SequenceDetail({ row }: { row: SequenceRow }) {
  const { record, input, output } = row;
  const steps: HTTPSequenceStepRun[] | null = output?.steps ?? null;
  // When the tool never ran (or output is missing), fall back to the ordered
  // input steps — never their headers/bodies.
  const planned = input.steps;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-auto px-6 pb-6 text-sm">
      {record.is_error && (
        <Alert variant="destructive">
          <TriangleAlertIcon />
          <AlertTitle>{t("The tool reported an error")}</AlertTitle>
          <AlertDescription>{output?.error || t("See the tool output for details.")}</AlertDescription>
        </Alert>
      )}
      {!record.is_error && output && !output.completed && (
        <Alert>
          <TriangleAlertIcon />
          <AlertTitle>
            {output.stopped_at
              ? t("The sequence stopped at step {n}", { n: output.stopped_at })
              : t("The sequence did not complete")}
          </AlertTitle>
          {output.error ? <AlertDescription>{output.error}</AlertDescription> : null}
        </Alert>
      )}

      <div className="flex flex-wrap items-center gap-2 text-xs">
        <Badge variant="outline">{t("{count} planned steps", { count: planned.length })}</Badge>
        {output && <Badge variant="outline">{t("{count} executed", { count: output.steps.length })}</Badge>}
        {input.timeoutMs ? <Badge variant="outline">{t("Timeout {ms} ms", { ms: input.timeoutMs })}</Badge> : null}
        {input.variableNames.length > 0 && (
          <span className="text-muted-foreground">
            {t("Variable names only: {names}", { names: input.variableNames.join(", ") })}
          </span>
        )}
      </div>

      {steps ? (
        steps.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No steps were executed.")}</p>
        ) : (
          <div className="flex flex-col gap-3">
            {steps.map((step) => (
              <Card key={`${step.index}-${step.method}-${step.url}`} className="gap-2 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="secondary" className="font-mono">
                    {step.index}
                  </Badge>
                  <span className="font-mono font-semibold text-xs">{step.method || "GET"}</span>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs" title={step.url}>
                    {step.url}
                  </span>
                  {step.status !== undefined && (
                    <span className={cn("font-mono font-semibold text-xs", statusTone(step.status))}>
                      {step.status}
                    </span>
                  )}
                  {step.duration_ms !== undefined && (
                    <span className="text-muted-foreground text-xs tabular-nums">{step.duration_ms} ms</span>
                  )}
                  {step.recorded ? (
                    <Badge variant="secondary">{t("Recorded")}</Badge>
                  ) : (
                    <Badge variant="outline">{t("Not recorded")}</Badge>
                  )}
                </div>

                <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                  <span>
                    {t("Body {bytes} bytes", { bytes: step.body_bytes })}
                    {step.body_truncated ? ` ${t("(truncated)")}` : ""}
                  </span>
                  {step.content_type && <span>{step.content_type}</span>}
                  {step.location && (
                    <span className="inline-flex items-center gap-1">
                      <Link2Icon className="size-3" /> {t("Location")}: {step.location}
                    </span>
                  )}
                </div>

                {step.cookies_set && step.cookies_set.length > 0 && (
                  <div className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
                    <CookieIcon className="size-3" />{" "}
                    {t("Cookie names set: {names}", { names: step.cookies_set.join(", ") })}
                  </div>
                )}
                {step.extracted && step.extracted.length > 0 && (
                  <div className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
                    <TagIcon className="size-3" />{" "}
                    {t("Extracted variables: {names}", { names: step.extracted.join(", ") })}
                  </div>
                )}
                {step.error && <p className="text-red-600 text-xs dark:text-red-400">{step.error}</p>}

                {step.traffic_id && (
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] text-muted-foreground">{t("Traffic evidence")}</span>
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">{step.traffic_id}</code>
                    <CopyButton text={step.traffic_id} successMessage={t("Traffic ID copied")} />
                  </div>
                )}

                {step.preview && (
                  <div className="flex flex-col gap-1">
                    <span className="text-[11px] text-muted-foreground">{t("Redacted response preview")}</span>
                    <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded-md bg-muted px-2 py-1.5 font-mono text-[11px]">
                      {step.preview}
                    </pre>
                  </div>
                )}
              </Card>
            ))}
          </div>
        )
      ) : (
        <div className="flex flex-col gap-2">
          <p className="text-muted-foreground text-xs">
            {t("The tool recorded no structured output; showing the planned steps without header/body values.")}
          </p>
          {planned.map((step, index) => (
            <div
              key={`${index}-${step.method}-${step.url}`}
              className="flex flex-wrap items-center gap-2 rounded-md border px-3 py-2"
            >
              <Badge variant="secondary" className="font-mono">
                {index + 1}
              </Badge>
              <span className="font-mono font-semibold text-xs">{step.method}</span>
              <span className="min-w-0 flex-1 truncate font-mono text-xs" title={step.url}>
                {step.url}
              </span>
              {step.extract.length > 0 && (
                <span className="text-[11px] text-muted-foreground">
                  {t("Extract: {names}", { names: step.extract.join(", ") })}
                </span>
              )}
            </div>
          ))}
        </div>
      )}

      <p className="text-muted-foreground text-xs">
        {t("To use these exchanges as proof, bind the traffic IDs to the finding from its Traffic tab.")}{" "}
        <Link href="/function/findings" className="text-primary hover:underline">
          {t("Open findings")}
        </Link>
      </p>
    </div>
  );
}
