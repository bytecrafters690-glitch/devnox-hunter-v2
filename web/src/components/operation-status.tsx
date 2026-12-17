"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  CircleCheckIcon,
  CircleSlashIcon,
  ClockIcon,
  RefreshCwIcon,
  TriangleAlertIcon,
  XIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { type Tone, toneClasses } from "@/lib/status";
import type { OperationJob, OperationKind, OperationStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

// Reusable execution-status surface for every Phase 9 operation. It renders only
// what the backend returned: the durable job row and its redacted result
// summary. It never infers progress percentages the backend did not report.

const STATUS_META: Record<OperationStatus, { label: string; tone: Tone }> = {
  queued: { label: t("Queued"), tone: "amber" },
  running: { label: t("Running"), tone: "blue" },
  completed: { label: t("Completed"), tone: "green" },
  failed: { label: t("Failed"), tone: "red" },
  cancelled: { label: t("Cancelled"), tone: "slate" },
  rejected: { label: t("Rejected"), tone: "red" },
};

export const OPERATION_KIND_LABEL: Record<OperationKind, string> = {
  verify_finding: t("Finding verification"),
  secret_scan: t("Secret scan"),
  dependency_scan: t("Dependency scan"),
  http_sequence: t("HTTP sequence"),
};

export function isOperationTerminal(status: OperationStatus) {
  return status === "completed" || status === "failed" || status === "cancelled" || status === "rejected";
}

export function OperationStatusBadge({ status, className }: { status: OperationStatus; className?: string }) {
  const meta = STATUS_META[status] ?? STATUS_META.queued;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-medium text-xs",
        toneClasses[meta.tone],
        className,
      )}
    >
      {status === "running" && <Spinner className="size-3" />}
      {status === "completed" && <CircleCheckIcon className="size-3" />}
      {status === "failed" || status === "rejected" ? <TriangleAlertIcon className="size-3" /> : null}
      {status === "cancelled" && <CircleSlashIcon className="size-3" />}
      {status === "queued" && <ClockIcon className="size-3" />}
      {meta.label}
    </span>
  );
}

function fmtTime(ts?: string | null) {
  if (!ts) return "—";
  return new Date(ts).toLocaleString(intlLocale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** Polls one job until it reaches a terminal state. */
export function useOperationJob(taskId: string, initial: OperationJob | null, pollMs = 1500) {
  const [job, setJob] = React.useState<OperationJob | null>(initial);
  const [refreshing, setRefreshing] = React.useState(false);

  const refresh = React.useCallback(async () => {
    if (!taskId || !job?.job_id) return;
    setRefreshing(true);
    try {
      setJob(await api.operation(taskId, job.job_id));
    } catch {
      // Keep the last known state; a transient poll failure must not erase it.
    } finally {
      setRefreshing(false);
    }
  }, [taskId, job?.job_id]);

  React.useEffect(() => {
    setJob(initial);
  }, [initial]);

  React.useEffect(() => {
    if (!taskId || !job?.job_id || job.status === undefined || isOperationTerminal(job.status)) return;
    const timer = setInterval(() => {
      void api
        .operation(taskId, job.job_id)
        .then(setJob)
        .catch(() => undefined);
    }, pollMs);
    return () => clearInterval(timer);
  }, [taskId, job?.job_id, job?.status, pollMs]);

  return { job, setJob, refresh, refreshing };
}

/**
 * OperationJobCard shows one operation's lifecycle and safe result. Pass the
 * response of any Phase 9 trigger; it polls until the job is terminal.
 */
export function OperationJobCard({
  taskId,
  initial,
  title,
  onTerminal,
  showResult = true,
  allowCancel = true,
  className,
}: {
  taskId: string;
  initial: OperationJob | null;
  title?: string;
  onTerminal?: (job: OperationJob) => void;
  showResult?: boolean;
  allowCancel?: boolean;
  className?: string;
}) {
  const { job, refresh, setJob, refreshing } = useOperationJob(taskId, initial);
  const [cancelling, setCancelling] = React.useState(false);
  const [cancelError, setCancelError] = React.useState("");
  const firedRef = React.useRef(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: a new job must re-arm the terminal callback.
  React.useEffect(() => {
    firedRef.current = false;
  }, [initial?.job_id]);

  React.useEffect(() => {
    if (job && isOperationTerminal(job.status) && !firedRef.current) {
      firedRef.current = true;
      onTerminal?.(job);
    }
  }, [job, onTerminal]);

  if (!job) return null;

  const cancel = async () => {
    setCancelling(true);
    setCancelError("");
    try {
      setJob(await api.cancelOperation(taskId, job.job_id));
    } catch (e) {
      setCancelError(e instanceof Error ? e.message : t("Failed to cancel"));
    } finally {
      setCancelling(false);
    }
  };

  const terminal = isOperationTerminal(job.status);

  return (
    <Card className={cn("gap-3 p-4", className)}>
      <div className="flex flex-wrap items-center gap-2">
        <OperationStatusBadge status={job.status} />
        <span className="font-medium text-sm">{title ?? OPERATION_KIND_LABEL[job.kind] ?? job.kind}</span>
        <Badge variant="outline" className="font-mono text-[11px]">
          {t("Job #{id}", { id: job.job_id })}
        </Badge>
        {job.target && (
          <code className="max-w-full truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]" title={job.target}>
            {job.target}
          </code>
        )}
        <div className="ml-auto flex items-center gap-1.5">
          <Button size="sm" variant="outline" className="h-7" onClick={() => void refresh()} disabled={refreshing}>
            <RefreshCwIcon className={cn("size-3.5", refreshing && "animate-spin")} />
            {t("Refresh")}
          </Button>
          {!terminal && allowCancel && (
            <Button size="sm" variant="outline" className="h-7" onClick={() => void cancel()} disabled={cancelling}>
              <XIcon className="size-3.5" />
              {t("Cancel")}
            </Button>
          )}
        </div>
      </div>

      <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground tabular-nums">
        <span>
          {t("Created")}: {fmtTime(job.created_at)}
        </span>
        <span>
          {t("Started")}: {fmtTime(job.started_at)}
        </span>
        <span>
          {t("Finished")}: {fmtTime(job.completed_at)}
        </span>
        {job.requested_by && <span>{t("Requested by {name}", { name: job.requested_by })}</span>}
      </div>

      {job.progress && <p className="text-xs">{job.progress}</p>}
      {cancelError && <p className="text-red-600 text-xs dark:text-red-400">{cancelError}</p>}
      {job.error && (
        <div className="whitespace-pre-wrap rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-red-600 text-xs dark:text-red-400">
          {job.error}
        </div>
      )}

      {!terminal && job.status === "running" && (
        <p className="text-muted-foreground text-xs">
          {t("The operation is running on the backend. This page keeps polling; it is safe to leave and come back.")}
        </p>
      )}

      {showResult && terminal && job.result && <OperationResultSummary result={job.result} />}

      <div className="flex flex-wrap items-center gap-3 text-xs">
        <Link
          href={`/function/tasks/detail?id=${job.task_id}`}
          className="inline-flex items-center gap-1 text-primary hover:underline"
        >
          {t("Open task")} <ArrowUpRightIcon className="size-3" />
        </Link>
        {job.kind === "verify_finding" && (
          <Link
            href={`/function/findings/detail?id=${job.target.replace(/^finding:/, "")}`}
            className="inline-flex items-center gap-1 text-primary hover:underline"
          >
            {t("Open finding")} <ArrowUpRightIcon className="size-3" />
          </Link>
        )}
      </div>
    </Card>
  );
}

/**
 * OperationResultSummary renders the backend's redacted summary. Structured
 * "steps" (sequence runs) are rendered by their page, not here.
 */
export function OperationResultSummary({ result }: { result: Record<string, unknown> }) {
  const entries = Object.entries(result).filter(([k]) => k !== "steps" && k !== "finding");
  const finding = result.finding;
  return (
    <div className="flex flex-col gap-1.5">
      <span className="font-medium text-muted-foreground text-xs">{t("Result")}</span>
      {entries.length > 0 && (
        <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs sm:grid-cols-3">
          {entries.map(([k, v]) => (
            <div key={k} className="flex min-w-0 items-baseline justify-between gap-2 rounded-md border px-2 py-1">
              <span className="truncate text-muted-foreground">{k.replace(/_/g, " ")}</span>
              <span className="truncate font-mono text-[11px]" title={formatValue(v)}>
                {formatValue(v)}
              </span>
            </div>
          ))}
        </div>
      )}
      {isRecord(finding) && (
        <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs sm:grid-cols-3">
          {Object.entries(finding).map(([k, v]) => (
            <div
              key={`f-${k}`}
              className="flex min-w-0 items-baseline justify-between gap-2 rounded-md border px-2 py-1"
            >
              <span className="truncate text-muted-foreground">finding {k.replace(/_/g, " ")}</span>
              <span className="truncate font-mono text-[11px]">{formatValue(v)}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function formatValue(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return "—";
  }
}
