"use client";

import * as React from "react";

import { CoinsIcon, GaugeIcon, InfoIcon, RefreshCwIcon } from "lucide-react";

import { TaskBudgetCard } from "@/components/task-budget-card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ModelTokenStat, Task, UsageStats } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtTokens(n: number): string {
  if (!Number.isFinite(n)) return "—";
  if (n >= 1_000_000_000) return (n / 1_000_000_000).toFixed(1) + "B";
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(n >= 10000 ? 0 : 1) + "k";
  return String(n);
}

function cacheHitRate(cacheRead: number, input: number): string {
  if (input <= 0) return "—";
  return Math.round((cacheRead / input) * 100) + "%";
}

function fmtCost(v: number | null | undefined): string {
  if (v == null) return "—";
  return "€" + v.toFixed(2);
}

function taskLabel(task: Task): string {
  const title = task.name?.trim() || task.description?.trim() || t("Untitled task");
  return `#${task.id} · ${title}`;
}

export default function AIUsagePage() {
  const [usage, setUsage] = React.useState<UsageStats | null>(null);
  const [usageError, setUsageError] = React.useState("");
  const [usageLoading, setUsageLoading] = React.useState(true);

  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [tasksError, setTasksError] = React.useState("");
  const [taskId, setTaskId] = React.useState("");
  const [models, setModels] = React.useState<ModelTokenStat[] | null>(null);
  const [modelsError, setModelsError] = React.useState("");
  const [modelsLoading, setModelsLoading] = React.useState(false);

  const loadUsage = React.useCallback(async () => {
    setUsageLoading(true);
    try {
      setUsage(await api.usageStats(365));
      setUsageError("");
    } catch (e) {
      setUsageError(e instanceof Error ? e.message : t("Usage unavailable"));
    } finally {
      setUsageLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadUsage();
    api
      .tasks()
      .then((r) => {
        setTasks(r.tasks);
        setTasksError("");
        const preferred = r.active && r.tasks.some((x) => x.id === r.active) ? r.active : r.tasks[0]?.id;
        if (preferred) setTaskId(preferred);
      })
      .catch((e) => {
        setTasks([]);
        setTasksError(e instanceof Error ? e.message : t("Failed to load"));
      });
  }, [loadUsage]);

  React.useEffect(() => {
    if (!taskId) {
      setModels(null);
      return;
    }
    let alive = true;
    setModelsLoading(true);
    setModelsError("");
    api
      .tokensByModel(taskId)
      .then((r) => alive && setModels(r.models))
      .catch((e) => {
        if (!alive) return;
        setModels(null);
        setModelsError(e instanceof Error ? e.message : t("Usage unavailable"));
      })
      .finally(() => alive && setModelsLoading(false));
    return () => {
      alive = false;
    };
  }, [taskId]);

  const profileRows = (usage?.by_profile ?? [])
    .slice()
    .sort((a, b) => b.input_tokens + b.output_tokens - (a.input_tokens + a.output_tokens));

  const totals = profileRows.reduce(
    (acc, p) => {
      acc.calls += p.calls;
      acc.input += p.input_tokens;
      acc.output += p.output_tokens;
      acc.cacheRead += p.cache_read_tokens;
      acc.cacheWrite += p.cache_write_tokens;
      if (p.cost_eur != null) acc.cost += p.cost_eur;
      return acc;
    },
    { calls: 0, input: 0, output: 0, cacheRead: 0, cacheWrite: 0, cost: 0 },
  );

  const modelTotals = (models ?? []).reduce(
    (acc, m) => {
      acc.calls += m.calls;
      acc.input += m.input_tokens;
      acc.output += m.output_tokens;
      acc.cacheRead += m.cache_read_tokens;
      acc.cacheWrite += m.cache_write_tokens;
      return acc;
    },
    { calls: 0, input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4 pb-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <GaugeIcon className="h-5 w-5 text-sky-500" />
          <h1 className="text-xl font-semibold tracking-tight">{t("AI usage & budgets")}</h1>
        </div>
        <Button size="sm" variant="outline" onClick={() => void loadUsage()} disabled={usageLoading}>
          <RefreshCwIcon className={cn(usageLoading && "animate-spin")} /> {t("Refresh global usage")}
        </Button>
      </div>

      <Alert>
        <InfoIcon />
        <AlertTitle>{t("The backend is authoritative")}</AlertTitle>
        <AlertDescription>
          {t(
            "Token spend comes from the always-on llm_usage ledger. Budget limits are configured through environment variables and enforced by the engine; they cannot be changed from this page. Per-tool call or network limits are not exposed by an HTTP API, so none are shown.",
          )}
        </AlertDescription>
      </Alert>

      {/* Global usage by LLM profile */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <CoinsIcon className="size-4 text-amber-500" /> {t("Global usage by profile")}
          </CardTitle>
          <CardDescription>
            {t("All recorded LLM calls in the last 365 days, aggregated per profile in the llm_usage ledger.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {usageError && (
            <div className="rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
              {t("Global usage unavailable: {error}", { error: usageError })}
            </div>
          )}
          {usageLoading && !usage ? (
            <Spinner className="mx-auto size-5 text-muted-foreground" />
          ) : profileRows.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No token usage recorded yet.")}</p>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                <Metric label={t("Calls")} value={String(totals.calls)} />
                <Metric label={t("Input tokens")} value={fmtTokens(totals.input)} />
                <Metric label={t("Output tokens")} value={fmtTokens(totals.output)} />
                <Metric label={t("Recorded cost")} value={fmtCost(totals.cost)} />
              </div>
              <div className="overflow-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("Profile")}</TableHead>
                      <TableHead className="text-right">{t("Calls")}</TableHead>
                      <TableHead className="text-right">{t("Tasks")}</TableHead>
                      <TableHead className="text-right">{t("Input")}</TableHead>
                      <TableHead className="text-right">{t("Output")}</TableHead>
                      <TableHead className="text-right">{t("Cache read")}</TableHead>
                      <TableHead className="text-right">{t("Cache write")}</TableHead>
                      <TableHead className="text-right">{t("Cost")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {profileRows.map((p) => (
                      <TableRow key={p.profile_name}>
                        <TableCell className="font-medium">{p.profile_name || t("Default")}</TableCell>
                        <TableCell className="text-right tabular-nums">{p.calls}</TableCell>
                        <TableCell className="text-right tabular-nums">{p.tasks}</TableCell>
                        <TableCell className="text-right tabular-nums">{fmtTokens(p.input_tokens)}</TableCell>
                        <TableCell className="text-right tabular-nums">{fmtTokens(p.output_tokens)}</TableCell>
                        <TableCell className="text-right tabular-nums">{fmtTokens(p.cache_read_tokens)}</TableCell>
                        <TableCell className="text-right tabular-nums">{fmtTokens(p.cache_write_tokens)}</TableCell>
                        <TableCell className="text-right tabular-nums">{fmtCost(p.cost_eur)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <p className="text-muted-foreground text-[11px]">
                {t("Cost is shown only for profiles that have prices configured; an em dash means no price is set.")}
              </p>
            </>
          )}
        </CardContent>
      </Card>

      {/* Per-task budget + model usage */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-3 space-y-0">
          <div className="space-y-1">
            <CardTitle className="text-base">{t("Task budget & model usage")}</CardTitle>
            <CardDescription>
              {t("Limits, remaining budget and per-model spend for one task, as reported by the backend.")}
            </CardDescription>
          </div>
          <div className="min-w-64">
            {tasksError ? (
              <span className="text-red-600 text-xs dark:text-red-400" title={tasksError}>
                {t("Could not load tasks")}
              </span>
            ) : tasks.length === 0 ? (
              <span className="text-muted-foreground text-xs">{t("No tasks available")}</span>
            ) : (
              <Select value={taskId} onValueChange={setTaskId}>
                <SelectTrigger size="sm" className="w-full">
                  <SelectValue placeholder={t("Select a task")} />
                </SelectTrigger>
                <SelectContent>
                  {tasks.map((task) => (
                    <SelectItem key={task.id} value={task.id}>
                      {taskLabel(task)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {taskId ? (
            <>
              <TaskBudgetCard taskId={taskId} compact />
              <div className="flex flex-col gap-2">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-medium">{t("Per-model usage (this task)")}</h3>
                  {models && <Badge variant="secondary">{t("{count} models", { count: models.length })}</Badge>}
                </div>
                {modelsError && (
                  <div className="rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
                    {t("Model usage unavailable: {error}", { error: modelsError })}
                  </div>
                )}
                {modelsLoading && !models ? (
                  <Spinner className="mx-auto size-5 text-muted-foreground" />
                ) : models && models.length === 0 ? (
                  <p className="text-muted-foreground text-sm">{t("No token usage recorded for this task yet.")}</p>
                ) : models ? (
                  <div className="overflow-auto">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("Model")}</TableHead>
                          <TableHead className="text-right">{t("Calls")}</TableHead>
                          <TableHead className="text-right">{t("Input")}</TableHead>
                          <TableHead className="text-right">{t("Output")}</TableHead>
                          <TableHead className="text-right">{t("Cache read")}</TableHead>
                          <TableHead className="text-right">{t("Cache write")}</TableHead>
                          <TableHead className="text-right">{t("Cache hit")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {models.map((m) => (
                          <TableRow key={m.model}>
                            <TableCell className="font-mono text-xs">{m.model}</TableCell>
                            <TableCell className="text-right tabular-nums">{m.calls}</TableCell>
                            <TableCell className="text-right tabular-nums">{fmtTokens(m.input_tokens)}</TableCell>
                            <TableCell className="text-right tabular-nums">{fmtTokens(m.output_tokens)}</TableCell>
                            <TableCell className="text-right tabular-nums">{fmtTokens(m.cache_read_tokens)}</TableCell>
                            <TableCell className="text-right tabular-nums">{fmtTokens(m.cache_write_tokens)}</TableCell>
                            <TableCell className="text-right tabular-nums">
                              {cacheHitRate(m.cache_read_tokens, m.input_tokens)}
                            </TableCell>
                          </TableRow>
                        ))}
                        <TableRow className="font-medium">
                          <TableCell>{t("Total")}</TableCell>
                          <TableCell className="text-right tabular-nums">{modelTotals.calls}</TableCell>
                          <TableCell className="text-right tabular-nums">{fmtTokens(modelTotals.input)}</TableCell>
                          <TableCell className="text-right tabular-nums">{fmtTokens(modelTotals.output)}</TableCell>
                          <TableCell className="text-right tabular-nums">{fmtTokens(modelTotals.cacheRead)}</TableCell>
                          <TableCell className="text-right tabular-nums">{fmtTokens(modelTotals.cacheWrite)}</TableCell>
                          <TableCell className="text-right tabular-nums">
                            {cacheHitRate(modelTotals.cacheRead, modelTotals.input)}
                          </TableCell>
                        </TableRow>
                      </TableBody>
                    </Table>
                  </div>
                ) : null}
              </div>
            </>
          ) : (
            <p className="text-muted-foreground text-sm">{t("Select a task to see its budget and model usage.")}</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border px-3 py-2">
      <div className="text-muted-foreground text-[11px]">{label}</div>
      <div className="text-lg font-semibold tabular-nums">{value}</div>
    </div>
  );
}
