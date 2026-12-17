"use client";

import * as React from "react";

import { AlertTriangleIcon, CoinsIcon, GaugeIcon, RefreshCwIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { BudgetDimension, TaskBudget } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtTokens(n: number): string {
  if (!Number.isFinite(n)) return "—";
  if (n >= 1_000_000_000) return (n / 1_000_000_000).toFixed(1) + "B";
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(n >= 10000 ? 0 : 1) + "k";
  return String(n);
}

function dim(value: number | null, kind: "tokens" | "turns"): string {
  if (value == null) return t("Unlimited");
  return kind === "tokens" ? fmtTokens(value) : String(value);
}

function usedPct(spent: number, limit: number | null): number | null {
  if (limit == null || limit <= 0) return null;
  return Math.min(100, Math.max(0, Math.round((spent / limit) * 100)));
}

function DimensionRow({
  label,
  spent,
  limit,
  unit,
}: {
  label: string;
  spent: number;
  limit: number | null;
  unit: "tokens" | "turns";
}) {
  const pct = usedPct(spent, limit);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-baseline justify-between gap-2 text-sm">
        <span className="text-muted-foreground">{label}</span>
        <span className="tabular-nums">
          <span className="font-semibold">{unit === "tokens" ? fmtTokens(spent) : spent}</span>
          <span className="text-muted-foreground"> / {dim(limit, unit)}</span>
        </span>
      </div>
      <Progress value={pct ?? 0} className={cn(pct == null && "opacity-40")} />
    </div>
  );
}

/**
 * TaskBudgetCard shows the backend's configured task budget and the spend the
 * enforcement layer sees. Limits are environment-only; there is deliberately no
 * control here to change them from the UI.
 */
export function TaskBudgetCard({ taskId, compact = false }: { taskId: string; compact?: boolean }) {
  const [budget, setBudget] = React.useState<TaskBudget | null>(null);
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [live, setLive] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const next = await api.taskBudget(taskId);
      setBudget(next);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Budget unavailable"));
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    setLive(true);
    void load();
    const stop = setVisibleInterval(() => void load(), 5000);
    return () => {
      setLive(false);
      stop();
    };
  }, [load]);

  const remaining: BudgetDimension | null = budget?.remaining ?? null;
  const exhausted = budget?.exhausted ?? false;

  const body = (
    <div className="flex flex-col gap-3">
      {error && !budget && (
        <div className="rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
          {error}
        </div>
      )}
      {budget && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            {budget.configured ? (
              <Badge variant="secondary">{t("Budget configured (environment)")}</Badge>
            ) : (
              <Badge variant="outline">{t("No budget configured")}</Badge>
            )}
            {exhausted && (
              <Badge variant="destructive" className="gap-1">
                <AlertTriangleIcon className="size-3" /> {t("Budget exhausted")}
              </Badge>
            )}
            {budget.ledger_live ? (
              <Badge variant="outline">{t("Live meter")}</Badge>
            ) : (
              <Badge variant="outline">{t("Restored from usage ledger")}</Badge>
            )}
            {budget.configured && (
              <Badge variant={budget.dispatch_allowed ? "secondary" : "destructive"}>
                {budget.dispatch_allowed ? t("New workers allowed") : t("No new workers")}
              </Badge>
            )}
            {budget.at_wrapup_reserve && (
              <Badge variant="outline" className="text-amber-600 dark:text-amber-400">
                {t("At wrap-up reserve")}
              </Badge>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <DimensionRow
              label={t("Task tokens")}
              spent={budget.spent.tokens}
              limit={budget.limits.tokens}
              unit="tokens"
            />
            <DimensionRow label={t("Task turns")} spent={budget.spent.turns} limit={budget.limits.turns} unit="turns" />
          </div>

          {budget.configured && (
            <div className="text-muted-foreground grid grid-cols-2 gap-x-6 gap-y-1 text-xs sm:grid-cols-4">
              <span>
                {t("Tokens remaining")}{" "}
                <span className="text-foreground font-semibold tabular-nums">
                  {dim(remaining?.tokens ?? null, "tokens")}
                </span>
              </span>
              <span>
                {t("Turns remaining")}{" "}
                <span className="text-foreground font-semibold tabular-nums">
                  {dim(remaining?.turns ?? null, "turns")}
                </span>
              </span>
              <span>
                {t("Intent tokens limit")}{" "}
                <span className="text-foreground font-semibold tabular-nums">
                  {dim(budget.intent_limits.tokens, "tokens")}
                </span>
              </span>
              <span>
                {t("Intent turns limit")}{" "}
                <span className="text-foreground font-semibold tabular-nums">
                  {dim(budget.intent_limits.turns, "turns")}
                </span>
              </span>
            </div>
          )}

          <p className="text-muted-foreground text-[11px]">
            {t(
              "Limits are read from ARTEX_TASK_BUDGET_TOKENS / ARTEX_TASK_BUDGET_TURNS and ARTEX_INTENT_BUDGET_TOKENS / ARTEX_INTENT_BUDGET_TURNS. The backend is authoritative; this card never enforces or edits a budget.",
            )}
          </p>
        </>
      )}
      {!budget && loading && <div className="text-muted-foreground text-xs">{t("Loading budget…")}</div>}
    </div>
  );

  if (compact) return body;

  return (
    <Card>
      <CardHeader className="flex-row items-start justify-between gap-2 space-y-0">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2 text-base">
            <GaugeIcon className="size-4 text-sky-500" />
            {t("AI budget & usage")}
          </CardTitle>
          <CardDescription>
            {t("Token and turn budget for this task, and what the enforcement layer has spent.")}
          </CardDescription>
        </div>
        <Button size="sm" variant="ghost" className="h-7 px-2" disabled={loading} onClick={() => void load()}>
          <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          {t("Refresh")}
        </Button>
      </CardHeader>
      <CardContent>
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <CoinsIcon className="size-3.5" />
          <span>{t("Spend is read from the always-on usage ledger.")}</span>
          <span className="ml-auto inline-flex items-center gap-1">
            <span className={cn("size-1.5 rounded-full", live ? "bg-emerald-500" : "bg-muted-foreground")} />
            {live ? t("polling") : t("paused")}
          </span>
        </div>
        <div className="mt-3">{body}</div>
      </CardContent>
    </Card>
  );
}
