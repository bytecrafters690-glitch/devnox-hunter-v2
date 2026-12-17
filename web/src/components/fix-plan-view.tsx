"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  InfoIcon,
  ListChecksIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldCheckIcon,
  WrenchIcon,
} from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { type Tone, toneClasses } from "@/lib/status";
import type { FixPlanAction, FixPlanResult, FixPlanStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATUS_TONE: Record<FixPlanStatus, Tone> = {
  pending_retest: "amber",
  verified_fixed: "green",
  regressed: "red",
  retest_inconclusive: "slate",
};

const STATUS_LABEL: Record<FixPlanStatus, string> = {
  pending_retest: t("Pending retest"),
  verified_fixed: t("Verified fixed"),
  regressed: t("Regressed"),
  retest_inconclusive: t("Retest inconclusive"),
};

function ActionCard({ action }: { action: FixPlanAction }) {
  const [open, setOpen] = React.useState(action.order <= 3);
  const tone = STATUS_TONE[action.status] ?? "slate";
  return (
    <div className="rounded-lg border">
      <button
        type="button"
        className="flex w-full items-start gap-3 px-3 py-2.5 text-left"
        onClick={() => setOpen((v) => !v)}
      >
        {open ? (
          <ChevronDownIcon className="text-muted-foreground mt-0.5 size-4 shrink-0" />
        ) : (
          <ChevronRightIcon className="text-muted-foreground mt-0.5 size-4 shrink-0" />
        )}
        <span className="bg-muted text-muted-foreground flex size-7 shrink-0 items-center justify-center rounded-md font-mono text-xs font-semibold tabular-nums">
          {action.order}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium">{action.title}</span>
            {action.severity && <StatusBadge domain="severity" value={action.severity} />}
            <span className={cn("rounded-md border px-2 py-0.5 text-[11px] font-medium", toneClasses[tone])}>
              {STATUS_LABEL[action.status] ?? action.status}
            </span>
            {action.paths_closed?.length ? (
              <Badge variant="outline" className="text-[11px]">
                {t("closes {count} paths", { count: action.paths_closed.length })}
              </Badge>
            ) : null}
            <span className="text-muted-foreground ml-auto text-[11px] tabular-nums">
              {t("risk")} {action.contextual_risk.toFixed(2)}
            </span>
          </div>
          <div className="text-muted-foreground mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[11px]">
            <span className="font-mono">{action.kind}</span>
            <span>{action.root_cause}</span>
            {action.vuln_class && <span>{action.vuln_class}</span>}
            <span>
              {t("findings")}: {action.findings.map((id) => `#${id}`).join(", ") || "—"}
            </span>
            {action.asset_labels?.length ? <span>{action.asset_labels.join(", ")}</span> : null}
          </div>
        </div>
      </button>

      {open && (
        <div className="grid gap-3 border-t px-3 py-3 lg:grid-cols-2">
          <div>
            <div className="text-muted-foreground mb-1 text-xs font-medium">{t("Recommended steps")}</div>
            <ol className="list-decimal space-y-1 pl-5 text-sm">
              {action.guidance.map((g, i) => (
                <li key={i}>{g}</li>
              ))}
            </ol>
          </div>
          <div className="space-y-2 text-xs">
            <div>
              <div className="text-muted-foreground font-medium">{t("Why this priority")}</div>
              <p className="mt-0.5">{action.why}</p>
            </div>
            <div className="text-muted-foreground flex flex-wrap gap-x-4 gap-y-1">
              <span>
                {t("Compromised paths closed")}:{" "}
                <span className="text-foreground tabular-nums">{action.compromised_paths_closed}</span>
              </span>
              <span>
                {t("Hypothesis paths closed")}:{" "}
                <span className="text-foreground tabular-nums">{action.hypothesis_paths_closed}</span>
              </span>
              {action.assets?.length ? (
                <span>
                  {t("Assets")}: {action.assets.map((a) => `#${a}`).join(", ")}
                </span>
              ) : null}
            </div>
            {action.retests?.length ? (
              <div>
                <div className="text-muted-foreground font-medium">{t("Retest verdicts behind this action")}</div>
                <div className="mt-1 flex flex-wrap gap-1">
                  {action.retests.map((r) => (
                    <Badge key={r.finding_id} variant="outline" className="text-[10px]">
                      #{r.finding_id} {r.verdict || t("no verdict")}
                    </Badge>
                  ))}
                </div>
              </div>
            ) : (
              <p className="text-muted-foreground">
                {t(
                  "No completed retest verdict backs this action; its status stays pending until the backend records one.",
                )}
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * FixPlanView renders the smart fix planner's ordered actions. A plan is advice,
 * not a fix: this view never claims a finding is fixed unless the backend's
 * retest-derived status says verified_fixed, and it offers no fake "mark fixed".
 */
export function FixPlanView({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<FixPlanResult | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [status, setStatus] = React.useState<"all" | FixPlanStatus>("all");
  const [severity, setSeverity] = React.useState("all");
  const [query, setQuery] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const raw = await api.taskFixPlan(taskId);
      // Go encodes nil slices as null; normalize before render.
      setData({
        ...raw,
        actions: raw.actions ?? [],
        skipped: raw.skipped ?? [],
        uncovered_paths: raw.uncovered_paths ?? [],
        notes: raw.notes ?? [],
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Fix plan unavailable"));
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const actions = React.useMemo(() => {
    if (!data) return [];
    const q = query.trim().toLowerCase();
    return data.actions.filter((a) => {
      if (status !== "all" && a.status !== status) return false;
      if (severity !== "all" && a.severity !== severity) return false;
      if (!q) return true;
      return (
        a.title.toLowerCase().includes(q) ||
        a.root_cause.toLowerCase().includes(q) ||
        (a.vuln_class ?? "").toLowerCase().includes(q) ||
        a.findings.some((id) => `#${id}`.includes(q))
      );
    });
  }, [data, status, severity, query]);

  const s = data?.summary;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="outline" disabled={loading} onClick={() => void load()}>
          <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
          {t("Recompute")}
        </Button>
        <Badge variant="outline">{t("Recommendations, not proof of a fix")}</Badge>
        {s && (
          <span className="text-muted-foreground text-xs tabular-nums">
            {t("{actions} actions · {pending} pending retest · {verified} verified fixed", {
              actions: s.actions,
              pending: s.pending_actions,
              verified: s.verified_actions,
            })}
          </span>
        )}
      </div>

      <div className="rounded-lg border border-sky-500/30 bg-sky-500/5 px-3 py-2 text-xs text-sky-800 dark:text-sky-300">
        <InfoIcon className="mr-1 inline size-3.5" />
        {t(
          'A plan does not fix anything. "Verified fixed" appears only when every finding behind an action has a completed retest verdict of fixed; otherwise it stays pending or regressed.',
        )}
      </div>

      {s && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          {[
            { label: t("Actions"), value: s.actions, icon: ListChecksIcon },
            { label: t("Pending retest"), value: s.pending_actions, icon: RefreshCwIcon },
            { label: t("Verified fixed"), value: s.verified_actions, icon: ShieldCheckIcon },
            { label: t("Regressed"), value: s.regressed_actions, icon: AlertTriangleIcon },
            { label: t("Paths covered"), value: `${s.paths_covered}/${s.paths}`, icon: WrenchIcon },
            { label: t("Uncovered paths"), value: s.uncovered_paths, icon: AlertTriangleIcon },
          ].map((c) => (
            <Card key={c.label} className="gap-1 py-3">
              <CardContent className="px-3">
                <div className="text-muted-foreground flex items-center gap-1 text-[11px]">
                  <c.icon className="size-3" /> {c.label}
                </div>
                <div className="mt-1 text-xl font-semibold tabular-nums">{c.value}</div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative max-w-sm flex-1">
          <SearchIcon className="text-muted-foreground absolute top-1/2 left-2.5 size-4 -translate-y-1/2" />
          <Input
            className="h-8 pl-8"
            placeholder={t("Search title, root cause, class or finding id…")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <Select value={status} onValueChange={(v) => setStatus(v as "all" | FixPlanStatus)}>
          <SelectTrigger size="sm" className="w-44">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All statuses")}</SelectItem>
            <SelectItem value="pending_retest">{t("Pending retest")}</SelectItem>
            <SelectItem value="verified_fixed">{t("Verified fixed")}</SelectItem>
            <SelectItem value="regressed">{t("Regressed")}</SelectItem>
            <SelectItem value="retest_inconclusive">{t("Retest inconclusive")}</SelectItem>
          </SelectContent>
        </Select>
        <Select value={severity} onValueChange={setSeverity}>
          <SelectTrigger size="sm" className="w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All severities")}</SelectItem>
            <SelectItem value="critical">{t("Critical")}</SelectItem>
            <SelectItem value="high">{t("High")}</SelectItem>
            <SelectItem value="medium">{t("Medium")}</SelectItem>
            <SelectItem value="low">{t("Low")}</SelectItem>
          </SelectContent>
        </Select>
        <span className="text-muted-foreground ml-auto text-xs tabular-nums">
          {t("{shown} / {total} shown", { shown: actions.length, total: data?.actions.length ?? 0 })}
        </span>
      </div>

      {error && !data && (
        <Card className="border-red-500/30">
          <CardContent className="flex flex-col items-start gap-2 py-6 text-sm">
            <div className="flex items-center gap-2 font-medium text-red-600 dark:text-red-400">
              <AlertTriangleIcon className="size-4" /> {t("Fix plan unavailable")}
            </div>
            <p className="text-muted-foreground">{error}</p>
            <Button size="sm" variant="outline" onClick={() => void load()}>
              {t("Retry")}
            </Button>
          </CardContent>
        </Card>
      )}

      {loading && !data && (
        <div className="flex justify-center py-24">
          <Spinner />
        </div>
      )}

      {data && (
        <div className="flex flex-col gap-2">
          {actions.length === 0 ? (
            <Card>
              <CardContent className="text-muted-foreground flex flex-col items-center gap-2 py-14 text-sm">
                <ListChecksIcon className="size-5" />
                {data.actions.length === 0
                  ? t("No fix action is needed for this task's current findings.")
                  : t("No action matches the current filters.")}
              </CardContent>
            </Card>
          ) : (
            actions.map((a) => <ActionCard key={a.id} action={a} />)
          )}
        </div>
      )}

      {data && (data.skipped?.length || data.uncovered_paths?.length || data.notes?.length || data.truncated) ? (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">{t("Plan context")}</CardTitle>
            <CardDescription className="text-xs">
              {t("Findings the planner skipped, attack paths no retained action closes, and backend notes.")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            {data.truncated && (
              <Badge variant="outline" className="text-amber-600 dark:text-amber-400">
                {t("The plan was truncated by the backend limit.")}
              </Badge>
            )}
            {data.notes?.map((n, i) => (
              <p key={i} className="text-muted-foreground">
                • {n}
              </p>
            ))}
            {data.skipped && data.skipped.length > 0 && (
              <div>
                <div className="text-muted-foreground mb-1 font-medium">{t("Skipped findings")}</div>
                <ul className="list-disc pl-5">
                  {data.skipped.map((x) => (
                    <li key={x.finding_id}>
                      <span className="font-mono">#{x.finding_id}</span> {x.name} — {x.reason}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {data.uncovered_paths && data.uncovered_paths.length > 0 && (
              <div>
                <div className="text-muted-foreground mb-1 font-medium">{t("Uncovered paths")}</div>
                <ul className="list-disc pl-5">
                  {data.uncovered_paths.map((p) => (
                    <li key={p.rank}>
                      #{p.rank} · {t("score")} {p.score.toFixed(2)}
                      {p.compromised ? ` · ${t("compromised")}` : ""}
                      {p.hypothesis ? ` · ${t("hypothesis")}` : ""}
                      {p.findings?.length ? ` · ${t("findings")} ${p.findings.map((id) => `#${id}`).join(", ")}` : ""}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
