"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  BrainIcon,
  CheckCircle2Icon,
  ClockIcon,
  GaugeIcon,
  GitBranchIcon,
  ListChecksIcon,
  NetworkIcon,
  PauseIcon,
  PlayIcon,
  RefreshCwIcon,
  RouteIcon,
  ShieldCheckIcon,
  SparklesIcon,
  SquareIcon,
  WorkflowIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ExecutionCampaignPanel } from "@/components/execution-campaign-panel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import type {
  AdvancedChainSelection,
  StrategyDecision,
  StrategyDecisionRow,
  StrategyDoc,
  StrategyGenerateInput,
  StrategyGraph,
  StrategyIntelligence,
  StrategyObjective,
  StrategyPayload,
  StrategyProperty,
  StrategyReasoning,
  StrategyVersionRow,
} from "@/lib/types";
import { cn } from "@/lib/utils";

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

function fmtPercent(value: number): string {
  if (!Number.isFinite(value)) return "—";
  return `${Math.round(value * 100)}%`;
}

function verificationTone(v: string): string {
  switch (v) {
    case "confirmed":
      return "text-emerald-600 dark:text-emerald-400";
    case "inferred":
      return "text-amber-600 dark:text-amber-400";
    case "contradicted":
      return "text-red-600 dark:text-red-400";
    default:
      return "text-muted-foreground";
  }
}

function tierTone(tier: string): string {
  switch (tier) {
    case "critical":
      return "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300";
    case "high":
      return "border-orange-500/50 bg-orange-500/10 text-orange-700 dark:text-orange-300";
    case "medium":
      return "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

function statusTone(status: string): string {
  switch (status) {
    case "active":
      return "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "paused":
      return "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "cancelled":
      return "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

function decisionTone(action: string): string {
  switch (action) {
    case "run":
      return "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "await_approval":
      return "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "paused":
      return "border-sky-500/50 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    default:
      return "border-border bg-muted text-muted-foreground";
  }
}

function statusLabel(status: string): string {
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

function verificationLabel(v: string): string {
  switch (v) {
    case "confirmed":
      return t("Confirmed");
    case "inferred":
      return t("Inferred");
    case "contradicted":
      return t("Contradicted");
    case "unknown":
      return t("Unknown");
    default:
      return v || t("Unknown");
  }
}

function PropertyGroup({ title, items }: { title: string; items: StrategyProperty[] }) {
  if (items.length === 0) return null;
  return (
    <div className="flex flex-col gap-2">
      <h4 className="font-medium text-muted-foreground text-xs uppercase tracking-wide">{title}</h4>
      <div className="divide-y rounded-md border">
        {items.map((item) => (
          <div key={`${item.kind}-${item.value}`} className="flex flex-col gap-1 px-3 py-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="break-all font-mono text-[11px]">{item.value}</span>
              <span className={cn("font-medium", verificationTone(item.verification))}>
                {verificationLabel(item.verification)}
              </span>
              <span className="ml-auto text-muted-foreground">{fmtPercent(item.confidence)}</span>
            </div>
            <div className="text-muted-foreground">
              {t("Sources: {sources}").replace("{sources}", (item.sources ?? []).join(", ") || "—")}
            </div>
            <div className="text-muted-foreground">
              {t("First seen {time}").replace("{time}", fmtTime(item.first_seen))} ·{" "}
              {t("Last seen {time}").replace("{time}", fmtTime(item.last_seen))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

const GRAPH_KIND_ORDER = [
  "root_domain",
  "domain",
  "subdomain",
  "ip",
  "host",
  "service",
  "endpoint",
  "app",
  "credential",
  "finding",
];

function AssessmentGraph({ graph }: { graph: StrategyGraph }) {
  const nodes = graph.nodes ?? [];
  const edges = graph.edges ?? [];
  const kinds = React.useMemo(() => {
    const present = new Set(nodes.map((n) => n.kind));
    const ordered = GRAPH_KIND_ORDER.filter((k) => present.has(k));
    const extra = Array.from(present)
      .filter((k) => !GRAPH_KIND_ORDER.includes(k))
      .sort();
    return [...ordered, ...extra];
  }, [nodes]);

  const layout = React.useMemo(() => {
    const nodeW = 168;
    const nodeH = 30;
    const colGap = 56;
    const rowGap = 10;
    const pad = 18;
    const headerH = 22;
    const positions = new Map<string, { x: number; y: number }>();
    kinds.forEach((kind, column) => {
      nodes
        .filter((n) => n.kind === kind)
        .forEach((node, row) => {
          positions.set(node.id, { x: pad + column * (nodeW + colGap), y: pad + headerH + row * (nodeH + rowGap) });
        });
    });
    const rowsMax = Math.max(1, ...kinds.map((k) => nodes.filter((n) => n.kind === k).length));
    return {
      nodeW,
      nodeH,
      pad,
      headerH,
      positions,
      width: pad * 2 + Math.max(1, kinds.length) * (nodeW + colGap) - (kinds.length > 0 ? colGap : 0),
      height: pad * 2 + headerH + rowsMax * (nodeH + rowGap) - rowGap,
    };
  }, [kinds, nodes]);

  if (nodes.length === 0) {
    return <p className="text-muted-foreground text-sm">{t("No relationships recorded yet.")}</p>;
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="overflow-x-auto rounded-md border bg-muted/20">
        <svg width={layout.width} height={layout.height} role="img" aria-label={t("Assessment graph")}>
          {kinds.map((kind, column) => (
            <text
              key={`head-${kind}`}
              x={layout.pad + column * (layout.nodeW + 56)}
              y={layout.pad + 12}
              className="fill-muted-foreground text-[10px] uppercase"
            >
              {kind.replace(/_/g, " ")}
            </text>
          ))}
          {edges.map((edge, index) => {
            const from = layout.positions.get(edge.from);
            const to = layout.positions.get(edge.to);
            if (!from || !to) return null;
            const sx = from.x + layout.nodeW;
            const sy = from.y + layout.nodeH / 2;
            const tx = to.x;
            const ty = to.y + layout.nodeH / 2;
            const mid = (sx + tx) / 2;
            const d =
              sx <= tx
                ? `M ${sx} ${sy} C ${mid} ${sy}, ${mid} ${ty}, ${tx} ${ty}`
                : `M ${sx} ${sy} L ${sx + 14} ${sy} L ${sx + 14} ${ty} L ${tx} ${ty}`;
            return (
              <path
                key={`edge-${index}`}
                d={d}
                fill="none"
                strokeWidth={1}
                strokeDasharray={edge.confirmed ? undefined : "4 3"}
                className={edge.confirmed ? "stroke-emerald-600/60" : "stroke-muted-foreground/50"}
              >
                <title>{`${edge.from} → ${edge.relation} → ${edge.to}`}</title>
              </path>
            );
          })}
          {nodes.map((node) => {
            const pos = layout.positions.get(node.id);
            if (!pos) return null;
            const label = node.label.length > 24 ? `${node.label.slice(0, 23)}…` : node.label;
            return (
              <g key={node.id}>
                <title>{`${node.kind}: ${node.label}${node.confirmed ? "" : " (inferred)"}`}</title>
                <rect
                  x={pos.x}
                  y={pos.y}
                  width={layout.nodeW}
                  height={layout.nodeH}
                  rx={6}
                  strokeWidth={1}
                  strokeDasharray={node.confirmed ? undefined : "4 3"}
                  className={
                    node.confirmed
                      ? "fill-emerald-500/10 stroke-emerald-600/60"
                      : "fill-amber-500/10 stroke-amber-600/50"
                  }
                />
                <text x={pos.x + 8} y={pos.y + 19} className="fill-foreground text-[10px]">
                  {label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="flex flex-wrap items-center gap-3 text-muted-foreground text-xs">
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-0.5 w-5 bg-emerald-600/70" />
          {t("Confirmed relationship")}
        </span>
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-0.5 w-5 border-muted-foreground/70 border-t border-dashed" />
          {t("Inferred relationship")}
        </span>
        <span className="ml-auto">{t("Relationships ({count})").replace("{count}", String(edges.length))}</span>
      </div>
      <details className="rounded-md border">
        <summary className="cursor-pointer px-3 py-2 font-medium text-xs">
          {t("Relationships ({count})").replace("{count}", String(edges.length))}
        </summary>
        <div className="max-h-72 overflow-y-auto border-t">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("From")}</TableHead>
                <TableHead>{t("Relation")}</TableHead>
                <TableHead>{t("To")}</TableHead>
                <TableHead>{t("Provenance")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {edges.map((edge, index) => (
                <TableRow key={`${edge.from}-${edge.relation}-${edge.to}-${index}`}>
                  <TableCell className="font-mono text-[11px]">{edge.from}</TableCell>
                  <TableCell>
                    <Badge variant="outline" className="font-normal text-[10px]">
                      {edge.relation.replace(/_/g, " ")}
                    </Badge>
                  </TableCell>
                  <TableCell className="font-mono text-[11px]">{edge.to}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">
                    {edge.confirmed ? t("Confirmed") : t("Inferred")}
                    {edge.source ? ` · ${edge.source}` : ""}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </details>
    </div>
  );
}

function ObjectiveCard({ objective }: { objective: StrategyObjective }) {
  return (
    <div className="flex flex-col gap-1.5 rounded-md border p-3 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline" className="font-mono">
          {objective.priority}
        </Badge>
        <span className="font-medium text-sm">{objective.title}</span>
        <Badge variant="secondary" className="font-normal text-[10px]">
          {objective.kind}
        </Badge>
        <Badge variant="outline" className="font-normal text-[10px]">
          {objective.status}
        </Badge>
        <span className="ml-auto text-muted-foreground text-[10px]">
          {t("Source: {source}").replace("{source}", objective.source)}
        </span>
      </div>
      <div className="text-muted-foreground">{objective.area}</div>
      <div>{objective.rationale}</div>
      {(objective.tool_ops ?? []).length > 0 && (
        <div className="flex flex-wrap gap-1">
          {(objective.tool_ops ?? []).map((op) => (
            <Badge key={op} variant="secondary" className="font-mono font-normal text-[10px]">
              {op}
            </Badge>
          ))}
        </div>
      )}
      {objective.source === "context" && (
        <div className="flex flex-col gap-2 rounded-md border border-dashed p-2">
          <div className="font-medium text-[10px] uppercase tracking-wide">{t("Evidence-driven recommendation")}</div>
          {(["evidence", "missing_evidence", "prerequisites", "alternatives"] as const).map((field) => {
            const items = objective[field] ?? [];
            if (items.length === 0) {
              return null;
            }
            const label =
              field === "evidence"
                ? t("Evidence")
                : field === "missing_evidence"
                  ? t("Missing evidence")
                  : field === "prerequisites"
                    ? t("Prerequisites")
                    : t("Alternatives");
            return (
              <div key={field}>
                <div className="font-medium text-[10px] uppercase text-muted-foreground">{label}</div>
                <ul className="list-disc pl-4 text-muted-foreground">
                  {items.map((x) => (
                    <li key={x}>{x}</li>
                  ))}
                </ul>
              </div>
            );
          })}
          <div className="grid gap-2 md:grid-cols-2">
            {objective.risk && (
              <div>
                <span className="font-medium">{t("Risk")}: </span>
                <span className="text-muted-foreground">{objective.risk}</span>
              </div>
            )}
            {objective.authorization && (
              <div>
                <span className="font-medium">{t("Authorization")}: </span>
                <span className="text-muted-foreground">{objective.authorization}</span>
              </div>
            )}
          </div>
          {objective.expected_result && (
            <div>
              <span className="font-medium">{t("Expected result")}: </span>
              <span className="text-muted-foreground">{objective.expected_result}</span>
            </div>
          )}
        </div>
      )}
      <div className="grid gap-2 md:grid-cols-3">
        <div>
          <div className="font-medium text-muted-foreground text-[10px] uppercase">{t("Expected evidence")}</div>
          <ul className="list-disc pl-4 text-muted-foreground">
            {(objective.expected_evidence ?? []).map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
        </div>
        <div>
          <div className="font-medium text-muted-foreground text-[10px] uppercase">{t("Success criteria")}</div>
          <ul className="list-disc pl-4 text-muted-foreground">
            {(objective.success_criteria ?? []).map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
        </div>
        <div>
          <div className="font-medium text-muted-foreground text-[10px] uppercase">{t("Stop conditions")}</div>
          <ul className="list-disc pl-4 text-muted-foreground">
            {(objective.stop_conditions ?? []).map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

function PlanSelectionRow({ sel, ordered }: { sel: AdvancedChainSelection; ordered?: boolean }) {
  const statusColor =
    sel.status === "selected"
      ? "text-emerald-600 dark:text-emerald-400"
      : sel.status === "operator_only"
        ? "text-amber-600 dark:text-amber-400"
        : sel.status === "blocked"
          ? "text-red-600 dark:text-red-400"
          : "text-muted-foreground";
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
        <span className={cn("font-medium", statusColor)}>{sel.status.replace(/_/g, " ")}</span>
        <span className="ml-auto text-muted-foreground">
          {t("score {score}").replace("{score}", String(sel.score))}
        </span>
      </div>
      {sel.title && <div className="text-muted-foreground">{sel.title}</div>}
      {sel.requires_authorization && (
        <div className="text-amber-600 dark:text-amber-400">{t("Requires explicit operator authorization")}</div>
      )}
      {sel.requires_privilege && (
        <div className="text-red-600 dark:text-red-400">{t("Requires privileges the executor does not have")}</div>
      )}
      {(sel.reasons ?? []).length > 0 && (
        <ul className="list-disc pl-4 text-muted-foreground">
          {(sel.reasons ?? []).map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      )}
      {sel.skip_reason && <div className="text-muted-foreground">{sel.skip_reason}</div>}
    </div>
  );
}

function DecisionCard({
  decision,
  busy,
  onApprove,
}: {
  decision: StrategyDecision;
  busy: boolean;
  onApprove: (tool: string, operation: string, approve: boolean) => void;
}) {
  return (
    <div className={cn("flex flex-col gap-2 rounded-md border p-3 text-sm", decisionTone(decision.action))}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline" className="font-normal">
          {decision.action.replace(/_/g, " ")}
        </Badge>
        {decision.action === "run" && decision.tool_id && (
          <span className="font-mono text-xs">
            {decision.tool_id}/{decision.operation}
          </span>
        )}
        <span className="ml-auto flex flex-wrap gap-2 text-[11px] opacity-90">
          <span>
            {t("Budget left {left} of {budget}")
              .replace("{left}", String(decision.budget_left))
              .replace("{budget}", String(decision.budget))}
          </span>
          <span>
            {t("Depth left {left} of {max}")
              .replace("{left}", String(decision.depth_left))
              .replace("{max}", String(decision.executions + decision.depth_left))}
          </span>
          <span>{t("Executions {count}").replace("{count}", String(decision.executions))}</span>
        </span>
      </div>
      <p className="text-foreground">{decision.reason}</p>
      {(decision.approvals ?? []).length > 0 && (
        <div className="flex flex-col gap-2">
          {(decision.approvals ?? []).map((approval) => (
            <div
              key={`${approval.tool_id}/${approval.operation}`}
              className="flex flex-wrap items-center gap-2 rounded-md border bg-background/60 p-2"
            >
              <span className="font-mono text-xs">
                {approval.tool_id}/{approval.operation}
              </span>
              <span className="text-muted-foreground text-xs">{approval.reason}</span>
              <span className="ml-auto flex gap-1">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => onApprove(approval.tool_id, approval.operation, true)}
                >
                  <CheckCircle2Icon className="size-4" />
                  {t("Approve")}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => onApprove(approval.tool_id, approval.operation, false)}
                >
                  <XCircleIcon className="size-4" />
                  {t("Reject")}
                </Button>
              </span>
            </div>
          ))}
          <p className="text-muted-foreground text-xs">
            {t(
              "Approval only records a decision; an operator must still run the operation from the dashboard, where authorization and the target gate are re-checked.",
            )}
          </p>
        </div>
      )}
    </div>
  );
}

function ReasoningPanel({ reasoning }: { reasoning: StrategyReasoning }) {
  const list = (title: string, items: string[]) =>
    items.length > 0 ? (
      <div className="flex flex-col gap-1">
        <h4 className="font-medium text-muted-foreground text-xs uppercase tracking-wide">{title}</h4>
        <ul className="list-disc pl-4 text-sm">
          {items.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </div>
    ) : null;
  return (
    <div className="flex flex-col gap-3 text-sm">
      <div>
        <div className="font-medium text-muted-foreground text-xs uppercase tracking-wide">{t("System summary")}</div>
        <p>{reasoning.system_summary}</p>
      </div>
      {reasoning.narrative && (
        <div>
          <div className="font-medium text-muted-foreground text-xs uppercase tracking-wide">{t("Narrative")}</div>
          <p className="text-muted-foreground">{reasoning.narrative}</p>
        </div>
      )}
      {reasoning.next && (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-500/5 p-3">
          <div className="font-medium text-xs uppercase tracking-wide">{t("Next recommended test")}</div>
          <div className="font-mono text-xs">
            {reasoning.next.tool_id}/{reasoning.next.operation}
          </div>
          <p className="text-muted-foreground text-xs">{reasoning.next.reason}</p>
        </div>
      )}
      {list(t("What is exposed"), reasoning.exposed ?? [])}
      {list(t("Relevant techniques"), reasoning.techniques ?? [])}
      {list(t("Missing evidence"), reasoning.missing_evidence ?? [])}
      {list(t("When the strategy changes"), reasoning.change_triggers ?? [])}
      {list(
        t("Untested areas"),
        (reasoning.untested ?? []).map((u) => `${u.area}: ${u.why}`),
      )}
    </div>
  );
}

export default function StrategyPage() {
  const [tasks, setTasks] = React.useState<{ id: string; description?: string; paused?: boolean }[]>([]);
  const [scope, setScope] = React.useState<string>("");
  const [payload, setPayload] = React.useState<StrategyPayload | null>(null);
  const [history, setHistory] = React.useState<StrategyVersionRow[]>([]);
  const [decisions, setDecisions] = React.useState<StrategyDecisionRow[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState("");
  const [rejects, setRejects] = React.useState<string[]>([]);

  const [budget, setBudget] = React.useState("");
  const [maxDepth, setMaxDepth] = React.useState("");
  const [maxRetries, setMaxRetries] = React.useState("");
  const [timeLimit, setTimeLimit] = React.useState("");
  const [enrich, setEnrich] = React.useState(true);

  React.useEffect(() => {
    api
      .tasks()
      .then((r) => {
        setTasks(r.tasks);
        setScope((current) => current || r.tasks[0]?.id || "");
      })
      .catch(() => setTasks([]));
  }, []);

  const load = React.useCallback(async (taskId: string, quiet = false) => {
    if (!taskId) return;
    if (!quiet) setLoading(true);
    if (!quiet) setRejects([]);
    setError("");
    try {
      const [strategy, hist, log] = await Promise.all([
        api.strategy(taskId),
        api.strategyHistory(taskId, 20),
        api.strategyDecisions(taskId, 50),
      ]);
      setPayload(strategy);
      setHistory(hist.versions ?? []);
      setDecisions(log.decisions ?? []);
    } catch (err) {
      if (!quiet) {
        setError(errorText(err));
        toast.error(t("Could not load the strategy."));
      }
    } finally {
      if (!quiet) setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (scope) void load(scope);
  }, [scope, load]);

  const input = React.useCallback((): StrategyGenerateInput => {
    const out: StrategyGenerateInput = { enrich };
    const b = Number(budget);
    const d = Number(maxDepth);
    const r = Number(maxRetries);
    const m = Number(timeLimit);
    if (budget.trim() && Number.isFinite(b) && b > 0) out.budget = b;
    if (maxDepth.trim() && Number.isFinite(d) && d > 0) out.max_depth = d;
    if (maxRetries.trim() && Number.isFinite(r) && r >= 0) out.max_retries = r;
    if (timeLimit.trim() && Number.isFinite(m) && m > 0) out.time_limit_minutes = m;
    return out;
  }, [budget, maxDepth, maxRetries, timeLimit, enrich]);

  async function generate(force: boolean) {
    if (!scope) {
      toast.error(t("Select a task first."));
      return;
    }
    setBusy(force ? "__generate__" : "__refresh__");
    try {
      const res = force ? await api.generateStrategy(scope, input()) : await api.refreshStrategy(scope, input());
      setPayload(res);
      setRejects(res.enrichment_rejected ?? []);
      toast.success(force ? t("Strategy generated") : t("Strategy reassessed"));
      await load(scope, true);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function control(action: "pause" | "resume" | "cancel" | "complete") {
    if (!scope) return;
    setBusy(`__${action}__`);
    try {
      await api.controlStrategy(scope, { action });
      toast.success(
        action === "pause"
          ? t("Strategy paused")
          : action === "resume"
            ? t("Strategy resumed")
            : action === "complete"
              ? t("Strategy completed")
              : t("Strategy cancelled"),
      );
      await load(scope, true);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  async function decide(tool: string, operation: string, approve: boolean) {
    if (!scope) return;
    setBusy("__approve__");
    try {
      await api.approveStrategyAction(scope, { tool, operation, approve });
      toast.success(t("Decision recorded"));
      await load(scope, true);
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy("");
    }
  }

  const strategy: StrategyDoc | null = payload?.strategy ?? null;
  const preview: StrategyDoc | null = payload?.preview ?? null;
  const shown = strategy ?? preview;
  const intelligence: StrategyIntelligence | null = payload?.intelligence ?? null;
  const graph: StrategyGraph | null = payload?.graph ?? null;
  const reasoning: StrategyReasoning | null = payload?.reasoning ?? null;
  const selectedTask = tasks.find((x) => x.id === scope);

  return (
    <div className="mx-auto flex w-full max-w-screen-2xl flex-col gap-6 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
            <RouteIcon className="size-5" />
            {t("Strategy Engine")}
          </h1>
          <p className="max-w-3xl text-muted-foreground text-sm">
            {t(
              "Evidence-driven target understanding, reasoning, versioned strategy and the deterministic next step for one task. Strategy planning executes nothing; an execution campaign starts only on an explicit operator action and still passes admission on every operation.",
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
          <Button size="sm" variant="outline" onClick={() => void load(scope)} disabled={!scope || loading}>
            <RefreshCwIcon className="size-4" />
            {t("Refresh")}
          </Button>
        </div>
      </div>

      <div className="rounded-lg border bg-muted/40 p-3 text-muted-foreground text-xs">
        <div className="mb-1 flex items-center gap-1.5 font-medium text-foreground">
          <ShieldCheckIcon className="size-3.5" />
          {t("Safety")}
        </div>
        <ul className="list-disc space-y-0.5 pl-5">
          <li>
            {t(
              "Tool output is an observation. A finding needs a verification verdict before it is treated as exploitable.",
            )}
          </li>
          <li>
            {t(
              "Operator-only operations (for example hydra) stay operator-only; approval records a decision and never dispatches.",
            )}
          </li>
          <li>
            {t(
              "Every dispatch still passes the task's target gate, scope, egress and authorization checks in the normal run flow.",
            )}
          </li>
        </ul>
      </div>

      {!scope ? (
        <Card>
          <CardContent className="p-6 text-muted-foreground text-sm">
            {t("Select a task to view its strategy.")}
          </CardContent>
        </Card>
      ) : loading ? (
        <div className="flex items-center gap-2 text-muted-foreground text-sm">
          <Spinner /> {t("Loading strategy…")}
        </div>
      ) : error ? (
        <div className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-destructive text-sm">
          {error}
        </div>
      ) : payload ? (
        <>
          <div className="grid gap-6 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <WorkflowIcon className="size-4" />
                    {t("Current strategy")}
                  </CardTitle>
                  {strategy ? (
                    <Badge variant="outline" className={cn("font-normal", statusTone(strategy.status))}>
                      {statusLabel(strategy.status)}
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="font-normal">
                      {t("Preview only")}
                    </Badge>
                  )}
                  <span className="ml-auto text-muted-foreground text-xs">
                    {strategy
                      ? t("Version {version}").replace("{version}", String(payload.version))
                      : t("No strategy generated yet")}
                  </span>
                </div>
                <CardDescription>
                  {strategy
                    ? strategy.summary
                    : t(
                        "A preview below is computed from the recorded evidence. Generate a version to start the auditable history.",
                      )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                {shown && (
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Badge variant="secondary" className="font-normal">
                      {t("Objectives: {count}").replace("{count}", String((shown.objectives ?? []).length))}
                    </Badge>
                    <Badge variant="secondary" className="font-normal">
                      {t("Planned operations: {count}").replace("{count}", String((shown.plan?.selected ?? []).length))}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Budget")}: {shown.constraints.budget}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Max depth")}: {shown.constraints.max_depth}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Max retries")}: {shown.constraints.max_retries}
                    </Badge>
                    <Badge variant="outline" className="font-normal">
                      {t("Time limit (minutes)")}: {shown.constraints.time_limit_minutes}
                    </Badge>
                    <span className="flex items-center gap-1 text-muted-foreground">
                      <ClockIcon className="size-3.5" />
                      {t("Created {time}").replace("{time}", fmtTime(shown.created_at))}
                    </span>
                    {strategy?.enriched && (
                      <Badge variant="outline" className="font-normal">
                        <SparklesIcon className="size-3" />
                        {t("LLM enriched")}
                      </Badge>
                    )}
                    {(shown.recommendations ?? []).length > 0 && (
                      <Badge variant="outline" className="font-normal">
                        {t("Evidence-driven recommendations: {count}").replace(
                          "{count}",
                          String((shown.recommendations ?? []).length),
                        )}
                      </Badge>
                    )}
                    {shown.context_digest && (
                      <span className="flex items-center gap-1 text-muted-foreground">
                        {t("Evidence digest")}:
                        <code className="font-mono text-[10px]">{shown.context_digest.slice(0, 12)}</code>
                      </span>
                    )}
                  </div>
                )}

                {payload.decision ? (
                  <div className="flex flex-col gap-2">
                    <h3 className="font-medium text-xs uppercase tracking-wide">{t("Next decision")}</h3>
                    <DecisionCard
                      decision={payload.decision}
                      busy={busy === "__approve__"}
                      onApprove={(tool, op, ok) => void decide(tool, op, ok)}
                    />
                  </div>
                ) : (
                  <p className="text-muted-foreground text-sm">
                    {t("Generate a strategy version to receive a deterministic next-step decision.")}
                  </p>
                )}

                {payload.explanation && (
                  <div className="flex flex-col gap-2 rounded-md border bg-muted/20 p-3 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <h4 className="font-medium uppercase tracking-wide">{t("Why this step")}</h4>
                      {payload.explanation.tool_id && (
                        <span className="font-mono text-[11px]">
                          {payload.explanation.tool_id}/{payload.explanation.operation}
                        </span>
                      )}
                      <Badge variant="outline" className="font-normal capitalize">
                        {t("risk")}: {payload.explanation.risk}
                      </Badge>
                      {payload.context_digest && (
                        <span className="ml-auto font-mono text-[10px] text-muted-foreground break-all">
                          {t("Context {digest}").replace("{digest}", payload.context_digest)}
                        </span>
                      )}
                    </div>
                    <p>{payload.explanation.why}</p>
                    {(payload.explanation.evidence ?? []).length > 0 && (
                      <div>
                        <div className="font-medium text-muted-foreground text-[10px] uppercase">{t("Evidence")}</div>
                        <ul className="list-disc pl-4">
                          {(payload.explanation.evidence ?? []).map((item) => (
                            <li key={item}>{item}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {(payload.explanation.prerequisites ?? []).length > 0 && (
                      <div>
                        <div className="font-medium text-muted-foreground text-[10px] uppercase">
                          {t("Prerequisites")}
                        </div>
                        <ul className="list-disc pl-4">
                          {(payload.explanation.prerequisites ?? []).map((item) => (
                            <li key={item}>{item}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {payload.explanation.expected_result && (
                      <div>
                        <div className="font-medium text-muted-foreground text-[10px] uppercase">
                          {t("Expected result")}
                        </div>
                        <p className="text-muted-foreground">{payload.explanation.expected_result}</p>
                      </div>
                    )}
                    {(payload.explanation.alternatives ?? []).length > 0 && (
                      <div>
                        <div className="font-medium text-muted-foreground text-[10px] uppercase">
                          {t("Alternatives considered")}
                        </div>
                        <ul className="list-disc pl-4 text-muted-foreground">
                          {(payload.explanation.alternatives ?? []).map((alt) => (
                            <li key={`${alt.tool_id}/${alt.operation}`}>
                              <span className="font-mono">
                                {alt.tool_id}/{alt.operation}
                              </span>{" "}
                              — {alt.rejected_because}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {(payload.explanation.change_triggers ?? []).length > 0 && (
                      <div>
                        <div className="font-medium text-muted-foreground text-[10px] uppercase">
                          {t("When this changes")}
                        </div>
                        <ul className="list-disc pl-4 text-muted-foreground">
                          {(payload.explanation.change_triggers ?? []).map((item) => (
                            <li key={item}>{item}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
                {(payload.context_notes ?? []).length > 0 && (
                  <div className="rounded-md border border-sky-500/40 bg-sky-500/5 p-2 text-xs">
                    <div className="font-medium">{t("Context reordering")}</div>
                    <ul className="list-disc pl-4 text-muted-foreground">
                      {(payload.context_notes ?? []).map((note) => (
                        <li key={note}>{note}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="flex flex-wrap gap-2">
                  {strategy && strategy.status === "active" && (
                    <Button size="sm" variant="outline" onClick={() => void control("pause")} disabled={!!busy}>
                      <PauseIcon className="size-4" />
                      {t("Pause")}
                    </Button>
                  )}
                  {strategy && strategy.status === "paused" && (
                    <Button size="sm" variant="outline" onClick={() => void control("resume")} disabled={!!busy}>
                      <PlayIcon className="size-4" />
                      {t("Resume")}
                    </Button>
                  )}
                  {strategy && (strategy.status === "active" || strategy.status === "paused") && (
                    <Button size="sm" variant="outline" onClick={() => void control("cancel")} disabled={!!busy}>
                      <SquareIcon className="size-4" />
                      {t("Cancel")}
                    </Button>
                  )}
                  {strategy && (strategy.status === "active" || strategy.status === "paused") && (
                    <Button size="sm" variant="outline" onClick={() => void control("complete")} disabled={!!busy}>
                      <CheckCircle2Icon className="size-4" />
                      {t("Complete strategy")}
                    </Button>
                  )}
                  {selectedTask?.paused && (
                    <Badge variant="outline" className="font-normal">
                      {t("Task engine paused")}
                    </Badge>
                  )}
                </div>

                {payload.validation && (
                  <div className="flex flex-col gap-1 text-xs">
                    <div className="flex items-center gap-1.5">
                      {payload.validation.ok ? (
                        <CheckCircle2Icon className="size-3.5 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <XCircleIcon className="size-3.5 text-red-600 dark:text-red-400" />
                      )}
                      <span className="font-medium">{t("Validation")}: </span>
                      {payload.validation.ok ? t("Strategy is valid") : t("Strategy validation failed")}
                    </div>
                    {(payload.validation.errors ?? []).map((message) => (
                      <div key={message} className="text-red-600 dark:text-red-400">
                        {message}
                      </div>
                    ))}
                    {(payload.validation.warnings ?? []).length > 0 && (
                      <div className="text-amber-600 dark:text-amber-400">
                        {t("Warnings")}: {(payload.validation.warnings ?? []).join("; ")}
                      </div>
                    )}
                  </div>
                )}

                {shown && (shown.authorization_requirements ?? []).length > 0 && (
                  <div className="flex flex-col gap-1 text-xs">
                    <h4 className="flex items-center gap-1.5 font-medium text-amber-600 dark:text-amber-400">
                      <AlertTriangleIcon className="size-3.5" />
                      {t("Authorization requirements")}
                    </h4>
                    <ul className="list-disc pl-4 text-muted-foreground">
                      {(shown.authorization_requirements ?? []).map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {shown && (shown.unresolved ?? []).length > 0 && (
                  <div className="flex flex-col gap-1 text-xs">
                    <h4 className="font-medium">{t("Unresolved questions")}</h4>
                    <ul className="list-disc pl-4 text-muted-foreground">
                      {(shown.unresolved ?? []).map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <GaugeIcon className="size-4" />
                  {t("Generation and constraints")}
                </CardTitle>
                <CardDescription>
                  {t("Generation and reassessment record a version and never execute a tool.")}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <div className="grid grid-cols-2 gap-3">
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="strategy-budget" className="text-xs">
                      {t("Budget (operations)")}
                    </Label>
                    <Input
                      id="strategy-budget"
                      inputMode="numeric"
                      placeholder="5"
                      value={budget}
                      onChange={(e) => setBudget(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="strategy-depth" className="text-xs">
                      {t("Max depth (executions)")}
                    </Label>
                    <Input
                      id="strategy-depth"
                      inputMode="numeric"
                      placeholder="8"
                      value={maxDepth}
                      onChange={(e) => setMaxDepth(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="strategy-retries" className="text-xs">
                      {t("Max retries per operation")}
                    </Label>
                    <Input
                      id="strategy-retries"
                      inputMode="numeric"
                      placeholder="1"
                      value={maxRetries}
                      onChange={(e) => setMaxRetries(e.target.value)}
                    />
                  </div>
                  <div className="flex flex-col gap-1">
                    <Label htmlFor="strategy-time" className="text-xs">
                      {t("Time limit (minutes)")}
                    </Label>
                    <Input
                      id="strategy-time"
                      inputMode="numeric"
                      placeholder="60"
                      value={timeLimit}
                      onChange={(e) => setTimeLimit(e.target.value)}
                    />
                  </div>
                </div>
                <div className="flex items-center justify-between gap-3 rounded-md border p-2">
                  <div className="flex flex-col">
                    <span className="text-sm">{t("Use LLM enrichment")}</span>
                    <span className="text-muted-foreground text-xs">
                      {t(
                        "Enrichment can only add a narrative and grounded objectives; fabricated claims are rejected.",
                      )}
                    </span>
                  </div>
                  <Switch checked={enrich} onCheckedChange={setEnrich} />
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" onClick={() => void generate(true)} disabled={!!busy}>
                    <SparklesIcon className="size-4" />
                    {busy === "__generate__" ? t("Generating…") : t("Generate version")}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => void generate(false)} disabled={!!busy}>
                    <RefreshCwIcon className="size-4" />
                    {busy === "__refresh__" ? t("Generating…") : t("Reassess")}
                  </Button>
                </div>
                {rejects.length > 0 && (
                  <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-xs">
                    <div className="font-medium">{t("Enrichment rejected")}</div>
                    <ul className="list-disc pl-4 text-muted-foreground">
                      {rejects.map((item) => (
                        <li key={item}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          <ExecutionCampaignPanel
            taskId={scope}
            strategyVersion={payload.version}
            onActivity={() => void load(scope, true)}
          />

          {intelligence && (
            <div className="grid gap-6 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <BrainIcon className="size-4" />
                    {t("Target intelligence")}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      "Every property is derived from recorded rows or explicit signals, with provenance and confidence. Confirmed, inferred and unknown values are never mixed.",
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-4">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Badge variant="secondary" className="font-normal">
                      {t("Assets {count}").replace("{count}", String(intelligence.assets))}
                    </Badge>
                    <Badge variant="secondary" className="font-normal">
                      {t("Runs {count}").replace("{count}", String(intelligence.runs))}
                    </Badge>
                    {intelligence.target && (
                      <Badge variant="outline" className="font-mono font-normal">
                        {intelligence.target}
                      </Badge>
                    )}
                    <span className="text-muted-foreground">
                      {t("Digest {digest}").replace("{digest}", intelligence.digest)}
                    </span>
                  </div>

                  <div className="grid gap-4 md:grid-cols-2">
                    <PropertyGroup title={t("Target type")} items={intelligence.kinds ?? []} />
                    <PropertyGroup title={t("Hosts")} items={intelligence.hosts ?? []} />
                    <PropertyGroup title={t("Endpoints")} items={intelligence.endpoints ?? []} />
                    <PropertyGroup title={t("Technologies")} items={intelligence.technologies ?? []} />
                    <PropertyGroup title={t("Services")} items={intelligence.services ?? []} />
                    <PropertyGroup title={t("Authentication")} items={intelligence.auth ?? []} />
                  </div>

                  {(intelligence.unknown ?? []).length > 0 && (
                    <div className="flex flex-col gap-2">
                      <h4 className="font-medium text-xs uppercase tracking-wide">{t("Open questions")}</h4>
                      <div className="divide-y rounded-md border">
                        {(intelligence.unknown ?? []).map((unknown) => (
                          <div key={unknown.area} className="flex flex-col gap-1 px-3 py-2 text-xs">
                            <span className="font-medium">{unknown.area}</span>
                            <span className="text-muted-foreground">{unknown.why}</span>
                            <span className="text-muted-foreground">
                              {t("Suggested action")}: {unknown.suggested_action}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="flex flex-col gap-2">
                    <h4 className="font-medium text-xs uppercase tracking-wide">{t("Recorded findings")}</h4>
                    {(intelligence.findings ?? []).length === 0 ? (
                      <p className="text-muted-foreground text-xs">{t("No findings recorded.")}</p>
                    ) : (
                      <div className="rounded-md border">
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead>{t("Finding")}</TableHead>
                              <TableHead>{t("Severity")}</TableHead>
                              <TableHead>{t("Verification")}</TableHead>
                              <TableHead>{t("POE")}</TableHead>
                              <TableHead>{t("Retest")}</TableHead>
                              <TableHead>{t("Evidence")}</TableHead>
                              <TableHead>{t("Confidence")}</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {(intelligence.findings ?? []).map((finding) => (
                              <TableRow key={finding.id}>
                                <TableCell className="max-w-72 text-xs">
                                  <div className="font-medium">
                                    #{finding.id} {finding.name}
                                  </div>
                                  {finding.vuln_class && (
                                    <div className="text-muted-foreground">{finding.vuln_class}</div>
                                  )}
                                </TableCell>
                                <TableCell className="text-xs">{finding.severity || "—"}</TableCell>
                                <TableCell className="text-xs">
                                  <span
                                    className={cn(
                                      "font-medium",
                                      finding.confirmed
                                        ? "text-emerald-600 dark:text-emerald-400"
                                        : finding.contradicted
                                          ? "text-red-600 dark:text-red-400"
                                          : "text-muted-foreground",
                                    )}
                                  >
                                    {finding.verification || t("Unknown")}
                                  </span>
                                </TableCell>
                                <TableCell className="text-xs">{finding.poe}</TableCell>
                                <TableCell className="text-xs">{finding.retest || "—"}</TableCell>
                                <TableCell className="text-xs">{finding.has_evidence ? t("Stored") : "—"}</TableCell>
                                <TableCell className="text-xs">{fmtPercent(finding.confidence)}</TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      </div>
                    )}
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <NetworkIcon className="size-4" />
                    {t("Assessment graph")}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      "Recorded relationships only: domain, app, API, technology, host, service and finding links. Solid is confirmed, dashed is inferred.",
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {graph ? <AssessmentGraph graph={graph} /> : <p className="text-muted-foreground text-sm">—</p>}
                </CardContent>
              </Card>
            </div>
          )}

          {reasoning && (
            <div className="grid gap-6 xl:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <ListChecksIcon className="size-4" />
                    {t("Risk-based priority queue")}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      "Every priority is explained; theoretical risk is labelled and never presented as confirmed exploitability.",
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-2">
                  {(reasoning.priorities ?? []).length === 0 ? (
                    <p className="text-muted-foreground text-sm">{t("No priorities yet.")}</p>
                  ) : (
                    (reasoning.priorities ?? []).map((priority) => (
                      <div key={priority.key} className="flex flex-col gap-1 rounded-md border p-3 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant="outline" className={cn("font-normal", tierTone(priority.tier))}>
                            {priority.tier}
                          </Badge>
                          <span className="font-medium text-sm">{priority.label}</span>
                          <Badge variant="secondary" className="font-normal text-[10px]">
                            {priority.kind}
                          </Badge>
                          <span className="ml-auto text-muted-foreground">
                            {t("score {score}").replace("{score}", String(priority.score))}
                          </span>
                        </div>
                        <p className="text-muted-foreground">{priority.explanation}</p>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-[10px] uppercase">
                            {priority.confirmed ? t("Confirmed risk") : t("Theoretical risk")}
                          </span>
                          {(priority.factors ?? []).map((factor) => (
                            <Badge key={factor.name} variant="outline" className="font-normal text-[10px]">
                              {factor.name} {factor.effect >= 0 ? "+" : ""}
                              {factor.effect}
                            </Badge>
                          ))}
                        </div>
                        {(priority.factors ?? []).length > 0 && (
                          <ul className="list-disc pl-4 text-muted-foreground">
                            {(priority.factors ?? []).map((factor) => (
                              <li key={`${priority.key}-${factor.name}`}>{factor.why}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <ShieldCheckIcon className="size-4" />
                    {t("Reasoning")}
                  </CardTitle>
                  <CardDescription>{t("Deterministic answers derived from recorded evidence.")}</CardDescription>
                </CardHeader>
                <CardContent>
                  <ReasoningPanel reasoning={reasoning} />
                </CardContent>
              </Card>
            </div>
          )}

          {shown && (
            <div className="grid gap-6 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <GitBranchIcon className="size-4" />
                    {t("Strategy objectives")}
                  </CardTitle>
                  <CardDescription>
                    {t("Each objective states its expected evidence, success criteria and stop conditions.")}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-2">
                  {(shown.objectives ?? []).length === 0 ? (
                    <p className="text-muted-foreground text-sm">{t("No objectives yet.")}</p>
                  ) : (
                    (shown.objectives ?? []).map((objective) => (
                      <ObjectiveCard key={objective.id} objective={objective} />
                    ))
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <WorkflowIcon className="size-4" />
                    {t("Planned operations")}
                  </CardTitle>
                  <CardDescription>
                    {t(
                      "Selection is derived from the observed profile and this task's run history; planning executes nothing.",
                    )}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-3">
                  <div className="flex flex-col gap-2">
                    <h4 className="font-medium text-xs uppercase tracking-wide">{t("Selected operations")}</h4>
                    <div className="divide-y rounded-md border">
                      {(shown.plan?.selected ?? []).length === 0 ? (
                        <p className="p-3 text-muted-foreground text-xs">
                          {t("No operation is selected from the current evidence.")}
                        </p>
                      ) : (
                        (shown.plan?.selected ?? []).map((sel, index) => (
                          <PlanSelectionRow
                            key={`${sel.tool_id}/${sel.operation}`}
                            sel={{ ...sel, order: index + 1 }}
                            ordered
                          />
                        ))
                      )}
                    </div>
                  </div>
                  <Separator />
                  <details className="rounded-md border">
                    <summary className="cursor-pointer px-3 py-2 font-medium text-xs">
                      {t("Skipped operations ({count})").replace("{count}", String((shown.plan?.skipped ?? []).length))}
                    </summary>
                    <div className="divide-y border-t">
                      {(shown.plan?.skipped ?? []).map((sel) => (
                        <PlanSelectionRow key={`${sel.tool_id}/${sel.operation}`} sel={sel} />
                      ))}
                    </div>
                  </details>
                </CardContent>
              </Card>
            </div>
          )}

          <div className="grid gap-6 xl:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <GitBranchIcon className="size-4" />
                  {t("Version history")}
                </CardTitle>
                <CardDescription>{t("Append-only: a new assessment writes a new version.")}</CardDescription>
              </CardHeader>
              <CardContent>
                {history.length === 0 ? (
                  <p className="text-muted-foreground text-sm">{t("No versions recorded yet.")}</p>
                ) : (
                  <ol className="relative ml-1 flex flex-col gap-4 border-l pl-4">
                    {history.map((version) => (
                      <li key={version.version} className="relative">
                        <span
                          className={cn(
                            "absolute top-1 -left-[21px] size-2 rounded-full",
                            version.status === "active"
                              ? "bg-emerald-500"
                              : version.status === "paused"
                                ? "bg-amber-500"
                                : version.status === "cancelled"
                                  ? "bg-red-500"
                                  : "bg-muted-foreground",
                          )}
                        />
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <Badge variant="outline" className="font-mono">
                            v{version.version}
                          </Badge>
                          <Badge variant="outline" className={cn("font-normal", statusTone(version.status))}>
                            {statusLabel(version.status)}
                          </Badge>
                          <span className="text-muted-foreground">{fmtTime(version.created_at)}</span>
                          <span className="ml-auto text-muted-foreground">
                            {t("by {who}").replace("{who}", version.created_by || "—")}
                          </span>
                        </div>
                        <div className="mt-1 text-sm">{version.reason || version.summary}</div>
                      </li>
                    ))}
                  </ol>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <ClockIcon className="size-4" />
                  {t("Decisions")}
                </CardTitle>
                <CardDescription>
                  {t("Generated, reassessed, paused, resumed, cancelled, approved, rejected and refused.")}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {decisions.length === 0 ? (
                  <p className="text-muted-foreground text-sm">{t("No decisions recorded yet.")}</p>
                ) : (
                  <div className="rounded-md border">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("When")}</TableHead>
                          <TableHead>{t("Kind")}</TableHead>
                          <TableHead>{t("Version")}</TableHead>
                          <TableHead>{t("Reason")}</TableHead>
                          <TableHead>{t("By")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {decisions.map((decision) => (
                          <TableRow key={decision.id}>
                            <TableCell className="text-xs">{fmtTime(decision.created_at)}</TableCell>
                            <TableCell className="text-xs">
                              <Badge variant="outline" className="font-normal text-[10px]">
                                {decision.kind}
                              </Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              {decision.version > 0 ? `v${decision.version}` : "—"}
                            </TableCell>
                            <TableCell className="max-w-80 text-xs">{decision.reason}</TableCell>
                            <TableCell className="text-xs">{decision.created_by || "—"}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </>
      ) : null}
    </div>
  );
}
