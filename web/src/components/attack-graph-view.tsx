"use client";
"use no memo";

import * as React from "react";

import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  type NodeProps,
  Panel,
  Position,
  ReactFlow,
  type Edge as RFEdge,
  type Node as RFNode,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import {
  AlertTriangleIcon,
  ArrowRightIcon,
  BugIcon,
  CompassIcon,
  FlagIcon,
  InfoIcon,
  NetworkIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TargetIcon,
} from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { TypedGraphExplorer } from "@/components/typed-graph-explorer";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AttackGraphPath, AttackGraphResult, AttackGraphStep } from "@/lib/types";
import { cn } from "@/lib/utils";

type StepNodeData = {
  step: AttackGraphStep;
  rank: number;
  compromised: boolean;
  hypothesis: boolean;
  dimmed: boolean;
};

const NODE_META: Record<string, { tone: string; icon: typeof TargetIcon; label: string }> = {
  asset: { tone: "bg-slate-500/15 text-slate-600 dark:text-slate-300", icon: NetworkIcon, label: t("Asset") },
  endpoint: { tone: "bg-sky-500/15 text-sky-600 dark:text-sky-400", icon: CompassIcon, label: t("Endpoint") },
  service: { tone: "bg-blue-500/15 text-blue-600 dark:text-blue-400", icon: NetworkIcon, label: t("Service") },
  credential: {
    tone: "bg-violet-500/15 text-violet-600 dark:text-violet-400",
    icon: ShieldCheckIcon,
    label: t("Credential"),
  },
  finding: { tone: "bg-rose-500/15 text-rose-600 dark:text-rose-400", icon: BugIcon, label: t("Finding") },
  impact: { tone: "bg-amber-500/15 text-amber-600 dark:text-amber-400", icon: TargetIcon, label: t("Impact") },
  entry: { tone: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400", icon: FlagIcon, label: t("Entry") },
};

function StepNode({ data, selected }: NodeProps) {
  const d = data as StepNodeData;
  const meta = NODE_META[d.step.kind] ?? NODE_META.asset;
  const Icon = meta.icon;
  return (
    <div
      className={cn(
        "w-[230px] rounded-xl border-2 bg-card shadow-sm transition-opacity",
        selected ? "border-blue-500" : "border-transparent",
        d.dimmed && "opacity-35",
      )}
    >
      <Handle type="target" position={Position.Left} className="!size-2 !border-2 !bg-background" />
      <div className="flex items-center gap-2 px-3 pt-2.5 pb-1">
        <span className={cn("flex size-6 shrink-0 items-center justify-center rounded-md", meta.tone)}>
          <Icon className="size-3.5" />
        </span>
        <span className="text-muted-foreground truncate text-[11px] font-semibold uppercase tracking-wide">
          {meta.label} · {d.step.kind}
        </span>
        {d.compromised && (
          <Badge variant="destructive" className="ml-auto shrink-0 px-1 py-0 text-[10px]">
            {t("Compromised")}
          </Badge>
        )}
        {!d.compromised && d.hypothesis && (
          <Badge variant="outline" className="ml-auto shrink-0 px-1 py-0 text-[10px]">
            {t("Hypothesis")}
          </Badge>
        )}
      </div>
      <div className="line-clamp-2 px-3 pb-2 text-[13px] leading-snug">{d.step.label || d.step.key}</div>
      <div className="text-muted-foreground flex items-center gap-2 px-3 pb-2 text-[10px] tabular-nums">
        <span>
          {t("path")} #{d.rank}
        </span>
        <span>cost {d.step.cost.toFixed(2)}</span>
        {d.step.asset_id ? <span>asset {d.step.asset_id}</span> : null}
        {d.step.finding_ids?.length ? <span>{d.step.finding_ids.length} findings</span> : null}
      </div>
      <Handle type="source" position={Position.Right} className="!size-2 !border-2 !bg-background" />
    </div>
  );
}

const nodeTypes = { step: StepNode };

function fmtCost(n: number) {
  return n.toFixed(2);
}

function PathRow({ path, active, onSelect }: { path: AttackGraphPath; active: boolean; onSelect: () => void }) {
  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        "flex w-full flex-col gap-1 rounded-md border px-2.5 py-2 text-left transition-colors",
        active ? "border-blue-500/60 bg-blue-500/5" : "hover:bg-muted/60",
      )}
    >
      <div className="flex items-center gap-2 text-xs">
        <span className="text-muted-foreground tabular-nums">#{path.rank}</span>
        <span className="min-w-0 flex-1 truncate font-medium" title={`${path.entry_label} → ${path.target_label}`}>
          {path.entry_label} <ArrowRightIcon className="inline size-3" /> {path.target_label}
        </span>
        <span className="tabular-nums">{fmtCost(path.score)}</span>
      </div>
      <div className="text-muted-foreground flex flex-wrap items-center gap-1.5 text-[11px]">
        <Badge variant="outline" className="px-1 py-0">
          {t("{count} hops", { count: path.hops })}
        </Badge>
        <span>cost {fmtCost(path.cost)}</span>
        <span>confidence {Math.round(path.confidence * 100)}%</span>
        {path.compromised && (
          <Badge variant="destructive" className="px-1 py-0">
            {t("compromised")}
          </Badge>
        )}
        {path.hypothesis && (
          <Badge variant="outline" className="px-1 py-0">
            {t("hypothesis")}
          </Badge>
        )}
        {path.alternative && (
          <Badge variant="outline" className="px-1 py-0">
            {t("alternative")}
          </Badge>
        )}
        {path.verified_findings?.length ? (
          <Badge variant="secondary" className="px-1 py-0">
            {t("{count} verified", { count: path.verified_findings.length })}
          </Badge>
        ) : null}
      </div>
    </button>
  );
}

/**
 * AttackGraphView renders the attack-graph analytics result from the backend.
 * The backend returns ranked paths and steps, not a full topology, so the
 * diagram is derived strictly from those steps. Nothing is invented: an edge
 * exists only where the result recorded a step transition.
 */
export function AttackGraphView({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<AttackGraphResult | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [selectedPath, setSelectedPath] = React.useState<number | null>(null);
  const [selectedStep, setSelectedStep] = React.useState<{ rank: number; step: AttackGraphStep } | null>(null);
  const [hideHypotheses, setHideHypotheses] = React.useState(false);
  const [hideAlternatives, setHideAlternatives] = React.useState(false);
  const [compromisedOnly, setCompromisedOnly] = React.useState(false);
  const [verifiedOnly, setVerifiedOnly] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const raw = await api.taskAttackGraph(taskId);
      // Go encodes nil slices as null; normalize once so every render path can
      // treat these fields as arrays.
      setData({
        ...raw,
        entry_points: raw.entry_points ?? [],
        impact_assets: raw.impact_assets ?? [],
        paths: raw.paths ?? [],
        ranked_findings: raw.ranked_findings ?? [],
        hypotheses: raw.hypotheses ?? [],
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Attack graph unavailable"));
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const paths = React.useMemo(() => {
    if (!data) return [];
    return data.paths.filter((p) => {
      if (hideHypotheses && p.hypothesis) return false;
      if (hideAlternatives && p.alternative) return false;
      if (compromisedOnly && !p.compromised) return false;
      if (verifiedOnly && !(p.verified_findings?.length ?? 0)) return false;
      return true;
    });
  }, [data, hideHypotheses, hideAlternatives, compromisedOnly, verifiedOnly]);

  const { nodes, edges } = React.useMemo(() => {
    const nodes: RFNode<StepNodeData>[] = [];
    const edges: RFEdge[] = [];
    paths.forEach((path, row) => {
      const dimmed = selectedPath !== null && selectedPath !== path.rank;
      path.steps.forEach((step, i) => {
        const id = `${path.rank}-${i}-${step.key}`;
        nodes.push({
          id,
          type: "step",
          position: { x: i * 270, y: row * 150 },
          data: {
            step,
            rank: path.rank,
            compromised: path.compromised,
            hypothesis: path.hypothesis,
            dimmed,
          },
          draggable: true,
        });
        if (i > 0) {
          const prev = path.steps[i - 1];
          const source = `${path.rank}-${i - 1}-${prev.key}`;
          edges.push({
            id: `${source}->${id}`,
            source,
            target: id,
            label: step.via || undefined,
            animated: path.compromised && selectedPath === path.rank,
            style: {
              stroke: path.compromised ? "#f43f5e" : path.hypothesis ? "#f59e0b" : "#64748b",
              strokeWidth: selectedPath === path.rank ? 2.5 : 1.5,
              opacity: dimmed ? 0.25 : 1,
            },
            labelStyle: { fontSize: 10, fill: "currentColor", opacity: 0.75 },
            labelBgStyle: { fill: "var(--background)", fillOpacity: 0.8 },
            markerEnd: { type: MarkerType.ArrowClosed, width: 16, height: 16 },
          });
        }
      });
    });
    return { nodes, edges };
  }, [paths, selectedPath]);

  const summary = data?.summary;
  const activePath = paths.find((p) => p.rank === selectedPath) ?? null;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="outline" disabled={loading} onClick={() => void load()}>
          <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
          {t("Recompute")}
        </Button>
        <Badge variant="outline">{t("Read-only analytics")}</Badge>
        {summary && (
          <span className="text-muted-foreground text-xs tabular-nums">
            {t("{paths} paths · {assets} assets · {findings} findings", {
              paths: summary.paths,
              assets: summary.assets,
              findings: summary.findings,
            })}
          </span>
        )}
        <span className="text-muted-foreground ml-auto text-xs">
          {t("Task")} <code className="font-mono">{taskId}</code>
        </span>
      </div>

      {summary && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          {[
            { label: t("Entry points"), value: summary.entry_points, icon: FlagIcon },
            { label: t("Impact assets"), value: data?.impact_assets.length ?? 0, icon: TargetIcon },
            { label: t("Paths"), value: summary.paths, icon: ArrowRightIcon },
            { label: t("Verified findings"), value: summary.verified_findings, icon: ShieldCheckIcon },
            { label: t("Unverified findings"), value: summary.unverified_findings, icon: ShieldAlertIcon },
            { label: t("Compromised assets"), value: summary.compromised_assets, icon: AlertTriangleIcon },
          ].map((s) => (
            <Card key={s.label} className="gap-1 py-3">
              <CardContent className="px-3">
                <div className="text-muted-foreground flex items-center gap-1 text-[11px]">
                  <s.icon className="size-3" /> {s.label}
                </div>
                <div className="mt-1 text-xl font-semibold tabular-nums">{s.value}</div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-lg border px-3 py-2 text-xs">
        <label className="flex items-center gap-2" htmlFor={`${taskId}-compromised-only`}>
          <Switch id={`${taskId}-compromised-only`} checked={compromisedOnly} onCheckedChange={setCompromisedOnly} />
          {t("Compromised paths only")}
        </label>
        <label className="flex items-center gap-2" htmlFor={`${taskId}-verified-only`}>
          <Switch id={`${taskId}-verified-only`} checked={verifiedOnly} onCheckedChange={setVerifiedOnly} />
          {t("Paths with verified findings")}
        </label>
        <label className="flex items-center gap-2" htmlFor={`${taskId}-hide-hypotheses`}>
          <Switch id={`${taskId}-hide-hypotheses`} checked={hideHypotheses} onCheckedChange={setHideHypotheses} />
          {t("Hide hypotheses")}
        </label>
        <label className="flex items-center gap-2" htmlFor={`${taskId}-hide-alternatives`}>
          <Switch id={`${taskId}-hide-alternatives`} checked={hideAlternatives} onCheckedChange={setHideAlternatives} />
          {t("Hide alternatives")}
        </label>
        {activePath && (
          <Button size="sm" variant="ghost" className="ml-auto h-7" onClick={() => setSelectedPath(null)}>
            {t("Clear highlight")}
          </Button>
        )}
      </div>

      {error && !data && (
        <Card className="border-red-500/30">
          <CardContent className="flex flex-col items-start gap-2 py-6 text-sm">
            <div className="flex items-center gap-2 font-medium text-red-600 dark:text-red-400">
              <AlertTriangleIcon className="size-4" /> {t("Attack graph unavailable")}
            </div>
            <p className="text-muted-foreground">{error}</p>
            <Button size="sm" variant="outline" onClick={() => void load()}>
              {t("Retry")}
            </Button>
          </CardContent>
        </Card>
      )}

      {loading && !data && (
        <div className="flex items-center justify-center py-24">
          <Spinner />
        </div>
      )}

      {data && (
        <div className="grid min-h-0 grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
          <Card className="flex min-h-[32rem] flex-col overflow-hidden py-0">
            <div className="flex items-center gap-2 border-b px-3 py-2 text-xs">
              <NetworkIcon className="size-3.5" />
              <span className="font-medium">{t("Derived path diagram")}</span>
              <span className="text-muted-foreground ml-auto hidden sm:inline">
                {t("drag to pan · scroll to zoom · click a node for details")}
              </span>
            </div>
            <div className="min-h-0 flex-1">
              {paths.length === 0 ? (
                <div className="text-muted-foreground flex h-[30rem] flex-col items-center justify-center gap-2 text-sm">
                  <InfoIcon className="size-5" />
                  {data.paths.length === 0
                    ? t("No attack path was derived from this task's recorded facts and findings.")
                    : t("No path matches the current filters.")}
                </div>
              ) : (
                <ReactFlow
                  nodes={nodes}
                  edges={edges}
                  nodeTypes={nodeTypes}
                  fitView
                  minZoom={0.15}
                  maxZoom={2}
                  onNodeClick={(_, node) => {
                    const d = node.data as StepNodeData;
                    setSelectedStep({ rank: d.rank, step: d.step });
                    setSelectedPath(d.rank);
                  }}
                  onPaneClick={() => setSelectedStep(null)}
                >
                  <Background variant={BackgroundVariant.Dots} gap={18} size={1} />
                  <Controls showInteractive={false} />
                  <MiniMap pannable zoomable className="!bg-background" />
                  <Panel position="top-left">
                    <Badge variant="secondary">{t("{count} paths shown", { count: paths.length })}</Badge>
                  </Panel>
                </ReactFlow>
              )}
            </div>
          </Card>

          <div className="flex min-h-0 flex-col gap-4">
            <Card className="flex max-h-[24rem] min-h-0 flex-col">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">{t("Ranked paths")}</CardTitle>
                <CardDescription className="text-xs">
                  {t("Selected paths are highlighted in the diagram.")}
                </CardDescription>
              </CardHeader>
              <CardContent className="min-h-0 flex-1 space-y-1 overflow-auto">
                {paths.map((p) => (
                  <PathRow
                    key={p.rank}
                    path={p}
                    active={selectedPath === p.rank}
                    onSelect={() => setSelectedPath((cur) => (cur === p.rank ? null : p.rank))}
                  />
                ))}
                {paths.length === 0 && <p className="text-muted-foreground text-xs">{t("No paths.")}</p>}
              </CardContent>
            </Card>

            <Card className="min-h-0 flex-1">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">{t("Selection")}</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                {selectedStep ? (
                  <>
                    <div className="space-y-1">
                      <div className="text-muted-foreground">{t("Step")}</div>
                      <div className="font-medium break-words">{selectedStep.step.label}</div>
                      <div className="text-muted-foreground font-mono break-all">{selectedStep.step.key}</div>
                    </div>
                    <Separator />
                    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
                      <dt className="text-muted-foreground">{t("Kind")}</dt>
                      <dd>{selectedStep.step.kind}</dd>
                      <dt className="text-muted-foreground">{t("Path")}</dt>
                      <dd>#{selectedStep.rank}</dd>
                      <dt className="text-muted-foreground">{t("Cost")}</dt>
                      <dd className="tabular-nums">{fmtCost(selectedStep.step.cost)}</dd>
                      {selectedStep.step.via && (
                        <>
                          <dt className="text-muted-foreground">{t("Via")}</dt>
                          <dd>{selectedStep.step.via}</dd>
                        </>
                      )}
                      {selectedStep.step.asset_id ? (
                        <>
                          <dt className="text-muted-foreground">{t("Asset")}</dt>
                          <dd className="tabular-nums">#{selectedStep.step.asset_id}</dd>
                        </>
                      ) : null}
                      {selectedStep.step.finding_ids?.length ? (
                        <>
                          <dt className="text-muted-foreground">{t("Findings")}</dt>
                          <dd className="flex flex-wrap gap-1">
                            {selectedStep.step.finding_ids.map((id) => (
                              <Badge key={id} variant="outline" className="font-mono">
                                #{id}
                              </Badge>
                            ))}
                          </dd>
                        </>
                      ) : null}
                    </dl>
                  </>
                ) : activePath ? (
                  <>
                    <div className="space-y-1">
                      <div className="text-muted-foreground">
                        {t("Path")} #{activePath.rank}
                      </div>
                      <div className="font-medium break-words">
                        {activePath.entry_label} → {activePath.target_label}
                      </div>
                    </div>
                    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
                      <dt className="text-muted-foreground">{t("Score")}</dt>
                      <dd className="tabular-nums">{fmtCost(activePath.score)}</dd>
                      <dt className="text-muted-foreground">{t("Cost")}</dt>
                      <dd className="tabular-nums">{fmtCost(activePath.cost)}</dd>
                      <dt className="text-muted-foreground">{t("Confidence")}</dt>
                      <dd className="tabular-nums">{Math.round(activePath.confidence * 100)}%</dd>
                      <dt className="text-muted-foreground">{t("Impact")}</dt>
                      <dd className="tabular-nums">{fmtCost(activePath.impact)}</dd>
                      <dt className="text-muted-foreground">{t("Hops")}</dt>
                      <dd className="tabular-nums">{activePath.hops}</dd>
                    </dl>
                    {activePath.findings?.length ? (
                      <div className="flex flex-wrap gap-1">
                        {activePath.findings.map((id) => (
                          <Badge key={id} variant="secondary" className="font-mono">
                            #{id}
                          </Badge>
                        ))}
                      </div>
                    ) : null}
                  </>
                ) : (
                  <p className="text-muted-foreground">
                    {t("Click a node or a ranked path to inspect it. Nothing here is inferred by the UI.")}
                  </p>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {data && data.ranked_findings.length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">{t("Findings by graph contribution")}</CardTitle>
            <CardDescription className="text-xs">
              {t("Contextual scores come from the backend analytics, not from a raw CVSS band.")}
            </CardDescription>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-muted-foreground border-b text-left">
                  <th className="py-1.5 pr-3 font-medium">ID</th>
                  <th className="py-1.5 pr-3 font-medium">{t("Finding")}</th>
                  <th className="py-1.5 pr-3 font-medium">{t("Severity")}</th>
                  <th className="py-1.5 pr-3 font-medium">{t("Verification")}</th>
                  <th className="py-1.5 pr-3 text-right font-medium">{t("Score")}</th>
                  <th className="py-1.5 pr-3 text-right font-medium">{t("Paths")}</th>
                  <th className="py-1.5 font-medium">{t("Why")}</th>
                </tr>
              </thead>
              <tbody>
                {data.ranked_findings.map((f) => (
                  <tr key={f.finding_id} className="border-b last:border-0">
                    <td className="py-1.5 pr-3 font-mono">#{f.finding_id}</td>
                    <td className="max-w-[18rem] py-1.5 pr-3">
                      <div className="truncate" title={f.name}>
                        {f.name}
                      </div>
                      {f.asset_label && <div className="text-muted-foreground truncate">{f.asset_label}</div>}
                    </td>
                    <td className="py-1.5 pr-3">
                      {f.severity ? <StatusBadge domain="severity" value={f.severity} /> : "—"}
                    </td>
                    <td className="py-1.5 pr-3">
                      <Badge variant={f.verification === "verified" ? "secondary" : "outline"}>
                        {f.verification || "—"}
                        {f.poe ? ` · POE ${f.poe}` : ""}
                      </Badge>
                    </td>
                    <td className="py-1.5 pr-3 text-right tabular-nums">{f.score.toFixed(2)}</td>
                    <td className="py-1.5 pr-3 text-right tabular-nums">{f.paths}</td>
                    <td className="text-muted-foreground max-w-[22rem] py-1.5">{f.why}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      )}

      {data && (data.excluded?.length || data.notes?.length || data.truncated) && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">{t("Limitations & exclusions")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            <p className="text-muted-foreground">
              {t(
                "The analytics result exposes ranked paths and their steps, not a complete node/edge topology. This diagram draws only those recorded transitions; links the result does not contain are not implied.",
              )}
            </p>
            {data.truncated && (
              <Badge variant="outline" className="text-amber-600 dark:text-amber-400">
                {t("The result was truncated by the backend limits.")}
              </Badge>
            )}
            {data.notes?.map((n, i) => (
              <p key={i} className="text-muted-foreground">
                • {n}
              </p>
            ))}
            {data.excluded && data.excluded.length > 0 && (
              <div>
                <div className="text-muted-foreground mb-1 font-medium">{t("Excluded findings")}</div>
                <ul className="list-disc pl-5">
                  {data.excluded.map((e) => (
                    <li key={e.finding_id}>
                      <span className="font-mono">#{e.finding_id}</span> {e.name} — {e.reason}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <TypedGraphExplorer taskId={taskId} />
    </div>
  );
}
