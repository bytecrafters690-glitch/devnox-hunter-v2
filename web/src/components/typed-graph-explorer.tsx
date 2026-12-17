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
  Position,
  ReactFlow,
  type Edge as RFEdge,
  type Node as RFNode,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import {
  BoxesIcon,
  CloudIcon,
  DownloadIcon,
  FingerprintIcon,
  HistoryIcon,
  KeyRoundIcon,
  LockIcon,
  NetworkIcon,
  RefreshCwIcon,
  SearchIcon,
  ServerIcon,
  ShieldCheckIcon,
  ShieldIcon,
  UsersIcon,
  WaypointsIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  GraphEntity,
  GraphEvent,
  GraphEvidenceRef,
  GraphRelationship,
  TypedGraphEntityPayload,
  TypedGraphPayload,
} from "@/lib/types";
import { cn } from "@/lib/utils";

type EntityNodeData = {
  entity: GraphEntity;
  dimmed: boolean;
};

const STATE_TONE: Record<string, string> = {
  validated: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
  partially_validated: "bg-teal-500/15 text-teal-700 dark:text-teal-400",
  hypothesized: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  inferred: "bg-sky-500/15 text-sky-700 dark:text-sky-400",
  rejected: "bg-rose-500/15 text-rose-700 dark:text-rose-400",
  blocked: "bg-orange-500/15 text-orange-700 dark:text-orange-400",
  unknown: "bg-slate-500/15 text-slate-600 dark:text-slate-300",
};

const STATE_KEYS = ["validated", "partially_validated", "hypothesized", "inferred", "rejected", "blocked", "unknown"];

function stateLabel(state: string) {
  switch (state) {
    case "validated":
      return t("Validated");
    case "partially_validated":
      return t("Partially validated");
    case "hypothesized":
      return t("Hypothesized");
    case "inferred":
      return t("Inferred");
    case "rejected":
      return t("Rejected");
    case "blocked":
      return t("Blocked");
    default:
      return t("Unknown");
  }
}

function kindLabel(kind: string) {
  switch (kind) {
    case "root_domain":
      return t("Root domain");
    case "subdomain":
      return t("Subdomain");
    case "ip":
      return t("IP address");
    case "host":
      return t("Host");
    case "service":
      return t("Service");
    case "endpoint":
      return t("Endpoint");
    case "app":
      return t("Application");
    case "credential":
      return t("Credential");
    case "finding":
      return t("Finding");
    case "identity":
      return t("Identity");
    case "iam_role":
      return t("IAM role");
    case "permission":
      return t("Permission");
    case "group":
      return t("Group");
    case "trust":
      return t("Trust");
    case "control":
      return t("Security control");
    case "boundary":
      return t("Network boundary");
    case "cloud_resource":
      return t("Cloud resource");
  }
  return kind;
}

const KIND_ICON: Record<string, typeof NetworkIcon> = {
  root_domain: WaypointsIcon,
  subdomain: WaypointsIcon,
  ip: NetworkIcon,
  host: ServerIcon,
  service: ServerIcon,
  endpoint: BoxesIcon,
  app: BoxesIcon,
  credential: KeyRoundIcon,
  finding: ShieldIcon,
  identity: FingerprintIcon,
  iam_role: ShieldCheckIcon,
  permission: LockIcon,
  group: UsersIcon,
  trust: UsersIcon,
  control: ShieldCheckIcon,
  boundary: NetworkIcon,
  cloud_resource: CloudIcon,
};

function EntityNode({ data, selected }: NodeProps) {
  const d = data as EntityNodeData;
  const Icon = KIND_ICON[d.entity.kind] ?? NetworkIcon;
  return (
    <div
      className={cn(
        "w-[220px] rounded-xl border-2 bg-card shadow-sm transition-opacity",
        selected ? "border-blue-500" : "border-border",
        d.dimmed && "opacity-30",
      )}
    >
      <Handle type="target" position={Position.Left} className="!size-2 !border-2 !bg-background" />
      <div className="flex items-center gap-2 px-3 pt-2 pb-1">
        <span className={cn("flex size-6 shrink-0 items-center justify-center rounded-md", STATE_TONE[d.entity.state])}>
          <Icon className="size-3.5" />
        </span>
        <span className="text-muted-foreground truncate text-[11px] font-semibold uppercase tracking-wide">
          {kindLabel(d.entity.kind)}
        </span>
        <span className={cn("ml-auto shrink-0 rounded px-1 py-0 text-[10px]", STATE_TONE[d.entity.state])}>
          {stateLabel(d.entity.state)}
        </span>
      </div>
      <div className="line-clamp-2 px-3 pb-2 text-[13px] leading-snug">{d.entity.label || d.entity.stable_id}</div>
      <div className="text-muted-foreground flex items-center gap-2 px-3 pb-2 text-[10px] tabular-nums">
        <span>{Math.round(d.entity.confidence * 100)}%</span>
        <span className="truncate">{d.entity.source}</span>
      </div>
      <Handle type="source" position={Position.Right} className="!size-2 !border-2 !bg-background" />
    </div>
  );
}

const nodeTypes = { entity: EntityNode };

// layeredPositions assigns each node to the first depth reachable by a
// topological walk, so recorded relationships drive the layout. Cycles and
// unreachable nodes fall back to depth 0 instead of being dropped.
function layeredPositions(entities: GraphEntity[], relationships: GraphRelationship[]) {
  const ids = new Set(entities.map((e) => e.stable_id));
  const indeg = new Map<string, number>();
  const out = new Map<string, string[]>();
  for (const e of entities) indeg.set(e.stable_id, 0);
  for (const r of relationships) {
    if (!ids.has(r.from) || !ids.has(r.to) || r.from === r.to) continue;
    out.set(r.from, [...(out.get(r.from) ?? []), r.to]);
    indeg.set(r.to, (indeg.get(r.to) ?? 0) + 1);
  }
  const depth = new Map<string, number>();
  const queue = entities
    .filter((e) => (indeg.get(e.stable_id) ?? 0) === 0)
    .map((e) => e.stable_id)
    .sort();
  for (const id of queue) depth.set(id, 0);
  const walk = [...queue];
  while (walk.length) {
    const cur = walk.shift() as string;
    const next = [...(out.get(cur) ?? [])].sort();
    for (const to of next) {
      const candidate = (depth.get(cur) ?? 0) + 1;
      if (!depth.has(to) || candidate > (depth.get(to) ?? 0)) depth.set(to, candidate);
      if (!walk.includes(to)) walk.push(to);
    }
  }
  for (const e of entities) if (!depth.has(e.stable_id)) depth.set(e.stable_id, 0);
  const rows = new Map<number, string[]>();
  for (const e of entities) {
    const d = Math.min(depth.get(e.stable_id) ?? 0, 8);
    rows.set(d, [...(rows.get(d) ?? []), e.stable_id]);
  }
  const pos = new Map<string, { x: number; y: number }>();
  for (const [d, list] of rows) {
    list.sort();
    list.forEach((id, i) => {
      pos.set(id, { x: d * 280, y: i * 130 });
    });
  }
  return pos;
}

function evidenceLines(evidence: GraphEvidenceRef[] | null) {
  if (!evidence || evidence.length === 0) return [];
  return evidence.map((e) => {
    const parts = [e.kind];
    if (e.ref) parts.push(e.ref);
    if (e.finding_id) parts.push(`finding #${e.finding_id}`);
    if (e.asset_id) parts.push(`asset #${e.asset_id}`);
    if (e.verification_id) parts.push(`verification #${e.verification_id}`);
    if (e.note) parts.push(e.note);
    return parts.join(" · ");
  });
}

export function TypedGraphExplorer({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<TypedGraphPayload | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");
  const [kind, setKind] = React.useState("");
  const [state, setState] = React.useState("");
  const [relType, setRelType] = React.useState("");
  const [search, setSearch] = React.useState("");
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [selectedEdge, setSelectedEdge] = React.useState<GraphRelationship | null>(null);
  const [detail, setDetail] = React.useState<TypedGraphEntityPayload | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [detailError, setDetailError] = React.useState("");
  const [exporting, setExporting] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setData(await api.taskGraph(taskId, { limit: 400 }));
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Graph unavailable"));
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    setDetailError("");
    api
      .taskGraphEntity(taskId, selectedId)
      .then((payload) => {
        if (!cancelled) setDetail(payload);
      })
      .catch((e) => {
        if (!cancelled) {
          setDetail(null);
          setDetailError(e instanceof Error ? e.message : t("Detail unavailable"));
        }
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [taskId, selectedId]);

  const entities = React.useMemo(() => data?.entities ?? [], [data]);
  const relationships = React.useMemo(() => data?.relationships ?? [], [data]);

  const kinds = React.useMemo(() => Array.from(new Set(entities.map((e) => e.kind))).sort(), [entities]);
  const relTypes = React.useMemo(() => Array.from(new Set(relationships.map((r) => r.type))).sort(), [relationships]);

  const visibleEntities = React.useMemo(() => {
    const needle = search.trim().toLowerCase();
    return entities.filter((e) => {
      if (kind && e.kind !== kind) return false;
      if (state && e.state !== state) return false;
      if (!needle) return true;
      return (
        e.stable_id.toLowerCase().includes(needle) ||
        e.label.toLowerCase().includes(needle) ||
        e.explanation.toLowerCase().includes(needle)
      );
    });
  }, [entities, kind, state, search]);

  const visibleIds = React.useMemo(() => new Set(visibleEntities.map((e) => e.stable_id)), [visibleEntities]);
  const visibleRelationships = React.useMemo(
    () =>
      relationships.filter((r) => visibleIds.has(r.from) && visibleIds.has(r.to) && (!relType || r.type === relType)),
    [relationships, visibleIds, relType],
  );

  const positions = React.useMemo(
    () => layeredPositions(visibleEntities, visibleRelationships),
    [visibleEntities, visibleRelationships],
  );

  const nodes = React.useMemo<RFNode[]>(
    () =>
      visibleEntities.map((e) => ({
        id: e.stable_id,
        type: "entity",
        position: positions.get(e.stable_id) ?? { x: 0, y: 0 },
        data: { entity: e, dimmed: selectedId !== null && selectedId !== e.stable_id } satisfies EntityNodeData,
        draggable: true,
      })),
    [visibleEntities, positions, selectedId],
  );

  const edges = React.useMemo<RFEdge[]>(
    () =>
      visibleRelationships.map((r) => {
        const dimmed = selectedId !== null && selectedId !== r.from && selectedId !== r.to;
        const blocked = r.state === "blocked" || r.state === "rejected";
        return {
          id: String(r.id),
          source: r.from,
          target: r.to,
          label: r.type,
          animated: !blocked && r.state === "validated",
          style: {
            stroke: blocked ? "#f97316" : r.state === "validated" ? "#10b981" : "#94a3b8",
            strokeWidth: selectedEdge?.id === r.id ? 2.6 : 1.5,
            strokeDasharray: blocked ? "5 4" : undefined,
            opacity: dimmed ? 0.2 : 1,
          },
          labelStyle: { fontSize: 10, fill: "currentColor", opacity: 0.75 },
          labelBgStyle: { fill: "var(--background)", fillOpacity: 0.85 },
          markerEnd: { type: MarkerType.ArrowClosed, width: 16, height: 16 },
          data: { relationship: r },
        } satisfies RFEdge;
      }),
    [visibleRelationships, selectedId, selectedEdge],
  );

  const refreshSnapshot = async () => {
    setRefreshing(true);
    setError("");
    setNotice("");
    try {
      const result = await api.refreshTaskAttackPaths(taskId);
      const snap = result.graph;
      setNotice(
        snap
          ? t("Snapshot stored: {entities} entities · {relationships} relationships", {
              entities: snap.entities,
              relationships: snap.relationships,
            })
          : t("Snapshot stored"),
      );
      await load();
      if (selectedId) {
        try {
          setDetail(await api.taskGraphEntity(taskId, selectedId));
        } catch {
          setSelectedId(null);
        }
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Graph unavailable"));
    } finally {
      setRefreshing(false);
    }
  };

  const download = async (format: "json" | "graphml" | "dot") => {
    setExporting(format);
    setError("");
    try {
      const { text, contentType } = await api.taskGraphExport(taskId, format);
      const blob = new Blob([text], { type: contentType || "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `task-${taskId}-attack-graph.${format}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Export failed"));
    } finally {
      setExporting("");
    }
  };

  const selectedEntity = detail?.entity ?? null;

  return (
    <Card>
      <CardHeader className="gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <BoxesIcon className="size-4" />
            {t("Typed attack graph")}
          </CardTitle>
          <Badge variant="outline">{t("Stored evidence graph")}</Badge>
          <span className="text-muted-foreground text-xs tabular-nums">
            {data
              ? t("Showing {count} of {total} stored entities", { count: entities.length, total: data.total })
              : null}
          </span>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" disabled={refreshing || loading} onClick={() => void refreshSnapshot()}>
              <RefreshCwIcon className={cn("size-4", refreshing && "animate-spin")} />
              {t("Refresh snapshot")}
            </Button>
            <Button size="sm" variant="ghost" disabled={loading} onClick={() => void load()}>
              {t("Reload")}
            </Button>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("Search entities")}
              className="h-8 w-56 pl-7"
              aria-label={t("Search entities")}
            />
          </div>
          <NativeSelect
            size="sm"
            value={kind}
            onChange={(e) => setKind(e.target.value)}
            aria-label={t("Filter by kind")}
          >
            <NativeSelectOption value="">{t("All kinds")}</NativeSelectOption>
            {kinds.map((k) => (
              <NativeSelectOption key={k} value={k}>
                {kindLabel(k)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <NativeSelect
            size="sm"
            value={state}
            onChange={(e) => setState(e.target.value)}
            aria-label={t("Filter by state")}
          >
            <NativeSelectOption value="">{t("All states")}</NativeSelectOption>
            {STATE_KEYS.map((s) => (
              <NativeSelectOption key={s} value={s}>
                {stateLabel(s)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <NativeSelect
            size="sm"
            value={relType}
            onChange={(e) => setRelType(e.target.value)}
            aria-label={t("Filter by relationship")}
          >
            <NativeSelectOption value="">{t("All relationships")}</NativeSelectOption>
            {relTypes.map((r) => (
              <NativeSelectOption key={r} value={r}>
                {r}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <div className="ml-auto flex items-center gap-1">
            {(["json", "graphml", "dot"] as const).map((f) => (
              <Button key={f} size="sm" variant="outline" disabled={exporting !== ""} onClick={() => void download(f)}>
                <DownloadIcon className="size-3.5" />
                {f.toUpperCase()}
              </Button>
            ))}
          </div>
        </div>
        {notice ? <p className="text-xs text-emerald-600 dark:text-emerald-400">{notice}</p> : null}
        {error ? <p className="text-destructive text-xs">{error}</p> : null}
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {loading && !data ? (
          <div className="text-muted-foreground flex items-center gap-2 py-16 text-sm">
            <Spinner /> {t("Loading graph…")}
          </div>
        ) : entities.length === 0 ? (
          <div className="flex flex-col items-start gap-1 py-12">
            <p className="text-sm font-medium">{t("No typed graph snapshot yet")}</p>
            <p className="text-muted-foreground text-xs">
              {t("Refresh the snapshot from recorded facts to populate the graph.")}
            </p>
          </div>
        ) : (
          <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_360px]">
            <div className="h-[560px] overflow-hidden rounded-lg border">
              <ReactFlow
                nodes={nodes}
                edges={edges}
                nodeTypes={nodeTypes}
                fitView
                minZoom={0.2}
                proOptions={{ hideAttribution: true }}
                onNodeClick={(_event, node) => {
                  setSelectedEdge(null);
                  setSelectedId(node.id);
                }}
                onEdgeClick={(_event, edge) => {
                  const rel = visibleRelationships.find((r) => String(r.id) === edge.id) ?? null;
                  setSelectedEdge(rel);
                  setSelectedId(null);
                }}
                onPaneClick={() => {
                  setSelectedId(null);
                  setSelectedEdge(null);
                }}
              >
                <Background variant={BackgroundVariant.Dots} gap={18} size={1} />
                <Controls showInteractive={false} />
                <MiniMap pannable zoomable className="!bg-background" />
              </ReactFlow>
            </div>
            <div className="min-h-[200px] rounded-lg border p-3">
              {selectedEdge ? (
                <EdgeDetail edge={selectedEdge} />
              ) : selectedId ? (
                <EntityDetail loading={detailLoading} error={detailError} detail={selectedEntity ? detail : null} />
              ) : (
                <p className="text-muted-foreground py-10 text-center text-xs">
                  {t("Select a node to inspect its evidence and history.")}
                </p>
              )}
            </div>
          </div>
        )}
        <p className="text-muted-foreground text-[11px]">{data?.note}</p>
      </CardContent>
    </Card>
  );
}

function DetailRow({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 text-xs">
      <span className="text-muted-foreground shrink-0">{label}</span>
      <span className="min-w-0 break-words text-right">{value}</span>
    </div>
  );
}

function EvidenceList({ evidence }: { evidence: GraphEvidenceRef[] | null }) {
  const lines = evidenceLines(evidence);
  if (lines.length === 0) return <p className="text-muted-foreground text-xs">{t("No evidence recorded")}</p>;
  return (
    <ul className="flex flex-col gap-1 text-xs">
      {lines.map((line, i) => (
        <li key={`${i}-${line}`} className="rounded border bg-muted/30 px-2 py-1 font-mono text-[11px]">
          {line}
        </li>
      ))}
    </ul>
  );
}

function EventList({ events }: { events: GraphEvent[] }) {
  if (events.length === 0) return <p className="text-muted-foreground text-xs">{t("No history recorded")}</p>;
  return (
    <ul className="flex flex-col gap-1.5 text-xs">
      {events.map((e) => (
        <li key={e.id} className="rounded border px-2 py-1.5">
          <div className="flex items-center gap-2">
            <Badge variant="outline" className="px-1 py-0 text-[10px]">
              {e.kind}
            </Badge>
            <span className="text-muted-foreground text-[10px] tabular-nums">
              {e.previous_state ? `${e.previous_state} → ` : ""}
              {e.state}
            </span>
            <span className="text-muted-foreground ml-auto text-[10px]">{formatTime(e.created_at)}</span>
          </div>
          {e.reason ? <p className="text-muted-foreground mt-1 text-[11px]">{e.reason}</p> : null}
        </li>
      ))}
    </ul>
  );
}

function EntityDetail({
  loading,
  error,
  detail,
}: {
  loading: boolean;
  error: string;
  detail: TypedGraphEntityPayload | null;
}) {
  if (loading && !detail) {
    return (
      <div className="text-muted-foreground flex items-center gap-2 py-10 text-xs">
        <Spinner /> {t("Loading detail…")}
      </div>
    );
  }
  if (error) return <p className="text-destructive text-xs">{error}</p>;
  if (!detail) return null;
  const e = detail.entity;
  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-semibold" title={e.label}>
            {e.label || e.stable_id}
          </p>
          <p className="text-muted-foreground truncate font-mono text-[10px]" title={e.stable_id}>
            {e.stable_id}
          </p>
        </div>
        <span className={cn("rounded px-1.5 py-0.5 text-[10px]", STATE_TONE[e.state])}>{stateLabel(e.state)}</span>
      </div>
      <Separator />
      <DetailRow label={t("Kind")} value={kindLabel(e.kind)} />
      <DetailRow label={t("Confidence")} value={`${Math.round(e.confidence * 100)}%`} />
      <DetailRow label={t("Source")} value={e.source || "—"} />
      {e.ingested ? <DetailRow label={t("Ingested")} value={t("Yes")} /> : null}
      {e.asset_id ? <DetailRow label={t("Asset")} value={`#${e.asset_id}`} /> : null}
      {e.finding_id ? <DetailRow label={t("Finding")} value={`#${e.finding_id}`} /> : null}
      <DetailRow label={t("First seen")} value={formatTime(e.first_seen)} />
      <DetailRow label={t("Last seen")} value={formatTime(e.last_seen)} />
      {e.explanation ? <p className="text-muted-foreground text-xs">{e.explanation}</p> : null}
      <div>
        <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide">{t("Evidence")}</p>
        <EvidenceList evidence={e.evidence} />
      </div>
      {e.attributes && Object.keys(e.attributes as Record<string, unknown>).length > 0 ? (
        <div>
          <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide">{t("Attributes")}</p>
          <pre className="max-h-32 overflow-auto rounded border bg-muted/30 p-2 text-[10px]">
            {JSON.stringify(e.attributes, null, 2)}
          </pre>
        </div>
      ) : null}
      <div>
        <p className="mb-1 flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wide">
          <WaypointsIcon className="size-3" /> {t("Incident relationships")}
        </p>
        {detail.relationships.length === 0 ? (
          <p className="text-muted-foreground text-xs">{t("No relationships recorded")}</p>
        ) : (
          <ul className="flex flex-col gap-1 text-[11px]">
            {detail.relationships.map((r) => (
              <li key={r.id} className="rounded border px-2 py-1">
                <div className="flex items-center gap-1.5">
                  <Badge variant="outline" className="px-1 py-0 text-[10px]">
                    {r.type}
                  </Badge>
                  <span className={cn("rounded px-1 py-0 text-[10px]", STATE_TONE[r.state])}>
                    {stateLabel(r.state)}
                  </span>
                  <span className="text-muted-foreground ml-auto tabular-nums">{Math.round(r.confidence * 100)}%</span>
                </div>
                <p className="text-muted-foreground mt-0.5 truncate font-mono">
                  {r.from} → {r.to}
                </p>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div>
        <p className="mb-1 flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wide">
          <HistoryIcon className="size-3" /> {t("History")}
        </p>
        <EventList events={detail.events} />
      </div>
    </div>
  );
}

function EdgeDetail({ edge }: { edge: GraphRelationship }) {
  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center gap-2">
        <Badge variant="outline">{edge.type}</Badge>
        <span className={cn("rounded px-1.5 py-0.5 text-[10px]", STATE_TONE[edge.state])}>
          {stateLabel(edge.state)}
        </span>
      </div>
      <DetailRow label={t("From")} value={<code className="font-mono text-[11px]">{edge.from}</code>} />
      <DetailRow label={t("To")} value={<code className="font-mono text-[11px]">{edge.to}</code>} />
      <DetailRow label={t("Confidence")} value={`${Math.round(edge.confidence * 100)}%`} />
      <DetailRow label={t("Source")} value={edge.source || "—"} />
      <DetailRow label={t("First seen")} value={formatTime(edge.first_seen)} />
      <DetailRow label={t("Last seen")} value={formatTime(edge.last_seen)} />
      {edge.explanation ? <p className="text-muted-foreground text-xs">{edge.explanation}</p> : null}
      <div>
        <p className="mb-1 text-[11px] font-semibold uppercase tracking-wide">{t("Evidence")}</p>
        <EvidenceList evidence={edge.evidence} />
      </div>
    </div>
  );
}

function formatTime(raw: string) {
  if (!raw) return "—";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleString();
}
