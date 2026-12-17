"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  DownloadIcon,
  KeyRoundIcon,
  PackageSearchIcon,
  PlayIcon,
  SearchIcon,
  ShieldAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { OperationJobCard } from "@/components/operation-status";
import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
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
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { VerificationBadge } from "@/components/verification-badge";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import type { Finding, FindingQuery, OperationJob, Severity, VerificationStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

// Which curated intelligence view this is. Both are ordinary findings whose
// vulnclass is set by the producing agent tool; filtering uses the public
// findings API, so no new backend surface is needed.
export type IntelligenceKind = "secret" | "dependency";

const KIND_META: Record<
  IntelligenceKind,
  {
    title: string;
    subtitle: string;
    icon: React.ElementType;
    empty: string;
    /** Which evidence keys are safe to render. Secrets use an allowlist: the raw value is never shown. */
    fields?: string[];
    accent: string;
  }
> = {
  secret: {
    title: t("Secret intelligence"),
    subtitle: t("Local secret scan results. Values are stored redacted; raw secrets are never displayed."),
    icon: KeyRoundIcon,
    empty: t("No secret findings yet"),
    // Explicit allowlist: anything not listed here (including any accidental
    // plaintext the producer might add later) is never rendered.
    fields: [
      "Rule",
      "Description",
      "Location",
      "Redacted value",
      "Value hash",
      "Entropy",
      "Tags",
      "Rule source",
      "Line (secret replaced)",
    ],
    accent: "text-amber-500",
  },
  dependency: {
    title: t("Dependency intelligence"),
    subtitle: t(
      "OSV-Scanner dependency findings. Package, vulnerability, CVSS and fixed versions come from the recorded scan evidence.",
    ),
    icon: PackageSearchIcon,
    empty: t("No dependency findings yet"),
    accent: "text-blue-500",
  },
};

// EvidenceField is one labelled block parsed from a finding's evidence text.
interface EvidenceField {
  key: string;
  value: string;
}

// parseEvidence splits the plain-text evidence written by the agent tools into
// labelled fields ("Key: value"), keeping continuation lines and reference
// bullets attached to the preceding label.
function parseEvidence(text: string): { title: string; fields: EvidenceField[] } {
  const lines = (text ?? "").split(/\r?\n/);
  const title = (lines[0] ?? "").trim();
  const fields: EvidenceField[] = [];
  let current: EvidenceField | null = null;
  for (const raw of lines.slice(1)) {
    const line = raw.trimEnd();
    if (!line.trim()) continue;
    const m = /^([A-Za-z][A-Za-z0-9 ()/_-]{0,40}):\s*(.*)$/.exec(line.trim());
    if (m) {
      current = { key: m[1].trim(), value: m[2].trim() };
      fields.push(current);
    } else if (current) {
      current.value = current.value ? `${current.value}\n${line.trim()}` : line.trim();
    }
  }
  return { title, fields };
}

function visibleFields(kind: IntelligenceKind, text: string): EvidenceField[] {
  const { fields } = parseEvidence(text);
  const allow = KIND_META[kind].fields;
  return allow ? fields.filter((f) => allow.includes(f.key)) : fields;
}

function fieldValue(text: string, key: string): string {
  return parseEvidence(text).fields.find((f) => f.key === key)?.value ?? "";
}

// itemTitle picks the most useful one-line identity for the table row.
function itemTitle(kind: IntelligenceKind, f: Finding): string {
  if (kind === "secret") {
    const rule = fieldValue(f.evidence, "Rule");
    const loc = fieldValue(f.evidence, "Location");
    if (rule || loc) return [rule, loc].filter(Boolean).join(" · ");
  } else {
    const pkg = fieldValue(f.evidence, "Package");
    const vuln = fieldValue(f.evidence, "Vulnerability");
    if (pkg || vuln) return [pkg, vuln].filter(Boolean).join(" · ");
  }
  // Empty strings must fall back too, so `||` is intentional here rather than `??`.
  // biome-ignore lint/nursery/useNullishCoalescing: empty strings need the fallback.
  return f.name || f.vulnclass || t("Uncategorized");
}

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString(intlLocale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const VERIFICATION_STATUSES: VerificationStatus[] = [
  "verified",
  "unverified",
  "blocked",
  "not_assessed",
  "false_positive",
];

const PAGE_SIZES = [20, 50, 100];

export function IntelligenceFindingsView({ kind }: { kind: IntelligenceKind }) {
  const meta = KIND_META[kind];
  const Icon = meta.icon;

  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [query, setQuery] = React.useState("");
  const [queryQ, setQueryQ] = React.useState("");
  const [severity, setSeverity] = React.useState<"all" | Severity>("all");
  const [verification, setVerification] = React.useState<"all" | VerificationStatus>("all");
  const [task, setTask] = React.useState("");

  const [items, setItems] = React.useState<Finding[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");

  const [selected, setSelected] = React.useState<Finding | null>(null);
  const [exportOpen, setExportOpen] = React.useState(false);
  const [exportFormat, setExportFormat] = React.useState<"csv" | "json">("csv");
  const [exportAll, setExportAll] = React.useState(false);
  const [exporting, setExporting] = React.useState(false);

  const [tasks, setTasks] = React.useState<{ id: string; label: string }[]>([]);
  const [tasksError, setTasksError] = React.useState("");
  const [scanOpen, setScanOpen] = React.useState(false);
  const [scanJob, setScanJob] = React.useState<OperationJob | null>(null);
  const [_reloadKey, setReloadKey] = React.useState(0);

  React.useEffect(() => {
    void api
      .tasks()
      .then((r) => {
        setTasks(r.tasks.map((x) => ({ id: x.id, label: x.name || x.description || `#${x.id}` })));
        setTasksError("");
      })
      .catch((e) => {
        setTasks([]);
        setTasksError(e instanceof Error ? e.message : t("Failed to load"));
      });
  }, []);

  // Debounce the free-text search.
  React.useEffect(() => {
    const timer = setTimeout(() => setQueryQ(query.trim()), 300);
    return () => clearTimeout(timer);
  }, [query]);

  // Every filter change restarts pagination.
  // biome-ignore lint/correctness/useExhaustiveDependencies: filter change intentionally resets the page.
  React.useEffect(() => {
    setPage(1);
  }, [queryQ, severity, verification, task, pageSize]);

  const filters = React.useMemo<Omit<FindingQuery, "page" | "pageSize">>(
    () => ({
      vulnclass: kind,
      severity,
      verificationStatus: verification,
      task: task.trim() || undefined,
      query: queryQ || undefined,
      sort: "time",
    }),
    [kind, severity, verification, task, queryQ],
  );

  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    setError("");
    api
      .findingsPage({ ...filters, page, pageSize })
      .then((r) => {
        if (!alive) return;
        setItems(r.items ?? []);
        setTotal(r.total ?? 0);
      })
      .catch((e) => {
        if (!alive) return;
        setItems([]);
        setTotal(0);
        setError(e instanceof Error ? e.message : t("Failed to load"));
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [filters, page, pageSize]);

  const doExport = async () => {
    setExporting(true);
    try {
      await api.exportFindings({
        format: exportFormat,
        scope: exportAll ? "all" : "filtered",
        filters: exportAll ? undefined : { ...filters, vulnclass: kind },
      });
      setExportOpen(false);
      toast.success(t("Export download started"));
    } catch (e) {
      toast.error(t("Export failed: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Icon className={cn("h-5 w-5", meta.accent)} />
          <h1 className="font-semibold text-xl tracking-tight">{meta.title}</h1>
          <Badge variant="secondary">{total}</Badge>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => setScanOpen(true)}>
            <PlayIcon /> {kind === "secret" ? t("Start secret scan") : t("Start dependency scan")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => setExportOpen(true)} disabled={total === 0}>
            <DownloadIcon /> {t("Export")}
          </Button>
        </div>
      </div>
      <p className="-mt-2 text-muted-foreground text-xs">{meta.subtitle}</p>

      <Alert>
        {kind === "secret" ? <KeyRoundIcon /> : <PackageSearchIcon />}
        <AlertTitle>{t("Scans run the same agent tool, as a tracked job")}</AlertTitle>
        <AlertDescription>
          {kind === "secret"
            ? t(
                "A dashboard scan dispatches the existing secret_scan tool against files under the selected task's working directory. Only redacted previews and value hashes are stored and recorded as findings.",
              )
            : t(
                "A dashboard scan dispatches the existing dependency_scan tool against the selected task's working directory (or explicit lockfiles). Use offline mode to keep the scanner from updating its vulnerability database over the network.",
              )}
        </AlertDescription>
      </Alert>

      {scanJob && (
        <OperationJobCard
          taskId={scanJob.task_id}
          initial={scanJob}
          title={kind === "secret" ? t("Secret scan") : t("Dependency scan")}
          onTerminal={() => setReloadKey((k) => k + 1)}
        />
      )}

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-56 max-w-sm flex-1">
          <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder={kind === "secret" ? t("Search rule, file, description…") : t("Search package, CVE, summary…")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="h-8 pl-8"
          />
        </div>
        <Select value={severity} onValueChange={(v) => setSeverity(v as "all" | Severity)}>
          <SelectTrigger size="sm" className="w-32">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All severities")}</SelectItem>
            {SEVERITIES.map((s) => (
              <SelectItem key={s} value={s}>
                {t(s.charAt(0).toUpperCase() + s.slice(1))}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={verification} onValueChange={(v) => setVerification(v as "all" | VerificationStatus)}>
          <SelectTrigger size="sm" className="w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All verification states")}</SelectItem>
            {VERIFICATION_STATUSES.map((s) => (
              <SelectItem key={s} value={s}>
                {t(s.replace(/_/g, " "))}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          placeholder={t("Task ID")}
          inputMode="numeric"
          className="h-8 w-28"
          value={task}
          onChange={(e) => setTask(e.target.value.replace(/\D/g, ""))}
        />
      </div>

      <Card className="min-h-0 flex-1 overflow-hidden py-0">
        <div className="overflow-auto">
          <Table className="min-w-[54rem]">
            <TableHeader className="sticky top-0 z-10 bg-card">
              <TableRow>
                <TableHead className="w-24">{t("Severity")}</TableHead>
                <TableHead>
                  {kind === "secret" ? t("Secret (rule · location)") : t("Dependency · vulnerability")}
                </TableHead>
                <TableHead className="w-52">{t("Asset")}</TableHead>
                <TableHead className="w-32">{t("Verification")}</TableHead>
                <TableHead className="w-28">{t("Time")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-12 text-center">
                    <Spinner className="mx-auto size-5 text-muted-foreground" />
                  </TableCell>
                </TableRow>
              ) : error ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-12 text-center text-destructive text-sm">
                    {t("Failed to load: {error}", { error })}
                  </TableCell>
                </TableRow>
              ) : items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-12 text-center text-muted-foreground text-sm">
                    {meta.empty}
                  </TableCell>
                </TableRow>
              ) : (
                items.map((f) => (
                  <TableRow key={f.finding_id ?? f.id} className="cursor-pointer" onClick={() => setSelected(f)}>
                    <TableCell>
                      <StatusBadge domain="severity" value={f.severity} dot />
                    </TableCell>
                    <TableCell className="max-w-md">
                      <div className="flex min-w-0 flex-col gap-0.5">
                        <span className="truncate font-medium">{itemTitle(kind, f)}</span>
                        <span className="truncate text-muted-foreground text-xs">{f.summary}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      {f.assets && f.assets.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {f.assets.slice(0, 2).map((a) => (
                            <code
                              key={a.id}
                              className="max-w-full truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                              title={`${a.type} · ${a.label}`}
                            >
                              {a.label}
                            </code>
                          ))}
                          {f.assets.length > 2 && (
                            <span className="text-muted-foreground text-xs">+{f.assets.length - 2}</span>
                          )}
                        </div>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <VerificationBadge finding={f} />
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs tabular-nums">{fmtTime(f.ts)}</TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
        <TablePagination
          page={page}
          pageSize={pageSize}
          total={total}
          pageSizeOptions={PAGE_SIZES}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
        />
      </Card>

      <IntelligenceDetailSheet kind={kind} finding={selected} onClose={() => setSelected(null)} />

      {scanOpen && (
        <ScanDialog
          kind={kind}
          tasks={tasks}
          tasksError={tasksError}
          defaultTask={task}
          onStarted={setScanJob}
          onClose={() => setScanOpen(false)}
        />
      )}

      <Dialog open={exportOpen} onOpenChange={setExportOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Export {kind}", { kind: meta.title.toLowerCase() })}</DialogTitle>
            <DialogDescription>
              {t(
                "Processed by the same server-side findings export as the Findings page. Secret values stay redacted.",
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <div className="flex items-center gap-3">
              <span className="w-24 text-muted-foreground text-xs">{t("Scope")}</span>
              <Select value={exportAll ? "all" : "filtered"} onValueChange={(v) => setExportAll(v === "all")}>
                <SelectTrigger size="sm" className="w-56">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="filtered">{t("Current filter ({count} items)", { count: total })}</SelectItem>
                  <SelectItem value="all">{t("All {kind} findings", { kind: meta.title.toLowerCase() })}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center gap-3">
              <span className="w-24 text-muted-foreground text-xs">{t("Format")}</span>
              <Select value={exportFormat} onValueChange={(v) => setExportFormat(v as "csv" | "json")}>
                <SelectTrigger size="sm" className="w-56">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="csv">CSV (.csv)</SelectItem>
                  <SelectItem value="json">JSON (.json)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setExportOpen(false)} disabled={exporting}>
              {t("Cancel")}
            </Button>
            <Button onClick={() => void doExport()} disabled={exporting}>
              {exporting ? <Spinner /> : <DownloadIcon />}
              {exporting ? t("Exporting…") : t("Export")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

/** Starts a scan through the existing agent tool, as a tracked job. */
function ScanDialog({
  kind,
  tasks,
  tasksError,
  defaultTask,
  onStarted,
  onClose,
}: {
  kind: IntelligenceKind;
  tasks: { id: string; label: string }[];
  tasksError?: string;
  defaultTask: string;
  onStarted: (job: OperationJob) => void;
  onClose: () => void;
}) {
  const initialTask = tasks.some((x) => x.id === defaultTask) ? defaultTask : (tasks[0]?.id ?? "");
  const [taskId, setTaskId] = React.useState(initialTask);
  const [path, setPath] = React.useState(".");
  const [lockfiles, setLockfiles] = React.useState("");
  const [offline, setOffline] = React.useState(false);
  const [downloadDB, setDownloadDB] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState("");

  const submit = async () => {
    if (!taskId) {
      setError(t("Select a task first"));
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      const files = lockfiles
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const started = await api.startScanOperation(taskId, {
        tool: kind === "secret" ? "secret_scan" : "dependency_scan",
        path: path.trim() || ".",
        lockfiles: kind === "dependency" && files.length > 0 ? files : undefined,
        options: kind === "dependency" ? { offline, download_offline_databases: !offline && downloadDB } : undefined,
      });
      onStarted(await api.operation(taskId, started.job_id));
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : t("Failed to start scan"));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{kind === "secret" ? t("Start secret scan") : t("Start dependency scan")}</DialogTitle>
          <DialogDescription>
            {t(
              "The backend runs the existing agent tool in the selected task's working directory and records any findings. Paths outside that directory are refused.",
            )}
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label>{t("Task")}</Label>
            {tasksError ? (
              <Alert variant="destructive">
                <ShieldAlertIcon />
                <AlertTitle>{t("Could not load tasks")}</AlertTitle>
                <AlertDescription>{tasksError}</AlertDescription>
              </Alert>
            ) : (
              <Select value={taskId} onValueChange={setTaskId}>
                <SelectTrigger size="sm">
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
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="scan-path">{t("Directory (relative to the task working directory)")}</Label>
            <Input id="scan-path" value={path} onChange={(e) => setPath(e.target.value)} placeholder="." />
          </div>

          {kind === "dependency" && (
            <>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="scan-lockfiles">{t("Lockfiles (optional, one per line)")}</Label>
                <Textarea
                  id="scan-lockfiles"
                  rows={3}
                  value={lockfiles}
                  onChange={(e) => setLockfiles(e.target.value)}
                  placeholder={"package-lock.json\nrequirements.txt"}
                />
                <p className="text-[11px] text-muted-foreground">
                  {t("When set, the directory is not scanned; each lockfile is scanned on its own.")}
                </p>
              </div>
              <div className="flex items-center gap-2 text-sm">
                <Checkbox
                  aria-label={t("Offline: use only the local vulnerability database")}
                  checked={offline}
                  onCheckedChange={(v) => setOffline(v === true)}
                />
                {t("Offline: use only the local vulnerability database")}
              </div>
              <div className="flex items-center gap-2 text-sm">
                <Checkbox
                  aria-label={t("Refresh the offline database first (needs network)")}
                  checked={downloadDB}
                  disabled={offline}
                  onCheckedChange={(v) => setDownloadDB(v === true)}
                />
                {t("Refresh the offline database first (needs network)")}
              </div>
            </>
          )}

          {error && <p className="text-red-600 text-xs dark:text-red-400">{error}</p>}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={submitting}>
            {t("Cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={submitting || !taskId}>
            {submitting ? <Spinner /> : <PlayIcon />}
            {submitting ? t("Starting…") : t("Start scan")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function IntelligenceDetailSheet({
  kind,
  finding,
  onClose,
}: {
  kind: IntelligenceKind;
  finding: Finding | null;
  onClose: () => void;
}) {
  const meta = KIND_META[kind];
  const fields = finding ? visibleFields(kind, finding.evidence) : [];
  const { title } = finding ? parseEvidence(finding.evidence) : { title: "" };

  return (
    <Sheet open={finding !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="flex w-full flex-col gap-0 overflow-hidden sm:max-w-lg">
        <SheetHeader>
          <SheetTitle className="pr-8">{finding ? itemTitle(kind, finding) : meta.title}</SheetTitle>
          <SheetDescription>{title || meta.subtitle}</SheetDescription>
        </SheetHeader>
        {finding && (
          <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto px-6 pb-6 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge domain="severity" value={finding.severity} dot />
              <StatusBadge domain="finding" value={finding.status} dot />
              <VerificationBadge finding={finding} />
              {finding.finding_id && (
                <Button asChild size="sm" variant="outline">
                  <Link href={`/function/findings/detail?id=${finding.finding_id}`}>
                    <ArrowUpRightIcon /> {t("Open full finding")}
                  </Link>
                </Button>
              )}
            </div>

            {kind === "secret" && (
              <Alert>
                <ShieldAlertIcon />
                <AlertTitle>{t("Raw secret withheld")}</AlertTitle>
                <AlertDescription>
                  {t(
                    "DEVNOX HUNTER stores only a redacted preview and a value hash. Rotate the credential and remove it from the file; this page never shows the plaintext.",
                  )}
                </AlertDescription>
              </Alert>
            )}

            <div className="grid grid-cols-2 gap-2 text-xs">
              <Meta label={t("Task")}>
                {finding.task_id ? (
                  <Link href={`/function/tasks/detail?id=${finding.task_id}`} className="text-primary hover:underline">
                    {finding.task_description || `#${finding.task_id}`}
                  </Link>
                ) : (
                  "—"
                )}
              </Meta>
              <Meta label={t("Found at")}>{fmtTime(finding.ts)}</Meta>
              <Meta label={t("Assets")}>
                {finding.assets && finding.assets.length > 0 ? finding.assets.map((a) => a.label).join(", ") : "—"}
              </Meta>
              <Meta label={t("Vulnerability type")}>
                <code className="rounded bg-muted px-1 py-0.5 font-mono">{finding.vulnclass}</code>
              </Meta>
            </div>

            <div>
              <h3 className="mb-1 font-medium text-muted-foreground text-xs">{t("Summary")}</h3>
              <p className="whitespace-pre-wrap text-sm leading-relaxed">{finding.summary || "—"}</p>
            </div>

            {fields.length > 0 ? (
              <div className="flex flex-col divide-y rounded-md border">
                {fields.map((f) => (
                  <div key={f.key} className="flex flex-col gap-1 px-3 py-2">
                    <span className="text-muted-foreground text-xs">{f.key}</span>
                    {f.key === "Redacted value" ? (
                      <code className="break-all font-mono text-amber-600 text-xs dark:text-amber-400">{f.value}</code>
                    ) : f.key === "References" ? (
                      <ReferenceList value={f.value} />
                    ) : (
                      <span className="whitespace-pre-wrap break-words text-sm">{f.value}</span>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground text-sm">{t("No structured evidence recorded.")}</p>
            )}

            {kind === "dependency" && (
              <p className="text-muted-foreground text-xs">
                {t("Licenses are not captured in dependency findings; no license data is shown rather than inferred.")}
              </p>
            )}
          </div>
        )}
      </SheetContent>
    </Sheet>
  );
}

function Meta({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 rounded-md border px-2.5 py-1.5">
      <span className="text-[11px] text-muted-foreground">{label}</span>
      <span className="break-words">{children}</span>
    </div>
  );
}

// ReferenceList renders OSV reference bullets ("- TYPE https://…") as links.
// Anything that is not a URL stays plain text.
function ReferenceList({ value }: { value: string }) {
  const lines = value.split("\n").filter((line) => line.trim());
  return (
    <div className="flex flex-col gap-1">
      {lines.map((line, index) => {
        const m = /^-?\s*([A-Za-z0-9_.-]+)?\s*(https?:\/\/\S+)$/.exec(line.trim());
        if (!m) {
          return (
            <span key={`${index}-${line}`} className="break-all text-xs">
              {line.replace(/^-\s*/, "")}
            </span>
          );
        }
        return (
          <a
            key={`${index}-${m[2]}`}
            href={m[2]}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 break-all text-primary text-xs hover:underline"
          >
            {m[1] ? <span className="text-muted-foreground">{m[1]}</span> : null}
            <span>{m[2]}</span>
            <ArrowUpRightIcon className="size-3 shrink-0" />
          </a>
        );
      })}
    </div>
  );
}
