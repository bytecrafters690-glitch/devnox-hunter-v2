// DEVNOX HUNTER domain model — types used across the UI.
// Derived from the functional spec (section 7: key data shapes).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

export interface Task {
  id: string;
  name?: string; // optional task name; empty/absent = untitled, display falls back to the description
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration calc)
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // registered vulnerability counts (bucketed by severity)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  llm_rotate?: boolean;
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // asset coverage feature switch (fixed at creation, on by default); false = do not compute/show coverage
}

export type BrowserMode = "headless" | "visible";
export type BrowserSessionStatus = "starting" | "running" | "completed" | "failed" | "cancelled" | "interrupted";

export interface BrowserSummary {
  pages: number;
  actions: number;
  candidates: number;
  verified_observations: number;
  artifacts: number;
}

export interface BrowserSession {
  id: string;
  task_id: string;
  target_url: string;
  mode: BrowserMode;
  status: BrowserSessionStatus;
  phase: string;
  current_url?: string;
  current_title?: string;
  config: {
    target_url: string;
    mode: BrowserMode;
    max_pages: number;
    max_actions: number;
    max_minutes: number;
    action_delay_ms: number;
    idle_timeout_ms: number;
    viewport_width: number;
    viewport_height: number;
    checks: string[];
    user_agent?: string;
    ignore_https_errors: boolean;
  };
  summary: BrowserSummary;
  error?: string;
  created_at: string;
  updated_at: string;
  started_at?: string | null;
  finished_at?: string | null;
}

export interface BrowserEvent {
  id?: number;
  session_id: string;
  seq: number;
  type: string;
  level: string;
  phase: string;
  created_at: string;
  data: Record<string, unknown>;
}

export interface BrowserStatus {
  capabilities: {
    enabled: boolean;
    available: boolean;
    headless_default: boolean;
    visible_supported: boolean;
    live_frames: boolean;
    mode_switching: boolean;
    max_sessions: number;
  };
  sessions: BrowserSession[];
  session?: BrowserSession;
}

export interface BrowserStartInput {
  target_url: string;
  authorize: boolean;
  mode?: BrowserMode;
  max_pages?: number;
  max_actions?: number;
  max_minutes?: number;
  action_delay_ms?: number;
  viewport_width?: number;
  viewport_height?: number;
  checks?: string[];
  user_agent?: string;
  ignore_https_errors?: boolean;
}

export interface BrowserCommand {
  id: string;
  type: string;
  ok: boolean;
  message?: string;
  event: BrowserEvent;
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  category_id?: number | null; // preset category; null/absent = none
  intercept_rules?: AssetInterceptRuleInput[]; // preset task-level interception/allow rules
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // owning company asset id; empty = unassigned
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// One node of the force-directed "asset coverage graph". key is unique: asset="a:<id>",
// company="c:<id>", root domain without an asset row="r:<domain>". in_scope=false nodes are grey context nodes used only for connecting.
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// Intents/facts/findings of an asset in this task's exploration graph (for the coverage graph node drawer).
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// One row of a task's test scope (coverage denominator; coverage scope, not enforced).
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // resolved by a backend JOIN on companies; present only for kind=company
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// Structured asset scope rules submitted when creating a company.
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// Result of writing asset scopes. errors are invalid rows from this submission; warnings
// are pre-existing data problems unrelated to this submission that would make ownership results miss expectations (e.g. an asset whose ip field stores a hostname).
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// One row of a company's asset scope rules (the single source of truth for ownership).
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // present when kind=domain
  net?: string; // present when kind=ip|cidr
  value?: string; // may be returned directly by the backend when kind=icp|keyword
  raw: string; // raw user input, for display and backfill
  reason?: string;
}

// Company: the type=company asset node + logo + asset counts + asset scope rules.
export interface Company {
  id: number;
  name: string;
  logo?: string; // remote logo URL; when empty the frontend uses the first letter of the name
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // deletion reason when the intent is soft-deleted (state='deleted')
}

// One broadcast board page: nodes paginated by creation order + the edges involved on this
// page + the nodes at the other ends (refs, indexed by id), so each broadcast can say "where it came from, what it produced" without pulling the whole graph.
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // node id → assets anchored to that node (shown alongside broadcast expansion, incl. this page's nodes and their neighbors).
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// Goals for the goal management card (the backend already splits payload into text/vulnclass).
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// Operation constraints for the constraint management card (allow=permit / deny=forbid).
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// Vulnerability handling status: Pending / In progress / Confirmed / Resolved / Fixed / False positive / Ignored / Duplicate / Risk accepted.
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// Verification status (S1): the automated proof-of-exploitation outcome, distinct from the
// human triage status above. "blocked" is produced by no path yet but is displayed when present.
export type VerificationStatus = "verified" | "unverified" | "blocked" | "not_assessed" | "false_positive";

// Report stage after triage: a finding can be confirmed and submitted at the same time.
export type FindingReportState = "none" | "submitted" | "accepted" | "rejected" | "duplicate";

// FindingAsset is an asset bound to a vulnerability (label pre-rendered by the backend).
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  poe_level?: number; // proof-of-exploitation level (3 or 4 when verified); 0 = none declared
  verification_status?: VerificationStatus; // automated verification outcome (S1)
  verification_note?: string; // why the status was reached; empty when verified
  counterevidence?: string; // what was tested and did not work; optional, omitted when empty
  confidence_rationale?: string; // why the conclusion holds; optional, omitted when empty
  id: string;
  finding_id?: string; // row id in the standalone findings table, the handle for status updates (may be missing for old in-task nodes)
  vulnclass: string;
  name?: string; // vulnerability name; display falls back to vulnclass when empty
  severity: Severity;
  status: FindingStatus;
  report_state?: FindingReportState; // workflow stage after triage; default none
  summary: string;
  evidence: string;
  report?: string; // detailed report (Markdown); returned only by the detail endpoint, empty in lists
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingsPage is the server-side paginated response of the findings list.
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // optional task name; empty/absent = untitled
  task_description: string;
  task_status: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats is the whole-table findings aggregate (stat cards + vulnerability type dropdown), computed server-side, unaffected by pagination.
export interface FindingStats {
  total: number;
  pending: number;
  submitted: number;
  accepted: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption is one entry of the findings page's "by task" filter dropdown: tasks
// with vulnerabilities (an empty description means the task was deleted; the frontend falls back to showing the id) and their vulnerability counts.
export interface FindingTaskOption {
  id: string | number;
  name?: string; // optional task name; empty/absent = untitled
  description: string;
  count: number;
}

// FindingQuery is the findings list pagination/filter/sort parameters.
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  reportState?: "all" | FindingReportState;
  verificationStatus?: "all" | VerificationStatus;
  vulnclass?: string;
  task?: string; // task id; "all"/empty = no task filter
  query?: string;
  sort?: "severity" | "time";
  // asset tree node key; selecting a node selects its whole subtree. Empty = no asset filter.
  assetScope?: string;
}

// ---- Findings by asset (asset view) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode is one node of the asset tree. keys look like a:<id> (asset), c:<id>
// (company), r:<domain> (root domain with no asset row), __none__ (no linked asset).
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // findings attached directly to this asset
  total: number; // including descendants, deduplicated by finding
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET corresponds to the backend's db.FindingUnassignedAsset.
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment is an uploaded file: path is relative to the session/task working directory (the agent's CWD).
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // absolute path (returned for scope=staging uploads; write it into the description before creating the task)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 scheduling, custom agents only) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // scheduled: every N seconds (0 = not scheduled)
  on_finding: boolean; // fires when any task finds a finding
  on_goal_met: boolean; // fires when any task meets a goal
  on_task_timeout: boolean; // fires when any task times out
  on_tool_call: boolean; // fires when a selected tool is called (execution finished)
  on_task_create: boolean; // fires when any task is created
  interval_message: string; // standalone user message for each trigger condition
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // selected tool keys for on_tool_call (at least one)
  last_fire?: string;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// Per-task results of batch category changes. The only failure is the task already being deleted; the category write itself is atomic.
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  // EUR cost from the profile's stored prices; absent when the profile has no price set.
  cost_eur?: number | null;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
  rewritten?: boolean;
}

export interface TrafficRewriteStats {
  large_responses: number;
  capacity_refusals: number;
  tombstone_drops: number;
  conversions: number;
  sweeps: number;
}

export interface TrafficHARImportError {
  index: number;
  url?: string;
  reason: string;
}

export interface TrafficHARImportResult {
  imported: number;
  skipped: number;
  failed: number;
  truncated?: boolean;
  errors?: TrafficHARImportError[];
}

export interface TrafficHARExportMeta {
  exported: number;
  matched: number;
  truncated: boolean;
  truncatedReason?: string;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
  rewrite?: TrafficRewriteStats;
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
  // WebSocket/SSE exchanges carry their messages separately (trafficStream);
  // stream_kind is "" for an ordinary exchange.
  stream_count?: number;
  stream_kind?: "websocket" | "sse" | "";
}

// One recorded WebSocket message or SSE event. ts is in Unix seconds; seq
// orders. payload is a preview of at most 4 KiB (base64 when encoding is
// "base64"); blob names the full payload when it was stored separately.
export interface TrafficStreamMessage {
  seq: number;
  ts: number;
  direction: "c2s" | "s2c" | "meta" | (string & {});
  kind: number;
  type: "text" | "binary" | "event" | "meta" | (string & {});
  event?: string;
  event_id?: string;
  retry?: number;
  size: number;
  payload: string;
  encoding?: string;
  blob?: string;
  truncated?: boolean;
}

export interface TrafficStreamPage {
  items: TrafficStreamMessage[];
  total: number;
}

export interface TrafficReplayHeader {
  name: string;
  value: string;
}

// POST /api/traffic/replay. Host is not sent: the server takes it from url.
// apply_rules defaults to false (bypasses capture rewrite rules).
export interface TrafficReplayRequest {
  method: string;
  url: string;
  headers: TrafficReplayHeader[];
  body: string;
  body_base64: boolean;
  apply_rules?: boolean;
}

export interface TrafficReplayResult {
  status: number;
  headers: TrafficReplayHeader[];
  raw: string;
  duration_ms: number;
  truncated: boolean;
  // false when the host is in passthrough: the response was not recorded.
  recorded: boolean;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
export interface Settings {
  traffic_capture: boolean;
  agent_traffic_binding: boolean; // agents auto-bind traffic evidence, off by default; does not affect manual binding
  llm_record: boolean; // LLM recording switch (off by default); when off no LLM calls are recorded
  // Web search. brave_key_set / tavily_key_set / keenable_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "keenable" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  keenable_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  keenable_search_api_key?: string;
  // Dedicated egress proxy (http/https/socks5) for reaching search endpoints; unrelated to the MITM proxy that records traffic. Empty = direct.
  web_search_proxy?: string;
  // Global egress proxy (http/https/socks5, may carry user:pass) that all target traffic goes
  // through. Acts as the MITM upstream when traffic capture is on; injected directly into the agent's bash/WebFetch when capture is off. Empty = direct.
  global_proxy?: string;
  python_interpreter?: string; // python interpreter path for custom script tools (empty = detect at runtime)
  workers?: number; // concurrent worker agent count (default 3); applies to tasks started afterwards
  // Task concurrency cap: max simultaneously "running" tasks. Off = unlimited; on, new tasks beyond the limit queue and start automatically when a slot frees up.
  task_concurrency_enabled?: boolean; // false by default
  task_concurrency_limit?: number; // defaults to 5 when enabled
  // LLM pooling (failover). Off by default; when on, an agent with "no model specified"
  // automatically switches to the next profile when the current one is unavailable (out of balance / dead key / rate limited / service error).
  llm_pool_enabled?: boolean; // false by default
  // Whether agents/tasks bound to a specific profile also fall back to the pool chain on failure. Default false = binding is exclusive.
  llm_pool_bind_fallback?: boolean;
  // Operation constraint injection scope (both on by default): splice the task's allow/deny constraints into the matching agent's system prompt.
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // Experimental: noa model-driven context compression (off by default). When on, the
  // platform's four agent kinds (planner/worker/main agent/chat) have context compression
  // taken over by noa, replacing built-in compaction; read once per run, applying to runs started afterwards.
  noa_compaction?: boolean;
  // ---- Vulnerability IM push (channels are a standalone resource, see /api/notify/*; only three global settings live here) ----
  notify_enabled?: boolean; // master push switch, on by default; one-click kill switch for maintenance windows
  notify_public_base_url?: string; // external base URL for vulnerability detail links; empty = messages carry no link
  notify_digest_interval_min?: number; // digest mode period (minutes), default 30
  // Render limits of IM messages; 0 = no truncation. The backend answers 400 outside the bounds.
  notify_summary_max_runes?: number; // summary characters per finding, 0-4000, default 120
  notify_assets_max_shown?: number; // asset names listed per finding, 0-50, default 3
  // Target noise profile; the stored setting wins over ARTEX_NOISE_PROFILE. Applies to the next request.
  noise_profile?: NoiseProfileName;
}

export type NoiseProfileName = "off" | "quiet" | "balanced" | "aggressive";

// GET /api/settings/noise: the current profile and its per-host counters (current minute, no reset).
export interface NoiseStatus {
  profile: NoiseProfileName;
  hosts: {
    host: string;
    rpm: number;
    peak_rpm: number;
    peak_inflight: number;
    inflight: number;
    duplicates_avoided: number;
  }[];
}

// ---- Vulnerability IM push ----

// NotificationFilter is a channel's filter conditions; all fields are optional, absent means no filtering.
// The backend validates none of them: a malformed config counts as "matched" (better to over-push than to miss).
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // empty = no limit; non-empty requires overlap with the vulnerability's task
  asset_ids?: number[]; // empty = no limit; non-empty requires overlap with the vulnerability's anchored assets
  vulnclass_include?: string[]; // empty = accept all; non-empty requires the vulnerability type to match any keyword (case-insensitive substring)
  vulnclass_exclude?: string[]; // matching any keyword excludes (exclusion wins over inclusion)
  on_status_change?: boolean; // whether to also receive vulnerability status change events
}

// NotificationChannel is one channel instance. config fields vary by kind, and
// credential fields are replaced on read with mask values starting with "__masked__" — passing them back as-is means "do not change".
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys come from the backend per channel kind; the frontend renders password fields
  // and "leave empty to keep" hints from them, hardcoding no channel knowledge.
  secret_keys: string[];
}

// NotificationKind is the channel kind metadata returned by /api/notify/meta.
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery is one delivery record, for delivery history and retrying failures.
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses" | "ollama";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // Thinking switch (thinking.type): ""=not sent (default) | "disabled"=off | "enabled"=on
  thinking_type?: string;
  // Thinking effort: ""=not sent (default) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // Pool order: the larger, the earlier chosen. The active profile is always chain head, regardless of this value.
  priority?: number;
  // true = not a failover target (still usable via explicit agent/task binding).
  pool_exclude?: boolean;
  // true (default) = streaming (SSE) | false = genuinely non-streaming (stream:false, one-shot response).
  streaming?: boolean;
  // Cost ledger: EUR per 1M tokens (0/absent = unset).
  price_input_per_m?: number;
  price_output_per_m?: number;
  price_cache_read_per_m?: number;
  price_cache_write_per_m?: number;
  // Output cap per reply (tokens). 0 = do not send the field; the server default decides.
  // Note the distinction from context_window_k: that is the model's total capacity, used locally only for the compression threshold.
  max_tokens?: number;
  // Which request field name carries the cap; only meaningful for format="openai":
  // ""=max_tokens (default) | "max_completion_tokens" (OpenAI reasoning models only accept it)
  max_tokens_field?: string;
  // Custom session header name: when non-empty every request carries this HTTP header, value = the current session/intent session id.
  // "" = not sent. For gateways that do prompt caching/sticky routing on a session-id header.
  session_header_key?: string;
  // Custom User-Agent: when non-empty, every outbound LLM request overrides its User-Agent header with this value. "" = do not override (keep the default UA).
  user_agent?: string;
  // This profile's retry overrides (connect / empty response / same-provider safety window). Empty / all zeros = follow the global policy.
  retry?: LLMRetryOverride;
}

// ---- LLM retry policy ----
// Two knobs per retry layer. Both use "0 = not configured":
//   attempts    0 = default count | -1 = disable this layer's retries | >0 = retry count
//   interval_ms 0 = default exponential backoff | >0 = use this fixed millisecond interval
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// The three layers a single LLM profile can override (all "endpoint-bound" retries).
export interface LLMRetryOverride {
  connect: LLMRetryRule; // connect retries: connection reset/timeout/429/5xx, before the stream starts
  empty: LLMRetryRule; // empty-response retries: completed but with no content (openai format only)
  stream: LLMRetryRule; // same-provider safety-window retries: replay of a dropped stream before output is delivered
}

// Global policy = defaults for the three layers above + two global-only layers:
//   breaker pool breaker (attempts = consecutive transient failures before tripping, interval_ms = fixed cooldown)
//   intent  intent rerun (the whole intent reruns after a worker ends with model_error)
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM pooling (failover) ----
// A profile's position and health in the pool chain. state:
//   ok       healthy
//   degraded consecutive failures but below the breaker threshold
//   tripped  breaker open, skipped during the cooldown (cooldown_secs = seconds left)
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // whether this is the currently active profile (always chain head)
  excluded: boolean; // pool_exclude: not part of the pool
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // built-ins are goals/planner/mainagent/worker; custom agents use user-defined keys
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // bound LLM profile; null/absent = follow task/session/global
  max_turns?: number; // 0 = unlimited
  run_seconds?: number; // worker per-run wall-clock cap (seconds); 0 = unlimited
  web_search?: boolean; // whether web search is enabled (gated by the global system switch)
  interactive_shell?: boolean; // whether the interactive shell is enabled (persistent PTY session tool family)
  // P3 post-trigger handling policy (only meaningful for custom agents)
  trigger_run_mode?: "serial" | "parallel"; // queue serially / each trigger gets its own concurrent session
  trigger_merge_mode?: "by_task" | "all" | "none"; // serial only: merge per task / merge all / no merge
  trigger_max_parallel?: number; // parallel only: per-agent concurrency cap; 0 = unlimited
  // Binding counts (returned only by the list endpoint): visible MCP / visible Skill / bound tools
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // Bindable LLM profile candidates (for the "default model" dropdown); the current binding is agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // saved wrap-up prompt (empty = built-in default)
  wrapup_default?: string; // built-in default wrap-up prompt (placeholder / restore default)
  wrapup_max_turns?: number; // saved wrap-up turn count (0 = built-in default)
  wrapup_max_turns_default?: number; // built-in default wrap-up turn count (for the "0 = default N" hint)
  // Task-level timeout wrap-up prompt (worker/planner only; this section shows only when task_timeout_wrapup_supported=true)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  timeout_seconds?: number; // http/sse: per-request timeout in seconds (default 120)
  last_connect_at?: string | null; // last connect attempt (ISO time)
  last_connect_ok?: boolean | null; // outcome of the last connect attempt
  last_connect_err?: string | null; // failure reason when last_connect_ok is false
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // Call stats (the skill_usage ledger). A skill never called: calls=0, last_used absent.
  calls: number;
  tasks: number; // number of tasks that loaded it (chat sessions excluded)
  usage_agents: string[]; // agent keys that loaded it
  last_used?: string;
}

// SkillCall is one Skill() invocation (recent-call list for a single skill).
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = non-task context (chat session)
  session_id: string;
  args_len: number;
}

// MissingSkill is a skill that was named but does not exist — the "wanted but missing" gap.
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (built-in tool catalog) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // custom tool kind
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // custom tool execution spec (kind!=builtin)
  deferred?: boolean; // schema deferred (SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
  errors?: number; // activity-ledger error count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  task_llm_ready?: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
// argv: pattern is a JSON array of tokens, the prefix of a Bash command (program and subcommands; flags are not constrained).
export type InterceptMatchType = "string" | "regex" | "argv";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules (asset interception: global blocklist) ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action is only for task-level rules: block = intercept (forbid testing), allow = permit (allowlist).
export type AssetInterceptAction = "block" | "allow";

// Input row for task-level asset interception/allow rules (used when creating a task and editing task details).
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

// Task credentials (#3): per-task test accounts. An empty password on a user-declared
// entry means "agent generates": the agent registers that account and records it back.
export type TaskCredentialInput = {
  domain: string;
  username: string;
  password: string;
  note?: string;
};

export type TaskCredential = TaskCredentialInput & {
  id: number;
  task_id: number;
  source: "user" | "agent";
  note: string;
  created_at: string;
  updated_at: string;
};

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // global rules omit this field (always intercept); task-level rules distinguish block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "unknown" | "";
  // Actor that settled the request, exactly as stored: "" while pending and on
  // rows decided before the column existed (shown as "Legacy").
  decided_by?: "human" | "rule" | "model" | "system" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // the rule's message or the model's verdict reason (model verdicts carry a [model] prefix)
  decided_at?: string;
  created_at: string;
  // Deterministic risk score, computed by the server when a pending row is read.
  risk?: InterceptRisk;
}

export interface InterceptRisk {
  score: number; // 0..100
  level: "low" | "medium" | "high";
  reasons: string[];
}

export interface InterceptBatchDecideResult {
  decided: number;
  failed: number;
  results: { id: number; ok: boolean; error?: string }[];
}

// JudgeConfig: global config for model fallback approval (the model decides only when no interception rule matches).
export interface JudgeConfig {
  enabled: boolean;
  mode?: "closed" | "freeform"; // closed (default): fixed questions, code decides; freeform: the prompt decides
  profile_id: number; // 0 = follow the active/default profile
  prompt: string; // verdict prompt; on GET the backend backfills the full built-in template when unset
  timeout_seconds: number; // model call timeout
  fail_action: "allow" | "ask" | "deny"; // fallback when the model errors/times out/is unparseable
  ask_timeout_seconds: number; // approval wait timeout after the model says ask and it goes to a human
  ask_timeout_action: "allow" | "deny"; // default action after the approval timeout
}

// JudgeUsage: cumulative token usage of model fallback approval (the judge channel) + daily series for the last N days.
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "unknown";
  decided_by?: "human" | "rule" | "model" | "system";
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ── Asset sync (ScopeSentry data source) ──────────────────────────────────────────────
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// Call stats for one tool (/commands/stats); errors is the failed subset.
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // Raw HTTP actually exchanged with the provider: the request is the full body sent by
  // buildBody() (incl. tool schemas), the response is raw SSE frames. The
  // request_body/response_body above are the normalized view, dropping tool schemas and tool_use blocks. Empty for old records.
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  judge_answers?: { id: string; answer: "yes" | "no" | "unknown"; evidence: string }[];
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
  always_allow_prefix?: string; // pending Bash request: the argv prefix "always allow" would allow
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
  rewritten?: boolean;
  rewrite_rule_ids?: number[];
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

// ---- Verification history (GET /api/exploration/findings/{id}/verifications) ----
export type VerificationRunState =
  | "confirmed"
  | "likely"
  | "suspected"
  | "rejected"
  | "inconclusive"
  | "not_tested"
  | "verification_failed";

// Exchange metadata only: headers and bodies are deliberately not returned.
export interface VerificationEvidenceRef {
  side: string;
  method: string;
  url: string;
  request_sha256: string;
  request_body_bytes?: number;
  response_status?: number;
  response_sha256: string;
  response_body_bytes?: number;
  duration_ms?: number;
  final_url?: string;
  error?: string;
}

export interface VerificationRun {
  id: number;
  finding_id: number;
  task_id?: number | null;
  state: VerificationRunState;
  vuln_class: string;
  probe: string;
  poe: number;
  comparison?: unknown;
  reasoning: string;
  limitations?: string[] | unknown;
  evidence: VerificationEvidenceRef[];
  error?: string;
  requests: number;
  created_at: string;
}

// ---- Attack graph (GET /api/tasks/{id}/attack-graph) ----
export interface AttackGraphStep {
  key: string;
  kind: string;
  label: string;
  asset_id?: number;
  finding_ids?: number[];
  via?: string;
  cost: number;
}

export interface AttackGraphPath {
  rank: number;
  entry: string;
  target: string;
  entry_label: string;
  target_label: string;
  cost: number;
  confidence: number;
  impact: number;
  score: number;
  compromised: boolean;
  hypothesis: boolean;
  alternative?: boolean;
  hops: number;
  findings?: number[];
  verified_findings?: number[];
  steps: AttackGraphStep[];
}

export interface AttackGraphImpactAsset {
  key: string;
  kind: string;
  label: string;
  asset_id?: number;
  impact: number;
  signals?: string[];
  reachable: boolean;
  compromised: boolean;
  hypothesis: boolean;
  best_cost?: number;
  best_confidence?: number;
  finding_ids?: number[];
  path_index: number;
}

export interface AttackGraphFindingRank {
  finding_id: number;
  name: string;
  vuln_class?: string;
  severity?: string;
  verification: string;
  poe?: number;
  asset_key?: string;
  asset_label?: string;
  impact: number;
  score: number;
  paths: number;
  best_path: number;
  why: string;
}

export interface AttackGraphExclusion {
  finding_id: number;
  name: string;
  reason: string;
}

export interface AttackGraphSummary {
  task_id: number;
  assets: number;
  findings: number;
  credentials: number;
  nodes: number;
  edges: number;
  paths: number;
  verified_findings: number;
  unverified_findings: number;
  excluded_findings: number;
  compromised_assets: number;
  hypotheses: number;
  entry_points: number;
}

export interface AttackGraphResult {
  summary: AttackGraphSummary;
  entry_points: AttackGraphStep[];
  impact_assets: AttackGraphImpactAsset[];
  paths: AttackGraphPath[];
  ranked_findings: AttackGraphFindingRank[];
  hypotheses: AttackGraphFindingRank[];
  excluded?: AttackGraphExclusion[];
  notes?: string[];
  truncated: boolean;
}

// ---- Fix plan (GET /api/tasks/{id}/fix-plan) ----
export type FixPlanStatus = "pending_retest" | "verified_fixed" | "regressed" | "retest_inconclusive";

export interface FixPlanRetest {
  finding_id: number;
  verdict?: string;
}

export interface FixPlanAction {
  id: string;
  order: number;
  kind: string;
  root_cause: string;
  vuln_class?: string;
  severity?: string;
  title: string;
  guidance: string[];
  status: FixPlanStatus;
  findings: number[];
  assets?: number[];
  asset_labels?: string[];
  retests?: FixPlanRetest[];
  paths_closed?: number[];
  compromised_paths_closed: number;
  hypothesis_paths_closed: number;
  contextual_risk: number;
  why: string;
}

export interface FixPlanSkipped {
  finding_id: number;
  name: string;
  reason: string;
}

export interface FixPlanUncovered {
  rank: number;
  score: number;
  compromised: boolean;
  hypothesis: boolean;
  findings?: number[];
}

export interface FixPlanSummary {
  task_id: number;
  findings: number;
  planned_findings: number;
  skipped_findings: number;
  actions: number;
  verified_actions: number;
  pending_actions: number;
  regressed_actions: number;
  choke_points: number;
  paths: number;
  compromised_paths: number;
  paths_covered: number;
  uncovered_paths: number;
}

export interface FixPlanResult {
  summary: FixPlanSummary;
  actions: FixPlanAction[];
  skipped?: FixPlanSkipped[];
  uncovered_paths?: FixPlanUncovered[];
  notes?: string[];
  truncated: boolean;
}

// ---- Task AI budget (GET /api/tasks/{id}/budget) ----
export interface BudgetDimension {
  tokens: number | null; // null = unlimited
  turns: number | null;
}
export interface BudgetSpend {
  tokens: number;
  turns: number;
}
export interface TaskBudget {
  configured: boolean;
  limits: BudgetDimension;
  intent_limits: BudgetDimension;
  spent: BudgetSpend;
  remaining: BudgetDimension;
  exhausted: boolean;
  ledger_live: boolean;
  dispatch_allowed: boolean;
  at_wrapup_reserve: boolean;
  worker_estimate: BudgetSpend;
}

// ---- Curated CVE knowledge (GET /api/cve-knowledge, /api/tasks/{id}/cve-matches) ----
export interface CVEProduct {
  key: string;
  name: string;
  aliases: string[];
}
export interface CVERange {
  introduced?: string;
  fixed?: string;
}
export interface CVECheck {
  probe: string;
  method?: string;
  path?: string;
  parameter?: string;
  parameter_in?: string;
  header?: string;
  payload?: string;
  proof_contains?: string;
  intrusive?: boolean;
  oob?: boolean;
  expected: string;
}
export interface CVEEntry {
  cve: string;
  title: string;
  severity: string;
  product: CVEProduct;
  affected?: CVERange[];
  affected_note?: string;
  related?: string[];
  check?: CVECheck;
  manual_review?: string;
  remediation: string;
  references: string[];
}
export type KnowledgeKind = "vuln" | "payload" | "wordlist";

export interface KnowledgeEntry {
  id: string;
  kind: KnowledgeKind;
  title: string;
  product?: string;
  vendor?: string;
  version_affected?: string;
  severity?: string;
  tags?: string[];
  category: string;
  description?: string;
  usage?: string;
  path: string;
  relative_path: string;
  seclists?: string;
  bytes: number;
  lines: number;
  text: boolean;
  content?: string;
  content_truncated?: boolean;
}

export interface KnowledgeResult {
  kind: KnowledgeKind;
  total: number;
  count: number;
  offset: number;
  truncated: boolean;
  matches: KnowledgeEntry[];
  note: string;
}

export interface KnowledgeStats {
  source: string;
  counts: Record<KnowledgeKind, Record<string, number>>;
  autonomous_matching: boolean;
}

export interface CVECorpus {
  version: string;
  source: string;
  sha256: string;
  total: number;
  entries: CVEEntry[];
}
export interface CVECheckResult {
  probe: string;
  method: string;
  path?: string;
  proof_contains?: string;
  header?: string;
  payload?: string;
  intrusive?: boolean;
  oob?: boolean;
  requires_approval: boolean;
  expected: string;
  target_url?: string;
  verify_finding?: Record<string, unknown>;
}
export interface CVEMatch {
  cve: string;
  title: string;
  severity: string;
  status: "affected" | "review" | "not_affected";
  confidence: "high" | "medium" | "low";
  reason: string;
  asset_id?: number;
  asset_label?: string;
  matched_on?: string;
  version?: string;
  finding_ids?: number[];
  affected_note?: string;
  related?: string[];
  references: string[];
  remediation: string;
  check?: CVECheckResult;
  manual_review?: string;
}
export interface CVEMatches {
  version: string;
  sha256: string;
  matches: CVEMatch[];
  truncated?: boolean;
  exploit_refs?: Record<string, ExploitDBEntry[]>;
  intel?: Record<string, CVEIntel>;
}
export interface CVEEntryDetail {
  version: string;
  source: string;
  sha256: string;
  entry: CVEEntry;
  exploit_refs?: Record<string, ExploitDBEntry[]>;
  intel?: Record<string, CVEIntel>;
}

// ---- Threat intelligence (NVD CVE API 2.0, CISA KEV, EPSS) ----
export interface IntelKEV {
  vendor?: string;
  product?: string;
  name?: string;
  date_added?: string;
  due_date?: string;
  ransomware?: string;
}
export interface IntelEPSS {
  score: number;
  percentile: number;
  date?: string;
}
export interface CVEIntel {
  cve: string;
  description?: string;
  cvss?: number;
  severity?: string;
  vector?: string;
  cvss_version?: string;
  cvss_v4?: number;
  cwe?: string[];
  published?: string;
  last_modified?: string;
  vuln_status?: string;
  kev?: IntelKEV;
  epss?: IntelEPSS;
  exploits: number;
}
export interface NVDEntry {
  cve: string;
  description: string;
  cvss?: number;
  severity?: string;
  vector?: string;
  cvss_version?: string;
  cvss_v4?: number;
  cvss_v4_severity?: string;
  cwe?: string[];
  published?: string;
  last_modified?: string;
  vuln_status?: string;
  kev?: IntelKEV;
  epss?: IntelEPSS;
  exploits: number;
}
export interface NVDList {
  count: number;
  limit: number;
  offset: number;
  entries: NVDEntry[];
}
export interface NVDEntryDetail {
  cve: NVDEntry;
  exploit_refs?: Record<string, ExploitDBEntry[]>;
  curated?: CVEEntry;
}
export interface IntelFeedState {
  running: boolean;
  last_attempt?: string;
  last_success?: string;
  last_error?: string;
  interval_seconds: number;
  count?: number;
  cves_count?: number;
  cursor?: number;
  total?: number;
  backfill_done?: boolean;
  api_key?: boolean;
  catalog_version?: string;
  model_version?: string;
  score_date?: string;
  exploits_count?: number;
  shellcodes_count?: number;
}
export interface IntelStatus {
  nvd: IntelFeedState;
  kev: IntelFeedState;
  epss: IntelFeedState;
  exploitdb: IntelFeedState;
}
export interface CVEIntelMatch {
  cve: string;
  status: "affected" | "review";
  confidence: "high" | "medium" | "low";
  reason: string;
  matched_on?: string;
  version?: string;
  asset_id?: number;
  asset_label?: string;
  finding_ids?: number[];
  title?: string;
  severity?: string;
  curated?: boolean;
  check?: CVECheckResult;
  intel: CVEIntel;
}
export interface TaskCVEIntel {
  assets_seen: number;
  findings_seen: number;
  findings_recorded?: number;
  count: number;
  matches: CVEIntelMatch[];
  truncated?: boolean;
  note?: string;
  generated_at?: string;
  cached?: boolean;
}

// ---- Exploit-DB metadata index (GET /api/cve-exploits) ----
export interface ExploitDBEntry {
  id: number;
  kind: "exploit" | "shellcode";
  file: string;
  description: string;
  date_published?: string;
  author?: string;
  type?: string;
  platform?: string;
  verified: boolean;
  codes?: string;
  tags?: string;
  cves: string[];
  source_url?: string;
}
export interface ExploitDBList {
  source: string;
  license: string;
  count: number;
  limit: number;
  offset: number;
  entries: ExploitDBEntry[];
  last_success?: string;
}
export interface ExploitDBStatus {
  source: string;
  license: string;
  running: boolean;
  interval_seconds: number;
  exploits_count: number;
  shellcodes_count: number;
  last_attempt?: string;
  last_success?: string;
  last_error?: string;
  exploits_sha?: string;
  shellcodes_sha?: string;
}

// ---- Recorded HTTP sequence, parsed from a tool execution record ----
export interface HTTPSequenceStepInput {
  method?: string;
  url?: string;
  headers?: Record<string, string>;
  body?: string;
  extract?: Record<string, string>;
}
export interface HTTPSequenceStepRun {
  index: number;
  method: string;
  url: string;
  status?: number;
  duration_ms?: number;
  content_type?: string;
  location?: string;
  body_bytes: number;
  body_truncated?: boolean;
  preview?: string;
  cookies_set?: string[];
  extracted?: string[];
  traffic_id?: string;
  recorded: boolean;
  error?: string;
}
export interface HTTPSequenceRun {
  completed: boolean;
  steps: HTTPSequenceStepRun[];
  variables?: string[];
  stopped_at?: number;
  error?: string;
}

// ---- Phase 9: dashboard-triggered operations ----
// One operation job maps to an existing agent tool run; result is a redacted
// backend summary (counts, states, ids), never headers, bodies or secrets.
export type OperationKind = "verify_finding" | "secret_scan" | "dependency_scan" | "http_sequence";
export type OperationStatus = "queued" | "running" | "completed" | "failed" | "cancelled" | "rejected";

export interface OperationJob {
  id: string;
  job_id: string;
  task_id: string;
  kind: OperationKind;
  target: string;
  status: OperationStatus;
  progress?: string;
  result_ref?: string;
  result?: Record<string, unknown> | null;
  error?: string;
  requested_by?: string;
  created_at: string;
  started_at?: string | null;
  completed_at?: string | null;
}

export interface OperationStartResponse {
  job_id: string;
  task_id: string;
  status: OperationStatus;
  kind?: string;
  deduplicated?: boolean;
  finding_id?: string;
  tool?: string;
  path?: string;
  sequence_id?: string;
}

export interface VerificationRequestInput {
  method?: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
}

export interface VerifyOperationRequest {
  baseline?: VerificationRequestInput;
  test?: VerificationRequestInput;
  probe?: string;
  vuln_class?: string;
  parameter?: string;
  parameter_in?: string;
  header?: string;
  payload?: string;
  marker?: string;
  error_signatures?: string[];
  redirect_host?: string;
  proof_contains?: string;
  min_delay_ms?: number;
  approve_intrusive?: boolean;
  approve_oob?: boolean;
  timeout_ms?: number;
  max_requests?: number;
}

export interface ScanOperationRequest {
  tool: "secret_scan" | "dependency_scan";
  path?: string;
  lockfiles?: string[];
  options?: { offline?: boolean; download_offline_databases?: boolean };
}

// A saved sequence's spec as the dashboard sees it: header values are sealed,
// bodies are reported by size, and credential-looking query values are masked.
export interface SavedHTTPSequenceStep {
  method: string;
  url: string;
  headers: string[];
  headers_sealed: boolean;
  body_bytes: number;
  extract: string[];
}

export interface SavedHTTPSequenceSpec {
  steps: SavedHTTPSequenceStep[];
  timeout_ms?: number;
  unreadable?: boolean;
}

export interface SavedHTTPSequence {
  id: string;
  task_id: string;
  name: string;
  description?: string;
  hosts?: string[];
  step_count: number;
  created_by?: string;
  created_at: string;
  updated_at: string;
  spec?: SavedHTTPSequenceSpec;
}

// ---- Advanced toolchain (advtool registry + persisted runs) ----
export type AdvancedToolCategory =
  | "Vulnerability Scanning & Intelligence"
  | "API & Web Security"
  | "Network & Authentication Testing"
  | "Binary & Reverse Engineering"
  | "Advanced Exploitation & Adversary Emulation";

export interface AdvancedToolConfigField {
  key: string;
  label: string;
  description?: string;
  default?: string;
  secret?: boolean;
}

export interface AdvancedToolAssetDir {
  key: string;
  label: string;
  env?: string;
  default_path?: string;
  config_key?: string;
  required?: boolean;
}

export interface AdvancedToolOperation {
  id: string;
  title: string;
  description?: string;
  kind: "network" | "local" | "token" | "status" | string;
  timeout_seconds?: number;
  requires_authorization?: boolean;
  requires_privilege?: boolean;
  agent_allowed?: boolean;
  schema?: Record<string, unknown>;
}

export interface AdvancedTool {
  id: string;
  name: string;
  category: AdvancedToolCategory | string;
  vendor?: string;
  description?: string;
  license?: string;
  docs?: string;
  pinned_version?: string;
  binary?: string;
  asset_dirs?: AdvancedToolAssetDir[];
  config_fields?: AdvancedToolConfigField[];
  operations?: AdvancedToolOperation[];
  notes?: string[];
  default_enabled?: boolean;
  privileged?: boolean;
  // server-injected state
  enabled: boolean;
  config: Record<string, string>;
  updated_by?: string;
  updated_at?: string;
  capabilities?: AdvancedToolCapability[];
  capability_summary?: AdvancedToolCapabilitySummary;
}

export type AdvancedToolCapabilityState =
  | "ready"
  | "requires_configuration"
  | "requires_authorization"
  | "requires_privilege"
  | "disabled"
  | "unsupported"
  | "blocked_by_policy";

export interface AdvancedToolCapabilityRuns {
  total: number;
  completed: number;
  failed: number;
  rejected: number;
  cancelled: number;
  last_status?: string;
  last_at?: string;
  executed: boolean;
  verified: boolean;
}

export interface AdvancedToolCapability {
  tool_id: string;
  operation: string;
  title: string;
  kind: string;
  adapter: string;
  implemented: boolean;
  test_level: "unit" | "none";
  state: AdvancedToolCapabilityState;
  detail?: string;
  requires_authorization: boolean;
  requires_privilege: boolean;
  agent_allowed: boolean;
  runs?: AdvancedToolCapabilityRuns;
}

export interface AdvancedToolCapabilitySummary {
  total: number;
  implemented: number;
  unsupported: number;
  ready: number;
  requires_configuration: number;
  requires_authorization: number;
  requires_privilege: number;
  disabled: number;
}

// Effective DEVNOX runtime configuration (config.json runtime + DEVNOX_* env).
export interface EffectiveRuntime {
  autonomous_planning: boolean;
  autonomous_execution: boolean;
  adaptive_chaining: boolean;
  tool_execution: boolean;
  intrusive_verification: boolean;
  isolated_proof: boolean;
  remediation_retest: boolean;
  detection_validation: boolean;
  tool_overrides?: Record<string, boolean>;
  campaign_budget: number;
  execution_depth: number;
  tool_timeout_seconds: number;
  tool_concurrency: number;
  tool_retries: number;
  tool_rate_limit_ms: number;
  verification_level: string;
}

export interface RuntimeIssue {
  source: string;
  key?: string;
  message: string;
}

export interface EffectiveRuntimeReport {
  effective: EffectiveRuntime;
  sources: Record<string, string>;
  issues: RuntimeIssue[] | null;
  mandatory_controls: string[];
}

export interface AdvancedToolAssetStatus {
  key: string;
  label: string;
  path: string;
  available: boolean;
  entries?: number;
  error?: string;
}

export interface AdvancedToolHealth {
  tool_id: string;
  available: boolean;
  binary?: string;
  binary_path?: string;
  version?: string;
  version_source?: string;
  assets?: AdvancedToolAssetStatus[];
  capabilities?: string[];
  notes?: string[];
  limitations?: string[];
  error?: string;
  checked_at: string;
}

export type AdvancedToolRunStatus = "queued" | "running" | "completed" | "failed" | "cancelled" | "rejected";

export interface AdvancedToolRun {
  id: string;
  tool_id: string;
  operation: string;
  task_id?: number;
  source: "dashboard" | "agent" | "system" | string;
  status: AdvancedToolRunStatus;
  target?: string;
  parser?: string;
  command?: string[];
  summary?: unknown;
  observations?: unknown[];
  stdout?: string;
  stderr?: string;
  exit_code?: number;
  duration_ms: number;
  note?: string;
  error?: string;
  requested_by?: string;
  created_at: string;
  started_at?: string;
  completed_at?: string;
}

export interface AdvancedToolRunInput {
  operation: string;
  input: Record<string, unknown>;
  authorize?: boolean;
}

// Autonomous chain plan: the deterministic decision the agent receives for a
// task, rendered read-only on this page. Planning never executes a tool.
export interface AdvancedChainProfile {
  target?: string;
  kinds?: string[];
  technologies?: string[];
  services?: string[];
  endpoints?: string[];
}

export type AdvancedChainStatus = "selected" | "skipped" | "blocked" | "operator_only" | "not_relevant";

export interface AdvancedChainSelection {
  tool_id: string;
  tool_name: string;
  operation: string;
  title?: string;
  kind?: string;
  phase?: string;
  score: number;
  status: AdvancedChainStatus;
  order?: number;
  reasons?: string[];
  skip_reason?: string;
  requires_authorization?: boolean;
  requires_privilege?: boolean;
  prior_runs?: number;
}

export interface AdvancedChainPlan {
  profile: AdvancedChainProfile;
  selected: AdvancedChainSelection[];
  skipped: AdvancedChainSelection[];
  depth: number;
  max_depth: number;
  budget: number;
  executed: number;
  stop_reason?: string;
  guidance?: string;
  next?: string;
  generated_at: string;
}

// ---- Autonomous strategy engine (target intelligence, reasoning, versioned strategy) ----
export type StrategyVerification = "confirmed" | "inferred" | "contradicted" | "unknown" | string;

export interface StrategyProperty {
  kind: string;
  value: string;
  sources: string[];
  confidence: number;
  first_seen: string;
  last_seen: string;
  verification: StrategyVerification;
  notes?: string[];
}

export interface StrategyUnknown {
  area: string;
  why: string;
  suggested_action: string;
}

export interface StrategyFindingFact {
  id: number;
  name: string;
  vuln_class?: string;
  severity: string;
  status: string;
  verification: string;
  poe: number;
  has_evidence: boolean;
  retest?: string;
  asset_ids?: number[];
  created_at?: string;
  confidence: number;
  confirmed: boolean;
  contradicted: boolean;
}

export interface StrategyIntelligence {
  task_id: number;
  target?: string;
  generated_at: string;
  kinds: StrategyProperty[];
  hosts: StrategyProperty[];
  endpoints: StrategyProperty[];
  technologies: StrategyProperty[];
  services: StrategyProperty[];
  auth: StrategyProperty[];
  findings: StrategyFindingFact[];
  unknown: StrategyUnknown[];
  assets: number;
  runs: number;
  digest: string;
}

export interface StrategyPriorityFactor {
  name: string;
  effect: number;
  why: string;
}

export interface StrategyPriority {
  key: string;
  kind: "finding" | "area" | string;
  label: string;
  score: number;
  tier: "critical" | "high" | "medium" | "low" | string;
  factors: StrategyPriorityFactor[];
  explanation: string;
  confirmed: boolean;
}

export interface StrategyRecommendation {
  tool_id: string;
  operation: string;
  phase?: string;
  priority?: number;
  reason: string;
}

export interface StrategySkipReason {
  tool_id: string;
  operation: string;
  status: string;
  reason: string;
}

export interface StrategyReasoning {
  system_summary: string;
  narrative?: string;
  exposed: string[];
  priorities: StrategyPriority[];
  untested: StrategyUnknown[];
  techniques: string[];
  missing_evidence: string[];
  next?: StrategyRecommendation;
  skips: StrategySkipReason[];
  change_triggers: string[];
  deterministic: boolean;
}

export interface StrategyGraphNode {
  id: string;
  kind: string;
  label: string;
  confirmed: boolean;
}

export interface StrategyGraphEdge {
  from: string;
  to: string;
  relation: string;
  confirmed: boolean;
  source?: string;
}

export interface StrategyGraph {
  nodes: StrategyGraphNode[];
  edges: StrategyGraphEdge[];
}

export interface StrategyValidation {
  ok: boolean;
  errors?: string[];
  warnings?: string[];
}

export interface StrategyObjective {
  id: string;
  title: string;
  kind: "investigate" | "assess" | "verify" | string;
  area: string;
  rationale: string;
  priority: number;
  tool_ops?: string[];
  expected_evidence: string[];
  success_criteria: string[];
  stop_conditions: string[];
  status: string;
  source: "deterministic" | "llm" | "context" | string;
  // Milestone D.1: evidence-driven objectives explain themselves.
  evidence?: string[];
  missing_evidence?: string[];
  prerequisites?: string[];
  risk?: string;
  authorization?: string;
  expected_result?: string;
  alternatives?: string[];
}

// StrategyContextRecommendation is one bounded, non-executing suggestion derived
// from recorded attack paths, remediation states or detection coverage.
export interface StrategyContextRecommendation {
  id: string;
  kind: "discovery" | "verification" | "retest" | "detection" | string;
  area: string;
  priority: number;
  title: string;
  rationale: string;
  evidence?: string[];
  missing_evidence?: string[];
  prerequisites?: string[];
  risk: string;
  authorization: string;
  expected_result: string;
  alternatives?: string[];
}

export interface StrategyConstraints {
  budget: number;
  max_depth: number;
  max_retries: number;
  time_limit_minutes: number;
}

export type StrategyStatus = "active" | "paused" | "cancelled" | "completed";

export interface StrategyDoc {
  id: string;
  version: number;
  task_id: number;
  status: StrategyStatus;
  target?: string;
  summary: string;
  objectives: StrategyObjective[];
  reasoning: StrategyReasoning;
  plan: AdvancedChainPlan;
  constraints: StrategyConstraints;
  authorization_requirements: string[];
  unresolved: string[];
  created_at: string;
  status_changed_at?: string;
  supersedes?: number;
  version_reason?: string;
  intel_digest: string;
  context_digest?: string;
  recommendations?: StrategyContextRecommendation[];
  enriched: boolean;
}

export interface StrategyApproval {
  tool_id: string;
  operation: string;
  reason: string;
}

export interface StrategyDecision {
  action: "run" | "await_approval" | "paused" | "stop";
  tool_id?: string;
  operation?: string;
  reason: string;
  stop_reason?: string;
  budget: number;
  budget_left: number;
  executions: number;
  depth_left: number;
  approvals?: StrategyApproval[];
}

export interface StrategyPayload {
  task_id: number;
  intelligence: StrategyIntelligence;
  reasoning: StrategyReasoning;
  graph: StrategyGraph;
  plan: AdvancedChainPlan;
  validation: StrategyValidation;
  strategy: StrategyDoc | null;
  version: number;
  status: StrategyStatus | "";
  generated_at?: string;
  decision: StrategyDecision | null;
  preview?: StrategyDoc;
  enrichment_rejected?: string[];
  // Milestone D: the context-aware explanation of the next decision, the
  // digest of the evidence context and any reordering notes.
  explanation?: StrategyExplanation | null;
  context_digest?: string;
  context_notes?: string[];
}

export interface StrategyVersionRow {
  version: number;
  status: StrategyStatus;
  summary: string;
  reason: string;
  intel_digest: string;
  created_by: string;
  created_at: string;
}

export interface StrategyDecisionRow {
  id: number;
  task_id: number;
  version: number;
  kind: string;
  detail?: unknown;
  reason: string;
  created_by: string;
  created_at: string;
}

export interface StrategyGenerateInput {
  budget?: number;
  max_depth?: number;
  max_retries?: number;
  time_limit_minutes?: number;
  enrich?: boolean;
  reason?: string;
}

// ---- Autonomous execution campaigns (Milestone C) ----
// Campaigns dispatch only through the normal admission pipeline; these types
// mirror the server views in server/execution.go.

export type ExecutionMode = "supervised" | "autonomous";

export type CampaignState =
  | "created"
  | "ready"
  | "running"
  | "waiting_approval"
  | "paused"
  | "stopping"
  | "completed"
  | "cancelled"
  | "failed"
  | "budget_exhausted";

export interface ExecutionLimits {
  max_operations: number;
  max_operations_per_version: number;
  max_parallel: number;
  max_depth: number;
  max_duration_minutes: number;
  operation_timeout_seconds: number;
  max_retries: number;
  max_consecutive_failures: number;
  max_repeated_operations: number;
  max_budget: number;
}

export interface ExecutionUsage {
  operations: number;
  completed: number;
  failed: number;
  rejected: number;
  per_version?: Record<string, number>;
  attempts?: Record<string, number>;
  consecutive_failures: number;
  started_at?: string;
}

export interface ExecutionPendingDecision {
  tool_id: string;
  operation: string;
  reason: string;
  strategy_version: number;
}

export interface ExecutionCampaign {
  id: number;
  task_id: number;
  state: CampaignState;
  mode: ExecutionMode;
  strategy_version: number;
  authorized_by: string;
  authorized_at?: string;
  limits: ExecutionLimits;
  usage: ExecutionUsage;
  remaining_operations: number;
  pending_decision?: ExecutionPendingDecision | null;
  last_decision?: StrategyDecision | null;
  current_run_id?: number | null;
  stop_reason?: string;
  stop_limit?: string;
  last_error?: string;
  created_by?: string;
  created_at: string;
  started_at?: string;
  ended_at?: string;
  updated_at: string;
  elapsed_seconds: number;
  counts: Record<string, number>;
}

export interface ExecutionEventRow {
  id: number;
  campaign_id: number;
  kind: string;
  tool_id?: string;
  operation?: string;
  run_id?: number | null;
  outcome?: string;
  reason?: string;
  detail?: unknown;
  strategy_version: number;
  created_at: string;
}

export interface ExecutionStatusPayload {
  task_id: number;
  modes: ExecutionMode[];
  defaults: ExecutionLimits;
  campaign: ExecutionCampaign | null;
  last_campaign?: ExecutionCampaign;
  active: boolean;
  strategy_version: number;
  strategy_status?: StrategyStatus;
  plan_unavailable?: AdvancedChainSelection[] | null;
}

export interface ExecutionHistoryPayload {
  task_id: number;
  campaigns: ExecutionCampaign[];
  count: number;
}

export interface ExecutionEventsPayload {
  task_id: number;
  campaign_id: number;
  events: ExecutionEventRow[];
  count: number;
}

export interface ExecutionLimitsPayload {
  task_id: number;
  defaults: ExecutionLimits;
  limits: ExecutionLimits;
  campaign_id: number | null;
}

// ---- Milestone D: continuous validation ----
// Intelligence snapshots, evidence-backed attack paths, the verification
// adapter catalogue, the remediation lifecycle and detection validation. These
// mirror the server views; nothing in the UI decides a verdict.

export type IntelClass = "confirmed" | "strong_inference" | "weak_inference" | "contradicted" | "unknown";

export interface IntelItem {
  id: string;
  kind: string;
  value: string;
  asset_id?: number;
  source: string;
  method: string;
  class: IntelClass;
  verification: string;
  confidence: number;
  first_seen?: string;
  last_seen?: string;
  evidence?: string[];
  notes?: string[];
}

export interface UnderstandingView {
  task_id: number;
  digest: string;
  generated_at: string;
  items: IntelItem[];
  counts: Record<string, number>;
  unknown?: StrategyUnknown[];
}

export interface IntelChangeRow {
  item_id: string;
  kind: string;
  value: string;
  asset_id?: number;
  change: string;
  previous_class?: IntelClass;
  class: IntelClass;
  why: string;
  strategy_relevant: boolean;
}

export interface IntelSnapshotRef {
  id: number;
  digest: string;
  created_at: string;
  same_as_live: boolean;
}

export interface TaskIntelligencePayload {
  task_id: number;
  understanding: UnderstandingView;
  stored: IntelSnapshotRef | null;
  changes?: IntelChangeRow[];
  relevant_changes?: IntelChangeRow[];
}

export interface TaskIntelligenceRefreshPayload extends TaskIntelligencePayload {
  created: boolean;
  snapshot_id: number;
  digest: string;
  strategy_warranted: boolean;
  note: string;
}

export type AttackPathState = "hypothesized" | "partially_validated" | "validated" | "rejected" | "blocked" | "unknown";

export interface AttackPathScoreFactor {
  name: string;
  effect: number;
  why: string;
}

export interface AttackPathStep {
  from?: string;
  to?: string;
  relation?: string;
  label?: string;
  kind?: string;
  confirmed?: boolean;
}

export interface AttackPathAssessment {
  rank: number;
  signature: string;
  entry: string;
  target: string;
  entry_label: string;
  target_label: string;
  state: AttackPathState;
  confidence: number;
  risk: number;
  score_breakdown?: AttackPathScoreFactor[];
  findings?: number[];
  verified_findings?: number[];
  rejected_findings?: number[];
  blocked_findings?: number[];
  steps?: AttackPathStep[];
  prerequisites?: string[];
  missing_evidence?: string[];
  evidence?: string[];
  why: string;
}

export interface AttackPathSummary {
  total: number;
  validated: number;
  partially_validated: number;
  hypothesized: number;
  rejected: number;
  blocked: number;
  unknown: number;
}

export interface StoredAttackPathRef {
  id: number;
  state: AttackPathState;
  first_seen: string;
  last_seen: string;
  risk: number;
}

export interface TaskAttackPathsPayload {
  task_id: number;
  graph: { nodes?: unknown[]; edges?: unknown[] };
  assessments: AttackPathAssessment[];
  summary: AttackPathSummary;
  stored: Record<string, StoredAttackPathRef>;
  note: string;
}

export interface TaskAttackPathsRefreshPayload {
  task_id: number;
  paths: unknown[];
  summary: AttackPathSummary;
  events: number;
  assessments: AttackPathAssessment[];
  graph?: { entities: number; relationships: number; entity_events: number; relation_events: number };
  graph_digest?: string;
  note: string;
}

// ---- Typed attack graph (Milestone D.1) ----
export type GraphState = AttackPathState | "inferred";

export interface GraphEvidenceRef {
  kind: string;
  ref?: string;
  hash?: string;
  asset_id?: number;
  finding_id?: number;
  verification_id?: number;
  note?: string;
}

export interface GraphEntity {
  id: number;
  task_id: number;
  stable_id: string;
  kind: string;
  label: string;
  asset_id?: number;
  finding_id?: number;
  attributes: unknown;
  source: string;
  confidence: number;
  state: GraphState;
  evidence: GraphEvidenceRef[] | null;
  explanation: string;
  ingested: boolean;
  first_seen: string;
  last_seen: string;
  updated_at: string;
}

export interface GraphRelationship {
  id: number;
  task_id: number;
  stable_id: string;
  from: string;
  to: string;
  type: string;
  source: string;
  confidence: number;
  state: GraphState;
  evidence: GraphEvidenceRef[] | null;
  explanation: string;
  ingested: boolean;
  first_seen: string;
  last_seen: string;
  updated_at: string;
}

export interface GraphEvent {
  id: number;
  task_id: number;
  entity_id?: number;
  relationship_id?: number;
  stable_id: string;
  kind: string;
  previous_state?: string;
  state: string;
  reason: string;
  detail: unknown;
  created_by: string;
  created_at: string;
}

export interface TypedGraphPayload {
  task_id: number;
  entities: GraphEntity[];
  relationships: GraphRelationship[];
  total: number;
  limit: number;
  offset: number;
  by_state: Record<string, number>;
  by_kind: Record<string, number>;
  note: string;
}

export interface TypedGraphEntityPayload {
  task_id: number;
  entity: GraphEntity;
  relationships: GraphRelationship[];
  events: GraphEvent[];
}

export interface AttackPathEventRow {
  id: number;
  task_id: number;
  path_id?: number;
  signature: string;
  kind: string;
  previous_state?: string;
  state: AttackPathState;
  reason: string;
  created_at: string;
}

export type VerificationMethod = "passive" | "non_invasive" | "isolated_proof";
export type VerificationOutcome =
  | "confirmed"
  | "likely"
  | "not_reproduced"
  | "inconclusive"
  | "not_applicable"
  | "blocked"
  | "requires_approval"
  | "unsupported"
  | "failed";

export interface VerificationAdapterResources {
  max_requests: number;
  timeout_seconds: number;
  max_response_kb: number;
}

export interface VerificationAdapter {
  id: string;
  version: string;
  name: string;
  description: string;
  method: VerificationMethod;
  risk: "none" | "low" | "medium" | "high";
  class: string;
  classes: string[];
  probe?: string;
  intrusive: boolean;
  requires_authorization: boolean;
  requires_fixture: boolean;
  allowed_for_agent: boolean;
  safe_profile: string;
  prerequisites?: string[];
  target_requirements?: string[];
  resources: VerificationAdapterResources;
  timeout_seconds: number;
  input_schema?: string[];
  evidence_schema?: string[];
  evidence_rule: string;
  cleanup: string;
  supported: boolean;
  unsupported_reason?: string;
  uncertainty?: string[];
  confidence: number;
}

export interface VerificationSelfTestCheck {
  name: string;
  adapter: string;
  expected_outcome: VerificationOutcome;
  outcome: VerificationOutcome | "";
  state: string;
  passed: boolean;
  requests: number;
  evidence_digest: string;
  reasoning: string;
}

export interface VerificationSelfTestResult {
  ok: boolean;
  fixture_url: string;
  checks: VerificationSelfTestCheck[];
  adapters: number;
  duration_ms: number;
  note: string;
}

export type RemediationState =
  | "open"
  | "recommended"
  | "approved"
  | "in_progress"
  | "applied"
  | "verification_pending"
  | "resolved"
  | "partially_resolved"
  | "reopened"
  | "risk_accepted"
  | "unable_to_verify";

export interface RemediationRecordView {
  id: number;
  task_id: number;
  finding_id: number;
  state: RemediationState;
  owner?: string;
  recommendation?: {
    title?: string;
    kind?: string;
    severity?: string;
    guidance?: string[];
    evidence?: string[];
    verification_procedure?: string[];
    rollback?: string[];
    dependencies?: string[];
  };
  applied_at?: string;
  resolved_at?: string;
  risk_accepted_reason?: string;
  updated_by?: string;
  created_at: string;
  updated_at: string;
}

export interface RemediationEventRow {
  id: number;
  task_id: number;
  record_id: number;
  finding_id: number;
  action: string;
  from_state: string;
  to_state: string;
  reason?: string;
  created_by?: string;
  created_at: string;
}

export interface RemediationVerificationRow {
  id: number;
  record_id: number;
  task_id: number;
  finding_id: number;
  before_verification_id?: number;
  after_verification_id?: number;
  outcome: string;
  reason?: string;
  created_by?: string;
  created_at: string;
}

export interface RemediationOverviewItem {
  finding_id: number;
  name: string;
  vuln_class: string;
  severity: string;
  state: RemediationState;
  record: RemediationRecordView | null;
  recommendation?: RemediationRecordView["recommendation"];
}

export interface TaskRemediationPayload {
  task_id: number;
  items: RemediationOverviewItem[];
  counts: Record<string, number>;
  count: number;
  note: string;
}

export interface FindingRemediationPayload {
  task_id: number;
  finding_id: number;
  record: RemediationRecordView | null;
  verifications: RemediationVerificationRow[];
  events: RemediationEventRow[];
}

export type RetestScheduleKind = "immediate" | "delayed" | "scheduled" | "recurring" | "manual";

export type RetestState =
  | "scheduled"
  | "ready"
  | "running"
  | "awaiting_approval"
  | "completed"
  | "cancelled"
  | "expired"
  | "failed"
  | "blocked";

export type RetestOutcome =
  | "fixed"
  | "still_vulnerable"
  | "partially_fixed"
  | "inconclusive"
  | "blocked"
  | "failed"
  | "expired"
  | "cancelled";

// RemediationRetestView is the API rendering of one durable retest job. The
// stored plan is sealed and never returned: only this summary reaches a client.
export interface RemediationRetestView {
  id: number;
  task_id: number;
  finding_id: number;
  record_id?: number | null;
  dedupe_key?: string;
  schedule_kind: RetestScheduleKind;
  state: RetestState;
  attempt: number;
  max_attempts: number;
  interval_seconds: number;
  next_run_at: string;
  last_attempt_at?: string | null;
  expires_at?: string | null;
  last_outcome?: RetestOutcome | "";
  last_reason?: string;
  last_verification_id?: number | null;
  last_error?: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
  plan: {
    adapter?: string;
    probe?: string;
    vuln_class?: string;
    baseline_url?: string;
    has_test?: boolean;
    parameter?: string;
    parameter_in?: string;
    approve_intrusive?: boolean;
    approve_oob?: boolean;
  };
  plan_redacted: boolean;
}

export interface TaskRetestsPayload {
  task_id: number;
  retests: RemediationRetestView[];
  counts: Record<string, number>;
  count: number;
}

export interface RetestCreateInput {
  schedule_kind: RetestScheduleKind;
  delay_seconds?: number;
  run_at?: string;
  interval_seconds?: number;
  max_attempts?: number;
  expires_at?: string;
  dedupe_key?: string;
  plan: {
    adapter?: string;
    probe?: string;
    vuln_class?: string;
    baseline: { method?: string; url: string; headers?: Record<string, string>; body?: string };
    test?: { method?: string; url: string; headers?: Record<string, string>; body?: string };
    parameter?: string;
    parameter_in?: "query" | "body" | "header";
    header?: string;
    payload?: string;
    marker?: string;
    approve_intrusive?: boolean;
    approve_oob?: boolean;
    max_requests?: number;
    timeout_ms?: number;
  };
}

export interface RetestMutationPayload {
  task_id?: number;
  retest: RemediationRetestView;
  created?: boolean;
  note?: string;
  next_run_at?: string;
}

export interface DetectionConnector {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  capabilities: string[];
  config?: unknown;
  has_credentials: boolean;
  last_health_at?: string;
  last_health_ok?: boolean;
  last_health_error?: string;
  created_at: string;
  updated_at: string;
}

export interface DetectionConnectorKind {
  kind: string;
  capabilities: string[];
}

export interface DetectionScenario {
  id: string;
  version: string;
  name: string;
  description: string;
  objective?: string;
  technique: string;
  expected_telemetry: string[];
  indicators?: string[];
  expected_detection: string;
  expected_outcome?: string;
  required_capabilities: string[];
  data_sources: string[];
  prerequisites?: string[];
  risk: string;
  safety: string;
  safe_profile?: string;
  cleanup?: string;
  evidence_rule?: string;
  requires_authorization: boolean;
  fixture_only: boolean;
}

export interface DetectionTechnique {
  id: string;
  name: string;
  tactic: string;
  sub_technique?: string;
  url?: string;
}

export interface DetectionAdapterInfo {
  product: string;
  kind: string;
  implemented: boolean;
  live_verified: boolean;
  least_privilege: string;
  docs: string;
}

export interface DetectionConnectorsPayload {
  connectors: DetectionConnector[];
  kinds: DetectionConnectorKind[];
  scenarios: DetectionScenario[];
  techniques: DetectionTechnique[];
  adapters: DetectionAdapterInfo[];
  note: string;
  live_note: string;
}

export interface DetectionConnectorSettings {
  product?: string;
  base_url?: string;
  index?: string;
  table?: string;
  workspace_id?: string;
  time_field?: string;
  kind_field?: string;
  rule_field?: string;
  asset_field?: string;
  alert_field?: string;
  alert_values?: string[];
  timeout_ms?: number;
  max_pages?: number;
  max_events?: number;
  min_interval_ms?: number;
  allow_insecure_http?: boolean;
}

export interface DetectionCredentialsInput {
  token?: string;
  username?: string;
  password?: string;
  api_key?: string;
}

export interface DetectionCredentialsPayload {
  connector: DetectionConnector;
  has_credentials: boolean;
  fields_updated: string[];
  note: string;
}

export interface DetectionHealthPayload {
  health: {
    ok: boolean;
    detail?: string;
    checked_at?: string;
    latency_ms?: number;
  };
  connector_name?: string;
  note?: string;
}

export type DetectionStatus =
  | "detected"
  | "partially_detected"
  | "not_detected"
  | "telemetry_missing"
  | "integration_unavailable"
  | "blocked"
  | "failed"
  | "inconclusive";

export interface DetectionResultView {
  scenario: string;
  scenario_version?: string;
  scenario_name: string;
  technique: string;
  tactic?: string;
  connector: string;
  status: DetectionStatus;
  latency_ms?: number;
  confidence: number;
  reason: string;
  expected?: string[];
  observed?: string[];
  missing?: string[];
  indicator_hits?: string[];
  query_pages?: number;
  query_requests?: number;
  truncated?: boolean;
}

export interface DetectionRunRow {
  id: number;
  task_id: number;
  scenario_id: string;
  scenario_version?: string;
  technique: string;
  connector_id?: number;
  connector_name: string;
  status: DetectionStatus;
  activity_run_id?: number;
  activity_ref: string;
  expected: unknown;
  observed: unknown;
  missing: unknown;
  indicator_hits?: unknown;
  evidence: unknown;
  latency_ms?: number;
  confidence: number;
  reason: string;
  query_pages?: number;
  query_requests?: number;
  truncated?: boolean;
  created_by: string;
  created_at: string;
}

export interface DetectionQueryRow {
  id: number;
  task_id: number;
  connector_id?: number;
  connector_name: string;
  scenario_id: string;
  scenario_version: string;
  window_start?: string;
  window_end?: string;
  state: "completed" | "blocked" | "failed";
  pages: number;
  requests: number;
  events: number;
  truncated: boolean;
  duration_ms: number;
  error?: string;
  created_by: string;
  created_at: string;
}

export interface TaskDetectionQueriesPayload {
  task_id: number;
  queries: DetectionQueryRow[];
  note: string;
}

export interface DetectionQueryInput {
  scenario_id: string;
  connector_name: string;
  activity: {
    ref?: string;
    run_id?: number;
    executed?: boolean;
    started_at?: string;
    ended_at?: string;
    marker?: string;
  };
  window_start?: string;
  window_end?: string;
  limit?: number;
}

export interface DetectionQueryPayload {
  run: DetectionRunRow;
  result: DetectionResultView;
  query: DetectionQueryRow;
  note: string;
}

export interface DetectionTechniqueCoverage {
  technique: string;
  name: string;
  tactic?: string;
  runs: number;
  detected: number;
  partial: number;
  not_detected: number;
  telemetry_missing: number;
  integration_unavailable: number;
  blocked?: number;
  failed?: number;
  state: DetectionStatus;
}

export interface DetectionCoverage {
  runs: number;
  detected: number;
  partially_detected: number;
  not_detected: number;
  telemetry_missing: number;
  integration_unavailable: number;
  blocked?: number;
  failed?: number;
  inconclusive: number;
  detection_rate: number;
  detection_rate_basis: number;
  average_latency_ms?: number;
  techniques: DetectionTechniqueCoverage[];
  missing_telemetry?: string[];
  repeated_failures?: string[];
}

export interface TaskDetectionsPayload {
  task_id: number;
  runs: DetectionRunRow[];
  coverage: DetectionCoverage;
}

export interface DetectionTelemetryEvent {
  time: string;
  source: string;
  kind: string;
  rule?: string;
  alert: boolean;
  asset?: string;
  marker?: string;
  summary?: string;
}

export interface DetectionEvaluateInput {
  scenario_id: string;
  connector_id?: number;
  connector_name?: string;
  activity: {
    ref?: string;
    run_id?: number;
    executed?: boolean;
    started_at?: string;
    ended_at?: string;
    marker?: string;
  };
  events?: DetectionTelemetryEvent[];
}

export interface DetectionEvaluatePayload {
  run: DetectionRunRow;
  result: DetectionResultView;
  imported_events: number;
  note: string;
}

export interface StrategyAlternative {
  tool_id: string;
  operation: string;
  rejected_because: string;
}

export interface StrategyExplanation {
  action: string;
  tool_id?: string;
  operation?: string;
  why: string;
  evidence: string[];
  alternatives?: StrategyAlternative[];
  prerequisites?: string[];
  risk: string;
  expected_result: string;
  change_triggers: string[];
  context_digest: string;
  generated_at: string;
}

// ---- local accounts (RBAC) ----

export type UserRole = "admin" | "member";
export type UserStatus = "pending" | "active" | "disabled";

export interface LocalUser {
  id: number;
  username: string;
  display_name?: string;
  email?: string;
  role: UserRole;
  status: UserStatus;
  active_llm_profile_id?: number;
  note?: string;
  approved_at?: string;
  approved_by?: string;
  last_login_at?: string;
  created_at: string;
}

export interface Me {
  id: number;
  username: string;
  display_name?: string;
  role: UserRole;
  legacy: boolean;
  llm_ready: boolean;
  llm_profile_name?: string;
}
