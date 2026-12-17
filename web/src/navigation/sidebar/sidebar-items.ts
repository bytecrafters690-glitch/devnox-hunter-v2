import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  Crosshair,
  FolderOpen,
  FolderSync,
  Gauge,
  KeyRound,
  LayoutDashboard,
  LibraryBig,
  ListChecks,
  ListOrdered,
  type LucideIcon,
  MessageSquare,
  Network,
  PackageSearch,
  Plug,
  Radio,
  Route,
  ScrollText,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Library,
  Globe,
  RefreshCcw,
  Target,
  Terminal,
  Users,
  Wrench,
} from "lucide-react";

import { t } from "@/i18n";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
  // adminOnly items are hidden for member accounts; the backend enforces the
  // same boundary independently (the UI filter is presentation only).
  adminOnly?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: t("Overview"),
    items: [
      { id: "dashboard", title: t("Dashboard"), url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: t("Chat"), url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: t("Assess"),
    items: [
      { id: "tasks", title: t("Tasks"), url: "/function/tasks", icon: Target },
      { id: "assets", title: t("Assets"), url: "/function/assets", icon: Globe },
      { id: "sync", title: t("Asset Sync"), url: "/function/sync", icon: FolderSync, adminOnly: true },
      { id: "traffic", title: t("Traffic"), url: "/function/traffic", icon: Activity },
      { id: "commands", title: t("Tool Execution"), url: "/function/commands", icon: Terminal },
      { id: "workspace", title: t("Workspace"), url: "/function/workspace", icon: FolderOpen, adminOnly: true },
    ],
  },
  {
    id: 3,
    label: t("Findings"),
    items: [
      { id: "findings", title: t("Findings"), url: "/function/findings", icon: Bug },
      { id: "verification", title: t("Verification"), url: "/function/verification", icon: ShieldCheck },
      { id: "validation", title: t("Continuous Validation"), url: "/function/validation", icon: RefreshCcw },
      { id: "fix-planner", title: t("Fix Planner"), url: "/function/fix-planner", icon: ListChecks },
    ],
  },
  {
    id: 4,
    label: t("Intelligence"),
    items: [
      { id: "secrets", title: t("Secret Intelligence"), url: "/function/secrets", icon: KeyRound },
      { id: "dependencies", title: t("Dependency Intelligence"), url: "/function/dependencies", icon: PackageSearch },
      { id: "attack-graph", title: t("Attack Graph"), url: "/function/attack-graph", icon: Network },
      { id: "strategy", title: t("Strategy Engine"), url: "/function/strategy", icon: Route },
      { id: "http-sequences", title: t("HTTP Sequences"), url: "/function/http-sequences", icon: ListOrdered },
      { id: "cve-knowledge", title: t("CVE Knowledge"), url: "/function/cve-knowledge", icon: LibraryBig },
      { id: "llm-records", title: t("LLM Recording"), url: "/function/llm-records", icon: Radio, adminOnly: true },
      { id: "ai-usage", title: t("AI Usage & Budget"), url: "/function/ai-usage", icon: Gauge, adminOnly: true },
    ],
  },
  {
    id: 5,
    label: t("System"),
    items: [
      { id: "users", title: t("Users"), url: "/system/users", icon: Users, adminOnly: true },
      { id: "llm", title: t("LLM"), url: "/system/llm", icon: Brain },
      { id: "agents", title: t("Agent"), url: "/system/agents", icon: Bot },
      { id: "mcp", title: t("MCP"), url: "/system/mcp", icon: Plug },
      { id: "skills", title: t("Skill"), url: "/system/skills", icon: Library },
      { id: "tools", title: t("Tools"), url: "/system/tools", icon: Wrench },
      { id: "advanced-tools", title: t("Advanced Tools"), url: "/system/advanced-tools", icon: Crosshair },
      { id: "notify", title: t("Notifications"), url: "/system/notify", icon: BellRing, adminOnly: true },
      { id: "intercept", title: t("Interception Rules"), url: "/system/intercept", icon: ShieldAlert, adminOnly: true },
      {
        id: "asset-intercept",
        title: t("Asset Interception"),
        url: "/system/intercept/assets",
        icon: Ban,
        adminOnly: true,
      },
      {
        id: "approvals",
        title: t("Approval Records"),
        url: "/system/intercept/approvals",
        icon: ClipboardList,
        adminOnly: true,
      },
      { id: "logs", title: t("Logs"), url: "/system/logs", icon: ScrollText, adminOnly: true },
      { id: "settings", title: t("System Settings"), url: "/system/settings", icon: Settings2, adminOnly: true },
    ],
  },
];
