"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { ChevronRight, KeyRoundIcon, X } from "lucide-react";

import Link from "next/link";

import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { cn } from "@/lib/utils";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

// Task detail pages stay as-is: they bring their own header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

const UPDATE_DISMISSED_KEY = "devnox-update-dismissed";

// Breadcrumb derived from the nav structure: group / item, plus a trailing
// segment when the current route is deeper than the matched nav item
// (detail pages). Presentation only — routes are untouched.
function useBreadcrumb(pathname: string): string[] {
  const normalized = pathname.replace(/\/+$/, "") || "/";
  let best: { group: string; title: string; url: string } | null = null;
  for (const group of sidebarItems) {
    for (const item of group.items) {
      if (!("url" in item)) continue;
      if (normalized === item.url || normalized.startsWith(`${item.url}/`)) {
        if (!best || item.url.length > best.url.length) {
          best = { group: group.label ?? "", title: item.title, url: item.url };
        }
      }
    }
  }
  if (!best) return [];
  const crumbs = [best.group, best.title].filter(Boolean);
  if (normalized !== best.url) crumbs.push(t("Detail"));
  return crumbs;
}

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const [version, setVersion] = useState("");
  // Only set when the backend opt-in update check found a newer release.
  const [latest, setLatest] = useState("");

  useEffect(() => {
    api
      .health()
      .then((h) => {
        setVersion((h.version ?? "").replace(/^v(?=\d)/, ""));
        const l = h.latest_version ?? "";
        setLatest(l && getLocalStorageValue(UPDATE_DISMISSED_KEY) !== l ? l : "");
      })
      .catch(() => setVersion(""));
  }, []);

  // Members cannot run AI features until they configure their own LLM profile;
  // prompt them until then. Re-checked on navigation so adding a key clears it.
  const [needsLLM, setNeedsLLM] = useState(false);
  useEffect(() => {
    const normalized = pathname.replace(/\/+$/, "");
    if (normalized === "/system/llm") {
      setNeedsLLM(false);
      return;
    }
    api
      .me()
      .then((m) => setNeedsLLM(m.role === "member" && !m.llm_ready))
      .catch(() => setNeedsLLM(false));
  }, [pathname]);

  const breadcrumbs = useBreadcrumb(pathname);
  const llmBanner = needsLLM ? (
    <div className="flex shrink-0 items-center justify-center gap-2 border-b border-warning/30 bg-warning/10 px-4 py-1.5 text-xs">
      <KeyRoundIcon className="size-3.5 text-warning" />
      <span>{t("AI features are disabled until you add your own LLM provider and API key.")}</span>
      <Link href="/system/llm" className="font-medium text-primary underline-offset-2 hover:underline">
        {t("Add an LLM profile")}
      </Link>
    </div>
  ) : null;
  const updateBanner = latest ? (
    <div className="flex shrink-0 items-center justify-center gap-2 border-b bg-accent px-4 py-1.5 text-xs text-accent-foreground">
      <span>
        {t("DEVNOX HUNTER {version} is available. Update through your usual deployment channel.", { version: latest })}
      </span>
      <button
        type="button"
        aria-label={t("Dismiss update notice")}
        className="text-muted-foreground hover:text-foreground"
        onClick={() => {
          setLocalStorageValue(UPDATE_DISMISSED_KEY, latest);
          setLatest("");
        }}
      >
        <X className="size-3.5" />
      </button>
    </div>
  ) : null;

  if (isFullBleed(pathname)) {
    return (
      <>
        {updateBanner}
        {llmBanner}
        {children}
      </>
    );
  }

  return (
    <>
      {updateBanner}
      {llmBanner}
      <header
        className={cn(
          "flex h-14 shrink-0 items-center gap-2 border-b bg-background",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50",
        )}
      >
        <div className="flex w-full min-w-0 items-center justify-between gap-2 px-3 sm:px-4 lg:px-6">
          <div className="flex items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            {breadcrumbs.length > 0 && (
              <nav aria-label={t("Breadcrumb")} className="hidden min-w-0 items-center gap-1 text-sm min-[560px]:flex">
                {breadcrumbs.map((crumb, i) => (
                  <span key={crumb} className="flex min-w-0 items-center gap-1">
                    {i > 0 && <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />}
                    <span
                      className={cn(
                        "truncate",
                        i === breadcrumbs.length - 1 ? "font-medium text-foreground" : "text-muted-foreground",
                        i === 0 && "hidden sm:inline",
                      )}
                      aria-current={i === breadcrumbs.length - 1 ? "page" : undefined}
                    >
                      {crumb}
                    </span>
                  </span>
                ))}
              </nav>
            )}
            <SearchDialog />
          </div>
          <div className="flex shrink-0 items-center gap-1 sm:gap-2">
            {version && (
              <span className="hidden font-medium text-muted-foreground text-xs tabular-nums md:inline">
                {t("Version · {version}", { version })}
              </span>
            )}
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 p-3 sm:p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
        {children}
      </div>
    </>
  );
}
