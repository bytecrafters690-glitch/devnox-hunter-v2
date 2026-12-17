"use client";

import * as React from "react";

import Image from "next/image";

import {
  ArrowDownToLineIcon,
  ArrowRightIcon,
  BotIcon,
  CameraIcon,
  CircleAlertIcon,
  ExternalLinkIcon,
  EyeIcon,
  EyeOffIcon,
  GlobeIcon,
  MousePointer2Icon,
  PlayIcon,
  RotateCwIcon,
  SquareIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api, browserSocketUrl } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { BrowserEvent, BrowserMode, BrowserSession, BrowserStatus } from "@/lib/types";

const ACTIVITY_TYPES = new Set([
  "navigation_started",
  "navigation_completed",
  "navigation_failed",
  "page",
  "interaction",
  "check",
  "finding",
  "artifact",
  "popup_opened",
  "scope_blocked",
  "page_failed",
  "budget_exhausted",
  "mode_changed",
  "campaign_completed",
  "campaign_failed",
  "dialog",
  "download_blocked",
]);

function isRunning(session: BrowserSession | undefined): boolean {
  return session?.status === "starting" || session?.status === "running";
}

function mergeEvents(current: BrowserEvent[], incoming: BrowserEvent[]): BrowserEvent[] {
  const bySequence = new Map(current.map((event) => [event.seq, event]));
  for (const event of incoming) bySequence.set(event.seq, event);
  return [...bySequence.values()].sort((a, b) => a.seq - b.seq).slice(-500);
}

function eventDescription(event: BrowserEvent): string {
  const data = event.data;
  switch (event.type) {
    case "navigation_started":
    case "navigation_completed":
    case "page":
      return String(data.title || data.url || event.phase);
    case "navigation_failed":
    case "page_failed":
      return String(data.error || data.url || t("Navigation failed"));
    case "interaction":
      return String(data.selector || data.kind || t("Page interaction"));
    case "check":
      return `${data.status === "fail" ? t("Failed") : t("Passed")}: ${String(data.title || data.category || t("Browser check"))}`;
    case "finding":
      return `${String(data.state === "verified_observation" ? t("Verified observation") : t("Candidate"))}: ${String(data.title || data.category || t("Browser observation"))}`;
    case "artifact":
      return String(data.label || data.name || t("Screenshot captured"));
    case "popup_opened":
      return t("Popup opened: {url}", { url: String(data.url || "") });
    case "scope_blocked":
      return t("Blocked outside authorized scope: {reason}", { reason: String(data.reason || "policy") });
    case "mode_changed":
      return t("Browser mode changed to {mode}", { mode: String(data.mode || "") });
    case "campaign_completed":
      return t("Autonomous campaign completed");
    case "campaign_failed":
      return String(data.message || t("Autonomous campaign failed"));
    case "budget_exhausted":
      return String(data.reason || t("Campaign budget exhausted"));
    case "dialog":
      return t("Dialog dismissed: {kind}", { kind: String(data.kind || "dialog") });
    case "download_blocked":
      return t("Download blocked: {name}", { name: String(data.filename || "file") });
    default:
      return event.phase;
  }
}

function eventTone(event: BrowserEvent): "default" | "secondary" | "destructive" {
  if (event.level === "error" || event.type === "campaign_failed") return "destructive";
  if (event.level === "warning" || event.type === "finding" || event.type === "scope_blocked") return "secondary";
  return "default";
}

export function BrowserLiveView({ taskId, initialSessionId }: { taskId: string; initialSessionId?: string }) {
  const [status, setStatus] = React.useState<BrowserStatus | null>(null);
  const [selectedId, setSelectedId] = React.useState(initialSessionId ?? "");
  const [events, setEvents] = React.useState<BrowserEvent[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [stale, setStale] = React.useState(false);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [targetUrl, setTargetUrl] = React.useState("");
  const [mode, setMode] = React.useState<BrowserMode>("headless");
  const [authorize, setAuthorize] = React.useState(false);
  const [limits, setLimits] = React.useState({ pages: 20, actions: 100, minutes: 10 });
  const [liveEnabled, setLiveEnabled] = React.useState(true);
  const [connected, setConnected] = React.useState(false);
  const [streamError, setStreamError] = React.useState("");
  const [activityError, setActivityError] = React.useState("");
  const [frameUrl, setFrameUrl] = React.useState("");
  const [frameAt, setFrameAt] = React.useState<Date | null>(null);
  const [navigateUrl, setNavigateUrl] = React.useState("");
  const [selector, setSelector] = React.useState("");
  const [fillValue, setFillValue] = React.useState("");
  const frameUrlRef = React.useRef("");
  const eventCursorRef = React.useRef(0);

  const applyEvents = React.useCallback((incoming: BrowserEvent[]) => {
    for (const event of incoming) eventCursorRef.current = Math.max(eventCursorRef.current, event.id ?? 0);
    setEvents((current) => mergeEvents(current, incoming));
  }, []);

  const sessions = status?.sessions ?? [];
  const selected = sessions.find((session) => session.id === selectedId) ?? sessions[0];
  const capabilities = status?.capabilities;
  const running = isRunning(selected);

  const replaceFrame = React.useCallback((next: string) => {
    if (frameUrlRef.current.startsWith("blob:")) URL.revokeObjectURL(frameUrlRef.current);
    frameUrlRef.current = next;
    setFrameUrl(next);
    setFrameAt(new Date());
  }, []);

  React.useEffect(
    () => () => {
      if (frameUrlRef.current.startsWith("blob:")) URL.revokeObjectURL(frameUrlRef.current);
    },
    [],
  );

  const load = React.useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const next = await api.browserStatus(taskId, selectedId || initialSessionId);
        setStatus(next);
        setSelectedId((current) => {
          if (current && next.sessions.some((session) => session.id === current)) return current;
          if (initialSessionId && next.sessions.some((session) => session.id === initialSessionId))
            return initialSessionId;
          return next.sessions.find(isRunning)?.id ?? next.sessions[0]?.id ?? "";
        });
        setError("");
        setStale(false);
      } catch (cause) {
        const message = cause instanceof Error ? cause.message : String(cause);
        if (!silent) setError(message);
        setStale(true);
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [initialSessionId, selectedId, taskId],
  );

  React.useEffect(() => {
    void load();
    const stop = setVisibleInterval(() => void load(true), 2500);
    return stop;
  }, [load]);

  const selectedCurrentUrl = selected?.current_url;
  const selectedTargetUrl = selected?.target_url;

  React.useEffect(() => {
    if (!selectedId) return;
    setNavigateUrl(selectedCurrentUrl || selectedTargetUrl || "");
  }, [selectedCurrentUrl, selectedId, selectedTargetUrl]);

  React.useEffect(() => {
    if (!selectedId) {
      setEvents([]);
      eventCursorRef.current = 0;
      setActivityError("");
      return;
    }
    let active = true;
    eventCursorRef.current = 0;
    setActivityError("");
    void api
      .browserEvents(taskId, selectedId, 0, 300)
      .then((history) => {
        if (active) applyEvents(history);
      })
      .catch((cause) => {
        if (active) setActivityError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      active = false;
    };
  }, [applyEvents, selectedId, taskId]);

  React.useEffect(() => {
    if (!selectedId || !running || !liveEnabled) {
      setConnected(false);
      return;
    }
    let active = true;
    let socket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
    let attempt = 0;
    let connecting = false;
    let streamClosed = false;
    setStreamError("");

    const scheduleReconnect = () => {
      if (!active || streamClosed || reconnectTimer) return;
      setConnected(false);
      setStreamError(t("Live stream disconnected; reconnecting"));
      const delay = Math.min(15_000, 1000 * 2 ** attempt);
      attempt += 1;
      reconnectTimer = setTimeout(() => {
        reconnectTimer = undefined;
        void connect();
      }, delay);
    };

    async function connect() {
      if (!active || connecting || streamClosed) return;
      connecting = true;
      try {
        const ticket = await api.browserStreamTicket(taskId, selectedId);
        if (!active) return;
        const next = new WebSocket(browserSocketUrl(ticket.stream_url));
        socket = next;
        next.onopen = () => {
          if (!active) return;
          attempt = 0;
          setConnected(true);
          setStreamError("");
          void api
            .browserEvents(taskId, selectedId, eventCursorRef.current, 300)
            .then((history) => {
              if (active) applyEvents(history);
            })
            .catch((cause) => {
              if (active) setActivityError(cause instanceof Error ? cause.message : String(cause));
            });
        };
        next.onmessage = (message) => {
          if (!active) return;
          try {
            const payload = JSON.parse(String(message.data)) as {
              type: string;
              seq?: number;
              data?: string;
              session?: BrowserSession;
              event?: BrowserEvent;
              message?: string;
            };
            const helloSession = payload.session;
            if (payload.type === "hello" && helloSession) {
              setStatus((current) =>
                current
                  ? {
                      ...current,
                      sessions: current.sessions.map((session) =>
                        session.id === helloSession.id ? helloSession : session,
                      ),
                    }
                  : current,
              );
            } else if (payload.type === "frame" && typeof payload.data === "string") {
              replaceFrame(`data:image/jpeg;base64,${payload.data}`);
            } else if (payload.type === "event" && payload.event) {
              const event = payload.event;
              applyEvents([event]);
              if (event.type === "page") {
                setStatus((current) =>
                  current
                    ? {
                        ...current,
                        sessions: current.sessions.map((session) =>
                          session.id === event.session_id
                            ? {
                                ...session,
                                current_url: String(event.data.url || session.current_url || ""),
                                current_title: String(event.data.title || session.current_title || ""),
                                phase: event.phase,
                              }
                            : session,
                        ),
                      }
                    : current,
                );
              } else if (event.type === "mode_changed") {
                setStatus((current) =>
                  current
                    ? {
                        ...current,
                        sessions: current.sessions.map((session) =>
                          session.id === event.session_id
                            ? {
                                ...session,
                                mode: String(event.data.mode) as BrowserMode,
                                phase: "running",
                              }
                            : session,
                        ),
                      }
                    : current,
                );
              } else if (
                event.type === "campaign_completed" ||
                event.type === "campaign_failed" ||
                event.type === "finished"
              ) {
                void load(true);
              }
            } else if (payload.type === "stream_error" || payload.type === "stream_closed") {
              setStreamError(payload.message || t("Live stream closed"));
              setConnected(false);
              if (payload.type === "stream_closed") streamClosed = true;
              next.close();
            }
          } catch {
            setStreamError(t("Live stream returned an invalid message"));
          }
        };
        next.onerror = () => {
          if (active) setStreamError(t("Live stream connection failed"));
        };
        next.onclose = () => {
          if (socket === next) socket = null;
          connecting = false;
          if (active) scheduleReconnect();
        };
      } catch (cause) {
        connecting = false;
        if (active) {
          setStreamError(cause instanceof Error ? cause.message : String(cause));
          scheduleReconnect();
        }
      }
    }

    void connect();
    return () => {
      active = false;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (socket) {
        socket.onopen = null;
        socket.onmessage = null;
        socket.onerror = null;
        socket.onclose = null;
        socket.close();
      }
    };
  }, [applyEvents, liveEnabled, load, replaceFrame, running, selectedId, taskId]);

  React.useEffect(() => {
    if (!selectedId || !running || connected || !liveEnabled) return;
    let active = true;
    const catchUp = () => {
      void api
        .browserEvents(taskId, selectedId, eventCursorRef.current, 300)
        .then((history) => {
          if (active) applyEvents(history);
        })
        .catch((cause) => {
          if (active) setActivityError(cause instanceof Error ? cause.message : String(cause));
        });
    };
    catchUp();
    const stop = setVisibleInterval(catchUp, 3000);
    return () => {
      active = false;
      stop();
    };
  }, [applyEvents, connected, liveEnabled, running, selectedId, taskId]);

  React.useEffect(() => {
    if (!selectedId || !running || connected || !liveEnabled) return;
    let active = true;
    const refreshFrame = () => {
      void api
        .browserFrameBlob(taskId, selectedId)
        .then((blob) => {
          if (active) replaceFrame(URL.createObjectURL(blob));
        })
        .catch(() => undefined);
    };
    refreshFrame();
    const stop = setVisibleInterval(refreshFrame, 3000);
    return () => {
      active = false;
      stop();
    };
  }, [connected, liveEnabled, replaceFrame, running, selectedId, taskId]);

  async function control(action: () => Promise<unknown>, success?: string) {
    if (!selected) return;
    setBusy(true);
    try {
      await action();
      if (success) toast.success(success);
      await load(true);
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  }

  async function startSession(event: React.FormEvent) {
    event.preventDefault();
    if (!capabilities?.available) return;
    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      toast.error(t("Enter an absolute HTTP(S) target URL"));
      return;
    }
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) {
      toast.error(t("Enter an absolute HTTP(S) URL without credentials"));
      return;
    }
    if (!authorize) {
      toast.error(t("Confirm authorization before starting browser testing"));
      return;
    }
    setBusy(true);
    try {
      const session = await api.browserStart(taskId, {
        target_url: parsed.toString(),
        authorize: true,
        mode,
        max_pages: limits.pages,
        max_actions: limits.actions,
        max_minutes: limits.minutes,
      });
      setSelectedId(session.id);
      setAuthorize(false);
      setEvents([]);
      await load(true);
      toast.success(t("Authorized browser campaign started"));
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  }

  async function downloadArtifact(name: string) {
    if (!selected || !/^[\w.-]+$/.test(name)) return;
    try {
      const blob = await api.browserArtifactBlob(taskId, selected.id, name);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = name;
      anchor.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : String(cause));
    }
  }

  const activity = events.filter((event) => ACTIVITY_TYPES.has(event.type)).reverse();
  const artifacts = events
    .filter((event) => event.type === "artifact" && typeof event.data.name === "string")
    .reverse();
  let frameLabel = t("Offline");
  if (frameUrl) frameLabel = t("Snapshot");
  if (connected) frameLabel = t("Live");

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="font-heading font-semibold text-xl">{t("Live Browser View")}</h2>
          <p className="text-muted-foreground text-sm">
            {t("Authorized Playwright/Chromium discovery with live frames, interactions, checks and durable evidence.")}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={capabilities?.available ? "default" : "secondary"}>
            <BotIcon data-icon="inline-start" />
            {capabilities?.available ? t("Headless ready") : t("Runtime unavailable")}
          </Badge>
          <Badge variant="outline">
            {running ? <EyeIcon data-icon="inline-start" /> : <EyeOffIcon data-icon="inline-start" />}
            {running ? t("Campaign active") : t("No active campaign")}
          </Badge>
        </div>
      </div>

      {error && (
        <Alert variant="destructive">
          <CircleAlertIcon />
          <AlertTitle>{t("Browser engine error")}</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {stale && !error && (
        <Alert>
          <CircleAlertIcon />
          <AlertDescription>
            {t("Showing saved browser state; live refresh is temporarily unavailable.")}
          </AlertDescription>
        </Alert>
      )}
      {capabilities && !capabilities.available && (
        <Alert>
          <CircleAlertIcon />
          <AlertTitle>{t("Browser runtime is not ready")}</AlertTitle>
          <AlertDescription>
            {t(
              "Install Node, Playwright and Chromium on the DEVNOX server, then retry. Existing evidence remains available.",
            )}
          </AlertDescription>
        </Alert>
      )}

      <div className="grid gap-4 2xl:grid-cols-[minmax(260px,0.85fr)_minmax(420px,1.65fr)_minmax(300px,1fr)]">
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>{t("Assessment session")}</CardTitle>
              <CardDescription>{t("One active browser session per task. Headless is the default.")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {sessions.length > 0 && (
                <div className="space-y-2">
                  <Label htmlFor="browser-session">{t("Session history")}</Label>
                  <select
                    id="browser-session"
                    className="h-8 w-full rounded-lg border border-input bg-transparent px-2.5 text-sm"
                    value={selected?.id ?? ""}
                    onChange={(event) => {
                      setSelectedId(event.target.value);
                      setEvents([]);
                      replaceFrame("");
                    }}
                  >
                    {sessions.map((session) => (
                      <option key={session.id} value={session.id}>
                        {session.target_url} · {session.mode} · {session.status}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {selected ? (
                <div className="grid grid-cols-2 gap-3 text-sm">
                  <div>
                    <div className="text-muted-foreground">{t("Status")}</div>
                    <Badge variant={running ? "default" : "outline"}>{selected.status}</Badge>
                  </div>
                  <div>
                    <div className="text-muted-foreground">{t("Phase")}</div>
                    <div className="truncate font-medium">{selected.phase}</div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">{t("Pages")}</div>
                    <div className="font-medium">{selected.summary.pages}</div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">{t("Actions")}</div>
                    <div className="font-medium">{selected.summary.actions}</div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">{t("Candidates")}</div>
                    <div className="font-medium">{selected.summary.candidates}</div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">{t("Verified observations")}</div>
                    <div className="font-medium">{selected.summary.verified_observations}</div>
                  </div>
                </div>
              ) : (
                !loading && (
                  <p className="text-muted-foreground text-sm">
                    {t("No browser session has been recorded for this task.")}
                  </p>
                )
              )}

              {selected?.error && (
                <Alert variant="destructive">
                  <CircleAlertIcon />
                  <AlertDescription>{selected.error}</AlertDescription>
                </Alert>
              )}

              {running && (
                <div className="space-y-3 border-t pt-4">
                  <div className="space-y-2">
                    <Label>{t("Runtime mode")}</Label>
                    <div className="grid grid-cols-2 gap-2">
                      <Button
                        size="sm"
                        variant={selected.mode === "headless" ? "default" : "outline"}
                        disabled={busy}
                        onClick={() =>
                          void control(
                            () => api.browserSetMode(taskId, selected.id, "headless"),
                            t("Headless mode restored"),
                          )
                        }
                      >
                        <EyeOffIcon data-icon="inline-start" />
                        {t("Headless")}
                      </Button>
                      <Button
                        size="sm"
                        variant={selected.mode === "visible" ? "default" : "outline"}
                        disabled={busy || !capabilities?.visible_supported}
                        onClick={() =>
                          void control(
                            () => api.browserSetMode(taskId, selected.id, "visible"),
                            t("Visible mode enabled"),
                          )
                        }
                      >
                        <EyeIcon data-icon="inline-start" />
                        {t("Visible")}
                      </Button>
                    </div>
                    {!capabilities?.visible_supported && (
                      <p className="text-muted-foreground text-xs">{t("Visible mode requires Xvfb on the server.")}</p>
                    )}
                  </div>
                  <Button
                    size="sm"
                    variant="destructive"
                    className="w-full"
                    disabled={busy}
                    onClick={() =>
                      void control(() => api.browserStop(taskId, selected.id), t("Browser session stopping"))
                    }
                  >
                    <SquareIcon data-icon="inline-start" />
                    {t("Stop session")}
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t("New authorized assessment")}</CardTitle>
              <CardDescription>{t("The exact origin must pass the task target gate.")}</CardDescription>
            </CardHeader>
            <CardContent>
              <form className="space-y-3" onSubmit={startSession}>
                <div className="space-y-2">
                  <Label htmlFor="browser-target">{t("Target URL")}</Label>
                  <Input
                    id="browser-target"
                    type="url"
                    required
                    placeholder="https://example.test"
                    value={targetUrl}
                    onChange={(event) => setTargetUrl(event.target.value)}
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant={mode === "headless" ? "default" : "outline"}
                    onClick={() => setMode("headless")}
                  >
                    {t("Headless")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant={mode === "visible" ? "default" : "outline"}
                    disabled={!capabilities?.visible_supported}
                    onClick={() => setMode("visible")}
                  >
                    {t("Visible")}
                  </Button>
                </div>
                <details className="rounded-lg border p-3">
                  <summary className="cursor-pointer font-medium text-sm">{t("Campaign limits")}</summary>
                  <div className="mt-3 grid grid-cols-3 gap-2">
                    {(
                      [
                        ["pages", t("Pages"), 1, 100],
                        ["actions", t("Actions"), 1, 1000],
                        ["minutes", t("Minutes"), 1, 120],
                      ] as const
                    ).map(([key, label, min, max]) => (
                      <div key={key} className="space-y-1">
                        <Label htmlFor={`browser-${key}`} className="text-xs">
                          {label}
                        </Label>
                        <Input
                          id={`browser-${key}`}
                          type="number"
                          min={min}
                          max={max}
                          value={limits[key]}
                          onChange={(event) =>
                            setLimits((current) => ({ ...current, [key]: Number(event.target.value) }))
                          }
                        />
                      </div>
                    ))}
                  </div>
                </details>
                <div className="flex items-start gap-2">
                  <Checkbox
                    id="browser-authorize"
                    checked={authorize}
                    onCheckedChange={(checked) => setAuthorize(checked === true)}
                  />
                  <Label htmlFor="browser-authorize" className="text-xs leading-relaxed">
                    {t(
                      "I am authorized to perform bounded browser discovery and passive security checks against this exact origin.",
                    )}
                  </Label>
                </div>
                <Button
                  type="submit"
                  className="w-full"
                  disabled={busy || loading || !capabilities?.available || !!sessions.find(isRunning)}
                >
                  {busy ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
                  {sessions.some(isRunning) ? t("A campaign is already active") : t("Start browser campaign")}
                </Button>
              </form>
            </CardContent>
          </Card>
        </div>

        <Card className="min-w-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <GlobeIcon className="size-4" />
              {t("Browser canvas")}
            </CardTitle>
            <CardDescription className="truncate" title={selected?.current_url || selected?.target_url}>
              {selected?.current_title || selected?.current_url || selected?.target_url || t("No active page")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="relative flex aspect-video min-h-64 items-center justify-center overflow-hidden rounded-lg border bg-[#11151c]">
              {frameUrl ? (
                <Image
                  unoptimized
                  fill
                  src={frameUrl}
                  alt={t("Live Chromium page")}
                  sizes="(min-width: 1536px) 50vw, 100vw"
                  className="object-contain"
                />
              ) : (
                <div className="flex flex-col items-center gap-2 px-6 text-center text-muted-foreground text-sm">
                  {running ? <Spinner className="size-6" /> : <EyeOffIcon className="size-6" />}
                  {running
                    ? t("Waiting for the first browser frame")
                    : t("Start or select a session to view its browser canvas")}
                </div>
              )}
              <div className="absolute top-2 left-2 flex gap-1.5">
                <Badge variant={connected ? "default" : "secondary"} className="bg-black/70 text-white">
                  {frameLabel}
                </Badge>
                {selected && (
                  <Badge variant="outline" className="bg-black/70 text-white">
                    {selected.mode}
                  </Badge>
                )}
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground text-xs">
              <span>
                {frameAt ? t("Frame updated {time}", { time: frameAt.toLocaleTimeString() }) : t("No frame received")}
              </span>
              <Button size="sm" variant="ghost" onClick={() => setLiveEnabled((current) => !current)}>
                {liveEnabled ? <EyeOffIcon data-icon="inline-start" /> : <EyeIcon data-icon="inline-start" />}
                {liveEnabled ? t("Pause live view") : t("Resume live view")}
              </Button>
            </div>
            {streamError && (
              <Alert>
                <CircleAlertIcon />
                <AlertDescription>{streamError}</AlertDescription>
              </Alert>
            )}

            {selected && (
              <div className="space-y-3 border-t pt-4">
                <div className="flex gap-2">
                  <Input
                    aria-label={t("Same-origin URL")}
                    placeholder={t("Same-origin URL")}
                    value={navigateUrl}
                    onChange={(event) => setNavigateUrl(event.target.value)}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!running || busy || !navigateUrl}
                    onClick={() =>
                      void control(
                        () => api.browserAction(taskId, selected.id, { kind: "navigate", url: navigateUrl }),
                        t("Navigation completed"),
                      )
                    }
                  >
                    <ArrowRightIcon data-icon="inline-start" />
                    {t("Go")}
                  </Button>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!running || busy}
                    onClick={() => void control(() => api.browserAction(taskId, selected.id, { kind: "reload" }))}
                  >
                    <RotateCwIcon data-icon="inline-start" />
                    {t("Reload")}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!running || busy}
                    onClick={() =>
                      void control(
                        () => api.browserAction(taskId, selected.id, { kind: "screenshot", label: "operator" }),
                        t("Evidence screenshot saved"),
                      )
                    }
                  >
                    <CameraIcon data-icon="inline-start" />
                    {t("Screenshot")}
                  </Button>
                </div>
                <div className="grid gap-2 sm:grid-cols-[1fr_auto]">
                  <Input
                    aria-label={t("CSS selector")}
                    placeholder={t("CSS selector")}
                    value={selector}
                    onChange={(event) => setSelector(event.target.value)}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!running || busy || !selector}
                    onClick={() =>
                      void control(
                        () => api.browserAction(taskId, selected.id, { kind: "click", selector }),
                        t("Click completed"),
                      )
                    }
                  >
                    <MousePointer2Icon data-icon="inline-start" />
                    {t("Click")}
                  </Button>
                </div>
                <div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
                  <Input
                    aria-label={t("CSS selector")}
                    placeholder={t("CSS selector")}
                    value={selector}
                    onChange={(event) => setSelector(event.target.value)}
                  />
                  <Input
                    aria-label={t("Input value")}
                    type="password"
                    autoComplete="off"
                    placeholder={t("Input value")}
                    value={fillValue}
                    onChange={(event) => setFillValue(event.target.value)}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={!running || busy || !selector}
                    onClick={() =>
                      void control(
                        () => api.browserAction(taskId, selected.id, { kind: "fill", selector, value: fillValue }),
                        t("Input filled"),
                      )
                    }
                  >
                    {t("Fill")}
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  {t(
                    "Operator values are not recorded in activity events. Navigation remains restricted to the authorized origin.",
                  )}
                </p>
              </div>
            )}
          </CardContent>
        </Card>

        <div className="min-w-0 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>{t("Live activity")}</CardTitle>
              <CardDescription>{t("Navigation, clicks, checks and scope decisions as they happen.")}</CardDescription>
            </CardHeader>
            <CardContent>
              {activityError && (
                <Alert variant="destructive" className="mb-3">
                  <CircleAlertIcon />
                  <AlertDescription>{activityError}</AlertDescription>
                </Alert>
              )}
              <div className="max-h-[32rem] space-y-2 overflow-y-auto pr-1" aria-live="polite">
                {activity.length === 0 && (
                  <p className="py-8 text-center text-muted-foreground text-sm">{t("No browser activity yet.")}</p>
                )}
                {activity.map((event) => (
                  <div
                    key={`${event.session_id}-${event.seq}`}
                    className="flex items-start gap-2 rounded-lg border p-2.5"
                  >
                    <Badge variant={eventTone(event)} className="mt-0.5 max-w-28 truncate">
                      {event.type.replaceAll("_", " ")}
                    </Badge>
                    <div className="min-w-0 flex-1">
                      <div className="break-words text-xs">{eventDescription(event)}</div>
                      <div className="mt-1 text-[10px] text-muted-foreground">
                        {new Date(event.created_at).toLocaleTimeString()} · {event.phase}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t("Evidence artifacts")}</CardTitle>
              <CardDescription>{t("Hashed screenshots remain bound to this session and task.")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2">
              {artifacts.length === 0 && (
                <p className="py-4 text-center text-muted-foreground text-sm">{t("No screenshots captured yet.")}</p>
              )}
              {artifacts.map((event) => {
                const name = String(event.data.name);
                return (
                  <button
                    key={`${event.session_id}-${event.seq}`}
                    type="button"
                    onClick={() => void downloadArtifact(name)}
                    className="flex w-full items-center gap-2 rounded-lg border p-2 text-left text-xs hover:bg-muted/50"
                  >
                    <CameraIcon className="size-4 shrink-0" />
                    <span className="min-w-0 flex-1 truncate">{String(event.data.label || name)}</span>
                    <ArrowDownToLineIcon className="size-4 shrink-0" />
                  </button>
                );
              })}
              {selected?.target_url && (
                <a
                  href={selected.target_url}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-2 pt-2 text-muted-foreground text-xs hover:text-foreground"
                >
                  <ExternalLinkIcon className="size-3" />
                  {t("Open authorized target in a new tab")}
                </a>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
