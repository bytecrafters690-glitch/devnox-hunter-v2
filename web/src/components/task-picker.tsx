"use client";

import * as React from "react";

import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

/**
 * TaskPicker is the shared task selector for the read-only analytics pages.
 * It loads the real task list once and defaults to the active task (or the
 * first task); the selection is owned by the caller.
 */
export function TaskPicker({
  value,
  onChange,
  className,
}: {
  value: string;
  onChange: (id: string) => void;
  className?: string;
}) {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [error, setError] = React.useState("");
  const [reloadKey, setReloadKey] = React.useState(0);
  const onChangeRef = React.useRef(onChange);
  onChangeRef.current = onChange;

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey is the manual retry trigger.
  React.useEffect(() => {
    let alive = true;
    setLoaded(false);
    setError("");
    api
      .tasks()
      .then((r) => {
        if (!alive) return;
        setTasks(r.tasks);
        const preferred = r.active && r.tasks.some((x) => x.id === r.active) ? r.active : r.tasks[0]?.id;
        if (preferred) onChangeRef.current(preferred);
      })
      .catch((e) => {
        if (!alive) return;
        setTasks([]);
        setError(e instanceof Error ? e.message : t("Failed to load"));
      })
      .finally(() => alive && setLoaded(true));
    return () => {
      alive = false;
    };
  }, [reloadKey]);

  if (error) {
    return (
      <span className="flex items-center gap-2 text-xs">
        <span className="text-red-600 dark:text-red-400" title={error}>
          {t("Could not load tasks")}
        </span>
        <button
          type="button"
          className="text-primary underline-offset-4 hover:underline"
          onClick={() => setReloadKey((k) => k + 1)}
        >
          {t("Retry")}
        </button>
      </span>
    );
  }

  if (loaded && tasks.length === 0) {
    return <span className="text-muted-foreground text-xs">{t("No tasks available")}</span>;
  }

  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger size="sm" className={cn("w-80 max-w-full", className)}>
        <SelectValue placeholder={loaded ? t("Select a task") : t("Loading tasks…")} />
      </SelectTrigger>
      <SelectContent>
        {tasks.map((task) => (
          <SelectItem key={task.id} value={task.id}>
            {`#${task.id} · ${task.name?.trim() || task.description?.trim() || t("Untitled task")}`}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
