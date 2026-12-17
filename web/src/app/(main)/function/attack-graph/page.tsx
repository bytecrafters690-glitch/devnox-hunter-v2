"use client";

import * as React from "react";

import { Share2Icon } from "lucide-react";

import { AttackGraphView } from "@/components/attack-graph-view";
import { TaskPicker } from "@/components/task-picker";
import { t } from "@/i18n";

export default function AttackGraphPage() {
  const [taskId, setTaskId] = React.useState("");

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Share2Icon className="h-5 w-5 text-rose-500" />
          <h1 className="text-xl font-semibold tracking-tight">{t("Attack graph")}</h1>
        </div>
        <TaskPicker value={taskId} onChange={setTaskId} />
      </div>
      <p className="text-muted-foreground -mt-2 text-xs">
        {t(
          "Attack paths derived from the task's recorded assets, findings and verification outcomes. Ranked findings and limitations are shown exactly as the backend reports them.",
        )}
      </p>
      {taskId ? (
        <AttackGraphView taskId={taskId} />
      ) : (
        <p className="text-muted-foreground text-sm">{t("Select a task to build its attack graph.")}</p>
      )}
    </div>
  );
}
