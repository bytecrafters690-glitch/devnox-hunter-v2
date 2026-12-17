"use client";

import * as React from "react";

import { ListChecksIcon } from "lucide-react";

import { FixPlanView } from "@/components/fix-plan-view";
import { TaskPicker } from "@/components/task-picker";
import { t } from "@/i18n";

export default function FixPlannerPage() {
  const [taskId, setTaskId] = React.useState("");

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <ListChecksIcon className="h-5 w-5 text-indigo-500" />
          <h1 className="text-xl font-semibold tracking-tight">{t("Fix planner")}</h1>
        </div>
        <TaskPicker value={taskId} onChange={setTaskId} />
      </div>
      <p className="text-muted-foreground -mt-2 text-xs">
        {t(
          "Prioritized remediation advice for the findings of one task, including the retest verdicts the backend recorded. A plan does not fix anything by itself.",
        )}
      </p>
      {taskId ? (
        <FixPlanView taskId={taskId} />
      ) : (
        <p className="text-muted-foreground text-sm">{t("Select a task to build its fix plan.")}</p>
      )}
    </div>
  );
}
