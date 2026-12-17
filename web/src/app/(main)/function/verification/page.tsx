"use client";

import { ShieldCheckIcon } from "lucide-react";

import { VerificationWorkbench } from "@/components/verification-history-panel";
import { t } from "@/i18n";

export default function VerificationPage() {
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex items-center gap-2">
        <ShieldCheckIcon className="h-5 w-5 text-emerald-500" />
        <h1 className="text-xl font-semibold tracking-tight">{t("Finding verification")}</h1>
      </div>
      <p className="text-muted-foreground -mt-2 text-xs">
        {t(
          "Inspect the automated verification runs recorded for a finding: probe, proof-of-exploitation level, reasoning, limitations and exchange metadata.",
        )}
      </p>
      <VerificationWorkbench />
    </div>
  );
}
