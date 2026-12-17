import { t } from "@/i18n";
import { type Tone, toneClasses } from "@/lib/status";
import type { Finding, VerificationStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

// Verification outcome → label/tone, on the same tone tokens StatusBadge uses.
export const VERIFICATION_META: Record<VerificationStatus, { label: string; tone: Tone }> = {
  verified: { label: t("Verified"), tone: "green" },
  unverified: { label: t("Unverified"), tone: "slate" },
  blocked: { label: t("Blocked"), tone: "amber" },
  not_assessed: { label: t("Not assessed"), tone: "red" },
  false_positive: { label: t("False positive"), tone: "neutral" },
};

// VerificationBadge shows the automated verification outcome ("Verified L3" when a
// proof-of-exploitation level is declared). It renders nothing when the finding carries
// no verification status (in-task nodes, payloads from before the column existed).
export function VerificationBadge({ finding }: { finding: Pick<Finding, "verification_status" | "poe_level"> }) {
  const meta = finding.verification_status ? VERIFICATION_META[finding.verification_status] : undefined;
  if (!meta) return null;
  const label =
    finding.verification_status === "verified" && finding.poe_level
      ? `${meta.label} L${finding.poe_level}`
      : meta.label;
  return (
    <span
      className={cn(
        "inline-flex w-fit items-center whitespace-nowrap rounded-md border px-2 py-0.5 font-medium text-xs",
        toneClasses[meta.tone],
      )}
    >
      {label}
    </span>
  );
}
