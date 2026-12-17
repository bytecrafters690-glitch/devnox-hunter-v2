import { BrandMark } from "@/components/brand-mark";
import { APP_CONFIG } from "@/config/app-config";
import { t } from "@/i18n";

const POINTS = [
  "Autonomous assessment campaigns with operator approval gates",
  "Verified findings with evidence, retest and remediation tracking",
  "Self-hosted: your targets, credentials and data stay on your infrastructure",
];

/** Deep-ink brand panel shared by the login and setup screens. */
export function AuthBrandPanel() {
  return (
    <div className="hidden flex-col justify-between bg-sidebar p-10 text-sidebar-foreground lg:flex lg:w-[42%] xl:p-14">
      <div className="flex items-center gap-3">
        <BrandMark className="size-10 ring-1 ring-white/10" />
        <div className="leading-tight">
          <div className="font-semibold text-lg tracking-tight text-sidebar-accent-foreground">
            DEVNOX <span className="text-sidebar-primary">HUNTER</span>
          </div>
          <div className="text-xs text-sidebar-foreground/60">{t("Autonomous Security Console")}</div>
        </div>
      </div>

      <div className="max-w-md space-y-6">
        <h1 className="font-semibold text-3xl leading-tight tracking-tight text-sidebar-accent-foreground">
          {t("Find it. Prove it. Fix it.")}
        </h1>
        <ul className="space-y-3 text-sm leading-relaxed">
          {POINTS.map((point) => (
            <li key={point} className="flex gap-3">
              <span className="mt-[9px] h-px w-4 shrink-0 bg-sidebar-primary" aria-hidden />
              <span>{t(point)}</span>
            </li>
          ))}
        </ul>
      </div>

      <div className="flex items-center justify-between text-xs text-sidebar-foreground/50">
        <span>{APP_CONFIG.copyright}</span>
        <span className="tabular-nums">v{APP_CONFIG.version}</span>
      </div>
    </div>
  );
}

/** Compact brand row shown above the form on small screens. */
export function AuthBrandRow() {
  return (
    <div className="flex items-center gap-3 lg:hidden">
      <BrandMark className="size-10" />
      <div className="leading-tight">
        <div className="font-semibold text-lg tracking-tight">
          DEVNOX <span className="text-primary">HUNTER</span>
        </div>
        <div className="text-xs text-muted-foreground">{t("Autonomous Security Console")}</div>
      </div>
    </div>
  );
}
