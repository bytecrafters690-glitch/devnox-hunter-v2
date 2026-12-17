import { t } from "@/i18n";

export const THEME_MODE_OPTIONS = [
  { label: t("Light"), value: "light" },
  { label: t("Dark"), value: "dark" },
  { label: t("System"), value: "system" },
] as const;

export const THEME_MODE_VALUES = THEME_MODE_OPTIONS.map((o) => o.value);
export type ThemeMode = (typeof THEME_MODE_VALUES)[number];
export type ResolvedThemeMode = "light" | "dark";

// --- generated:themePresets:start ---

export const THEME_PRESET_OPTIONS = [
  {
    label: "DEVNOX",
    value: "default",
    primary: {
      light: "oklch(0.51 0.085 192)",
      dark: "oklch(0.72 0.11 190)",
    },
  },
  {
    label: "DEVNOX Contrast",
    value: "contrast",
    primary: {
      light: "oklch(0.44 0.085 192)",
      dark: "oklch(0.8 0.11 190)",
    },
  },
] as const;

export const THEME_PRESET_VALUES = THEME_PRESET_OPTIONS.map((p) => p.value);

export type ThemePreset = (typeof THEME_PRESET_OPTIONS)[number]["value"];

// --- generated:themePresets:end ---
