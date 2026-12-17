import { cn } from "@/lib/utils";

/**
 * DEVNOX HUNTER brand mark: a vertical bar and a chevron forming an abstract
 * "D" / prompt glyph on a deep-ink tile. Single signature accent (teal).
 * Keep in sync with public/logo.svg and src/app/icon.svg.
 */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" role="img" aria-label="DEVNOX HUNTER" className={cn("size-8 shrink-0", className)}>
      <rect width="64" height="64" rx="14" fill="#0b1526" />
      <rect x="17" y="15" width="6.5" height="34" rx="1.5" fill="#f4f7fa" />
      <path
        d="M31 15 L47 32 L31 49"
        fill="none"
        stroke="#14b8a6"
        strokeWidth="7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
