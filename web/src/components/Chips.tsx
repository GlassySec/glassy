import type { ReactNode } from "react";

import type { Severity } from "@/lib/api";
import { controlLabel } from "@/lib/risk";
import { cn } from "@/lib/utils";

export function Chip({
  children,
  tone = "muted",
  title,
  className,
}: {
  children: ReactNode;
  tone?: "muted" | "ok" | "error" | "accent";
  title?: string;
  className?: string;
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex h-5 shrink-0 items-center gap-1 rounded-full border px-2 text-[11px] leading-none font-medium whitespace-nowrap",
        tone === "muted" && "border-border bg-muted text-muted-foreground",
        tone === "ok" && "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
        tone === "error" && "border-destructive/30 bg-destructive/10 text-destructive",
        tone === "accent" && "border-primary/30 bg-primary/10 text-primary",
        className,
      )}
    >
      {children}
    </span>
  );
}

const RISK_CLASS: Record<Exclude<Severity, "none">, string> = {
  critical: "border-risk-critical/40 bg-risk-critical/15 text-risk-critical",
  high: "border-risk-high/40 bg-risk-high/15 text-risk-high",
  medium: "border-risk-medium/40 bg-risk-medium/15 text-risk-medium",
  low: "border-risk-low/40 bg-risk-low/15 text-risk-low",
  info: "border-risk-info/40 bg-risk-info/15 text-risk-info",
};

/** Risk severity badge. Renders nothing for `none`. */
export function RiskBadge({ severity, count }: { severity: Severity; count?: number }) {
  if (severity === "none") return null;
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center gap-1 rounded-full border px-2 text-[11px] font-semibold uppercase tracking-wide",
        RISK_CLASS[severity],
      )}
    >
      {severity}
      {count != null && count > 1 ? <span className="font-normal opacity-80">×{count}</span> : null}
    </span>
  );
}


/** Control references a finding is evidence for. Wording: "relevant to", never "violation". */
export function ControlTags({ controls }: { controls?: string[] | null }) {
  if (!controls?.length) return null;
  return (
    <span className="inline-flex flex-wrap gap-1" aria-label="Relevant controls">
      {controls.map((c) => (
        <span
          key={c}
          title={`Evidence relevant to ${controlLabel(c)}. glassbox doesn't determine compliance; an auditor does.`}
          className="rounded border px-1 py-px font-mono text-[10px] text-muted-foreground"
        >
          {controlLabel(c)}
        </span>
      ))}
    </span>
  );
}

/** "heuristic" label, with the detector's confidence when there is one. */
export function HeuristicChip({ confidence }: { confidence?: string | null }) {
  return (
    <Chip title="Pattern-based guess; it can misfire.">
      {confidence ? `heuristic · ${confidence} confidence` : "heuristic"}
    </Chip>
  );
}
