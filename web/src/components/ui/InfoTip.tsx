import { useId, useState, type KeyboardEvent } from "react";
import { Info } from "lucide-react";

import { GLOSSARY, type GlossaryTerm } from "@/lib/glossary";
import { cn } from "@/lib/utils";

/**
 * A small ⓘ that explains a term on hover or keyboard focus (Esc closes).
 * The text comes from our own glossary, never from transcript content.
 */
export function InfoTip({
  term,
  label,
  text,
  className,
}: {
  /** A glossary entry, or pass `text` directly. */
  term?: GlossaryTerm;
  /** What the tip explains, for screen readers: "What is an MCP server?". */
  label: string;
  text?: string;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const body = text ?? (term ? GLOSSARY[term] : "");
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape") setOpen(false);
  };
  return (
    <span className={cn("relative inline-flex align-middle", className)}>
      <button
        type="button"
        aria-label={label}
        aria-describedby={open ? id : undefined}
        onMouseEnter={() => setOpen(true)}
        onMouseLeave={() => setOpen(false)}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={onKey}
        className="rounded-full text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        <Info className="size-3.5" aria-hidden />
      </button>
      {open ? (
        <span
          id={id}
          role="tooltip"
          className="absolute top-full left-1/2 z-50 mt-2 w-64 -translate-x-1/2 rounded-lg bg-popover px-3 py-2 text-left text-xs leading-relaxed font-normal normal-case tracking-normal text-popover-foreground shadow-lg ring-1 ring-border"
        >
          {body}
        </span>
      ) : null}
    </span>
  );
}
