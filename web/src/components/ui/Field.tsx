import type { InputHTMLAttributes, ReactNode, Ref, SelectHTMLAttributes } from "react";
import { ChevronDown, Search } from "lucide-react";

import { cn } from "@/lib/utils";

/** The one control surface shared by inputs and selects: same height, radius, border and focus ring. */
const CONTROL =
  "h-9 rounded-lg bg-card text-sm text-foreground shadow-xs ring-1 ring-border outline-none placeholder:text-muted-foreground hover:ring-foreground/20 focus-visible:ring-2 focus-visible:ring-ring/50";

/** A text input with an accessible label (visually hidden) and an optional search icon. */
export function TextInput({
  label,
  icon = false,
  className,
  inputRef,
  ...rest
}: {
  label: string;
  /** Show a magnifying glass on the left. */
  icon?: boolean;
  className?: string;
  inputRef?: Ref<HTMLInputElement>;
} & Omit<InputHTMLAttributes<HTMLInputElement>, "className">) {
  return (
    <label className={cn("relative block", className)}>
      <span className="sr-only">{label}</span>
      {icon ? (
        <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
      ) : null}
      <input ref={inputRef} className={cn(CONTROL, "w-full pr-3", icon ? "pl-9" : "pl-3")} {...rest} />
    </label>
  );
}

/**
 * A native select styled like the inputs, with a visually hidden label.
 * `adornment` (e.g. an InfoTip) sits inside the box, just before the chevron;
 * it's outside the <label> so it doesn't become part of the select's name.
 */
export function Select({
  label,
  className,
  adornment,
  children,
  ...rest
}: {
  label: string;
  className?: string;
  adornment?: ReactNode;
  children: ReactNode;
} & Omit<SelectHTMLAttributes<HTMLSelectElement>, "className">) {
  return (
    <div className={cn("relative min-w-0", className)}>
      <label className="block">
        <span className="sr-only">{label}</span>
        <select className={cn(CONTROL, "w-full appearance-none truncate pl-3", adornment ? "pr-14" : "pr-8")} {...rest}>
          {children}
        </select>
        <ChevronDown
          className="pointer-events-none absolute top-1/2 right-2.5 size-4 -translate-y-1/2 text-muted-foreground"
          aria-hidden
        />
      </label>
      {adornment ? <div className="absolute top-1/2 right-8 flex -translate-y-1/2">{adornment}</div> : null}
    </div>
  );
}

/** A small segmented control (one choice of a few), e.g. a time window or sort order. */
export function Segmented<T extends string | number | boolean>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: readonly { value: T; label: string }[];
  onChange: (v: T) => void;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="flex rounded-lg bg-muted p-0.5 text-meta">
      {options.map((o) => (
        <button
          key={String(o.value)}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={cn(
            "rounded-md px-2.5 py-1 whitespace-nowrap text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50",
            value === o.value && "bg-background font-medium text-foreground shadow-xs",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}
