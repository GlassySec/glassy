import type { ReactNode } from "react";

/** The one page-title pattern: title, optional one-line description, actions on the right. */
export function PageHeader({
  title,
  description,
  actions,
  children,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  /** Extra content under the title row (filters, meta). */
  children?: ReactNode;
}) {
  return (
    <header className="space-y-3">
      <div className="flex flex-wrap items-start gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1">
          <h1 className="text-page font-semibold tracking-tight">{title}</h1>
          {description ? <p className="mt-1 max-w-2xl text-sm text-muted-foreground">{description}</p> : null}
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
      {children}
    </header>
  );
}

/** Standard page body: scrolls, centered, generous whitespace. */
export function PageBody({ children, width = "default" }: { children: ReactNode; width?: "default" | "narrow" | "wide" }) {
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div
        className={
          "mx-auto w-full space-y-8 px-6 py-8 " +
          (width === "narrow" ? "max-w-3xl" : width === "wide" ? "max-w-7xl" : "max-w-6xl")
        }
      >
        {children}
      </div>
    </div>
  );
}
