import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

/** A soft surface for grouped content. */
export function Card({ className, children, ...rest }: { className?: string; children: ReactNode } & React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cn("rounded-xl bg-card text-card-foreground shadow-xs ring-1 ring-border", className)} {...rest}>
      {children}
    </div>
  );
}

/** A titled section: heading, optional action link, content. */
export function Section({
  title,
  action,
  children,
  className,
}: {
  title: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cn("space-y-3", className)}>
      <div className="flex items-center gap-3">
        <h2 className="text-section font-semibold">{title}</h2>
        {action ? <div className="ml-auto text-sm">{action}</div> : null}
      </div>
      {children}
    </section>
  );
}
