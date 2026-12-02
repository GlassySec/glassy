import { KeyRound, LoaderCircle, SearchX, TriangleExclamationPoint } from "lucide-react";

import { EmptyState } from "@/components/EmptyState";
import { NotFound, SignInRequired } from "@/lib/api";

export function Loading({ label }: { label: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-24 text-sm text-muted-foreground" role="status">
      <LoaderCircle className="size-4 animate-spin" />
      {label}
    </div>
  );
}

/** Error states that say exactly what to do next. */
export function QueryError({ error, what }: { error: unknown; what: string }) {
  if (error instanceof SignInRequired) {
    return (
      <EmptyState icon={<KeyRound />} title="Sign-in link needed">
        Open the sign-in link that <code className="font-mono">glassbox</code> printed in your terminal.
        Each launch prints a new link, so links from an earlier run no longer work.
      </EmptyState>
    );
  }
  if (error instanceof NotFound) {
    return (
      <EmptyState icon={<SearchX />} title={`${what} not found`}>
        It may have been purged, or the link is wrong.
      </EmptyState>
    );
  }
  return (
    <EmptyState icon={<TriangleExclamationPoint />} title={`Couldn't load ${what.toLowerCase()}`}>
      Is <code className="font-mono">glassbox</code> still running? Check the terminal where you
      started it, then reload this page.
    </EmptyState>
  );
}
