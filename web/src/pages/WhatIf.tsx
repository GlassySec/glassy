import { useState } from "react";
import { useQuery } from "@tanstack/react-query";

import { Link } from "@/components/Link";
import { eventHref, fetchRuleSimulation } from "@/lib/api";

const VERBS: Record<string, string> = { warn: "warned about", guide: "guided", ask: "asked about", block: "blocked" };

/**
 * "If set to block: would have blocked N actions in M sessions." The UI
 * never changes policy (decision D11): it shows the snippet and the
 * command to run in a terminal.
 */
export function WhatIf({ rule }: { rule: string }) {
  const [decision, setDecision] = useState("block");
  const q = useQuery({
    queryKey: ["simulate", rule, decision],
    queryFn: () => fetchRuleSimulation(rule, decision),
  });
  if (q.data === null) return null;
  return (
    <section aria-label="What if" className="space-y-2 border-b bg-muted/30 px-4 py-3 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-1">
          If set to
          <select
            className="rounded border bg-background px-1 py-0.5"
            value={decision}
            onChange={(e) => setDecision(e.target.value)}
          >
            {Object.keys(VERBS).map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>
        </label>
        {q.isPending ? <span className="text-muted-foreground">simulating…</span> : null}
        {q.isError ? <span className="text-destructive">The simulation failed.</span> : null}
        {q.data ? (
          <span>
            would have {VERBS[decision]} <strong>{q.data.actions}</strong> action{q.data.actions === 1 ? "" : "s"} in{" "}
            <strong>{q.data.sessions}</strong> session{q.data.sessions === 1 ? "" : "s"} in the last {q.data.days} days.
          </span>
        ) : null}
      </div>
      {q.data ? (
        <>
          {q.data.examples.length ? (
            <ul className="space-y-0.5">
              {q.data.examples.slice(0, 5).map((e) => (
                <li key={e.event_id} className="truncate font-mono">
                  <Link to={eventHref(e.session_id, e.event_id)} className="hover:underline">
                    {e.summary || e.kind}
                  </Link>
                </li>
              ))}
            </ul>
          ) : null}
          <p className="text-muted-foreground">
            To apply it, run <code className="font-mono">{q.data.command}</code> in your terminal, or add to rules.toml:
          </p>
          <pre className="rounded bg-muted p-2 font-mono">{q.data.snippet}</pre>
          <p className="text-muted-foreground">
            Counts are decisions on what actually happened; after a real block the agent would have done something else.
          </p>
        </>
      ) : null}
    </section>
  );
}
