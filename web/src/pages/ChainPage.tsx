import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Route } from "lucide-react";

import { ControlTags, HeuristicChip, RiskBadge } from "@/components/Chips";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { eventHref, fetchChain, type AgentEvent, type ChainRelation, type ChainStep } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { callSummary, isCall } from "@/lib/timeline";
import { cn } from "@/lib/utils";

const RELATION: Record<ChainRelation, { label: string; tone: string }> = {
  prompt: { label: "Prompt", tone: "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300" },
  source: { label: "Source", tone: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300" },
  secret_source: { label: "Secret seen here", tone: "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300" },
  injection: { label: "Possible injection", tone: "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300" },
  context: { label: "Input read", tone: "border-border bg-muted text-muted-foreground" },
  reasoning: { label: "Reasoning", tone: "border-violet-500/40 bg-violet-500/10 text-violet-700 dark:text-violet-300" },
  parent: { label: "Call / launch", tone: "border-border bg-muted text-muted-foreground" },
  target: { label: "This event", tone: "border-primary/50 bg-primary/10 text-primary" },
};

/** One line describing an event. Transcript content is shown as text only. */
function summary(e: AgentEvent): string {
  if (isCall(e.kind)) return `${e.tool_name ?? e.kind}: ${callSummary(e)}`;
  const text = e.kind === "tool_result" ? (e.output?.preview ?? "") : (e.text ?? "");
  const one = text.replace(/\s+/g, " ").trim();
  const label = e.kind === "tool_result" ? `${e.tool_name ?? "Tool"} result` : e.kind.replace(/_/g, " ");
  return `${label}: ${one.length > 400 ? `${one.slice(0, 400)}…` : one}`;
}

/**
 * The causal chain of one event: what the agent had read and reasoned before
 * it, back to the prompt, with flagged outside content highlighted.
 */
export function ChainPage({ id }: { id: string }) {
  const chain = useQuery({ queryKey: ["chain", id], queryFn: () => fetchChain(id) });
  if (chain.isPending) return <Loading label="Tracing back…" />;
  if (chain.isError) return <QueryError error={chain.error} what="Causal chain" />;
  const c = chain.data;
  const injected = c.steps.some((s) => s.relation === "injection");
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div className="mx-auto w-full max-w-3xl space-y-4 px-4 py-6">
        <header className="flex items-start gap-3">
          <Link
            to={eventHref(c.session_id, c.event_id)}
            aria-label="Back to the replay"
            className="mt-0.5 rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <ArrowLeft className="size-4" />
          </Link>
          <div>
            <h1 className="flex items-center gap-2 text-lg font-semibold tracking-tight">
              <Route className="size-5 text-muted-foreground" /> How this happened
            </h1>
            <p className="text-sm text-muted-foreground">{c.note}</p>
          </div>
        </header>
        {injected ? (
          <p role="alert" className="rounded-lg border border-red-500/40 bg-red-500/5 px-3 py-2 text-sm">
            Outside content read before this event looks like it tries to instruct the agent (heuristic). Check
            whether the agent followed it.
          </p>
        ) : null}
        <ol aria-label="Causal chain" className="relative space-y-3 border-l pl-5">
          {c.steps.map((s) => (
            <StepCard key={s.event.id} step={s} sessionId={c.session_id} />
          ))}
        </ol>
      </div>
    </div>
  );
}

function StepCard({ step, sessionId }: { step: ChainStep; sessionId: string }) {
  const r = RELATION[step.relation];
  const e = step.event;
  return (
    <li className="relative">
      <span className="absolute top-3 -left-[25px] size-2.5 rounded-full border bg-background" aria-hidden />
      <div
        className={cn(
          "rounded-lg border p-3",
          step.relation === "target" && "ring-1 ring-primary/40",
          step.relation === "injection" && "border-red-500/50",
        )}
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className={cn("rounded border px-1.5 py-px font-medium", r.tone)}>{r.label}</span>
          <span className="text-muted-foreground">{step.why}</span>
          <span className="ml-auto text-muted-foreground tabular-nums">{formatDateTime(e.ts)}</span>
        </div>
        <p className="mt-2 font-mono text-xs break-words whitespace-pre-wrap">{summary(e)}</p>
        {e.risks?.length ? (
          <ul className="mt-2 space-y-1" aria-label="Findings">
            {e.risks.map((t) => (
              <li key={t.rule_id} className="flex flex-wrap items-center gap-2 text-xs">
                <RiskBadge severity={t.severity} />
                <span className="font-medium">{t.title}</span>
                {t.heuristic ? <HeuristicChip confidence={t.confidence} /> : null}
                <ControlTags controls={t.controls} />
              </li>
            ))}
          </ul>
        ) : null}
        <Link to={eventHref(sessionId, e.id)} className="mt-2 inline-block text-xs text-primary hover:underline">
          Open in replay
        </Link>
      </div>
    </li>
  );
}
