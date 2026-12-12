// Timeline cards for the session replay. All transcript content is rendered as
// text (or through the safe Markdown component), never as HTML.

import { useState, type ReactNode } from "react";
import {
  Bot,
  Brain,
  ChevronDown,
  ChevronRight,
  FilePen,
  FileSearch,
  Globe,
  Info,
  Plug,
  Route,
  ShieldAlert,
  Terminal,
  TriangleExclamationPoint,
  User,
  Wrench,
} from "lucide-react";

import { Chip, ControlTags, HeuristicChip, RiskBadge } from "@/components/Chips";
import { DiffView } from "@/components/DiffView";
import { Markdown } from "@/components/Markdown";
import { chainHref, type AgentEvent, type Decision, type RiskTag } from "@/lib/api";
import { describeDecision, useDecisionsFor, type DecisionTone } from "@/lib/decisions";
import { Link } from "@/components/Link";
import { formatBytes, formatDuration, formatTime, plural, shortModel } from "@/lib/format";
import { riskRing } from "@/lib/risk";
import { callSummary, itemRisks, itemRiskyEvent, itemSeverity, mcpParts, type Item } from "@/lib/timeline";
import { cn } from "@/lib/utils";

function Rail({ icon, tone = "muted" }: { icon: ReactNode; tone?: "muted" | "primary" | "error" }) {
  return (
    <div
      className={cn(
        "mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-full border [&_svg]:size-3.5",
        tone === "muted" && "bg-muted text-muted-foreground",
        tone === "primary" && "border-primary/30 bg-primary/10 text-primary",
        tone === "error" && "border-destructive/30 bg-destructive/10 text-destructive",
      )}
    >
      {icon}
    </div>
  );
}

function Time({ ts }: { ts: number }) {
  return (
    <time className="ml-auto shrink-0 pl-2 text-[11px] text-muted-foreground tabular-nums" dateTime={new Date(ts).toISOString()}>
      {formatTime(ts)}
    </time>
  );
}

function OutputBlock({ event }: { event: AgentEvent }) {
  const out = event.output;
  if (!out || !out.preview) return <p className="text-xs text-muted-foreground italic">No output.</p>;
  return (
    <div className="space-y-1">
      <pre
        className={cn(
          "max-h-80 overflow-auto rounded-md border bg-muted/40 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words",
          event.is_error && "border-destructive/30 bg-destructive/5",
        )}
      >
        {out.preview}
      </pre>
      {out.truncated ? (
        <p className="text-[11px] text-muted-foreground">
          Preview truncated{out.bytes ? ` (${formatBytes(out.bytes)} total)` : ""}
          {out.has_full ? "; the full output is stored locally." : "."}
        </p>
      ) : null}
    </div>
  );
}

function ExitChip({ result }: { result: AgentEvent }) {
  if (result.exit_code == null) {
    return result.is_error ? <Chip tone="error">error</Chip> : null;
  }
  const how =
    result.exit_code_origin === "parsed_from_text"
      ? "Parsed from the tool output text. Claude Code transcripts have no exit-code field, so this is best-effort."
      : result.exit_code_origin === "inferred_success"
        ? "No failure was reported, so success was assumed. Best-effort."
        : "Reported by the source.";
  return (
    <span className="inline-flex items-center gap-1" title={how}>
      <Chip tone={result.exit_code === 0 ? "ok" : "error"}>exit {result.exit_code}</Chip>
      {result.exit_code_origin !== "reported" ? (
        <span className="text-[10px] text-muted-foreground">best-effort</span>
      ) : null}
    </span>
  );
}

function toolIcon(call: AgentEvent) {
  switch (call.kind) {
    case "shell_command":
      return <Terminal />;
    case "file_edit":
      return <FilePen />;
    case "file_read":
      return <FileSearch />;
    case "web_fetch":
      return <Globe />;
    case "mcp_call":
      return <Plug />;
    case "subagent":
      return <Bot />;
    default:
      return <Wrench />;
  }
}

function toolLabel(call: AgentEvent): string {
  const mcp = mcpParts(call.tool_name);
  if (mcp) return `${mcp.server} · ${mcp.tool}`;
  return call.tool_name ?? call.kind;
}

function InputBlock({ call }: { call: AgentEvent }) {
  if (call.input == null) return null;
  const text = typeof call.input === "string" ? call.input : JSON.stringify(call.input, null, 2);
  return (
    <pre className="max-h-64 overflow-auto rounded-md border bg-muted/40 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">
      {text}
      {call.input_truncated ? "\n… (truncated)" : ""}
    </pre>
  );
}

function ToolBody({ call, result }: { call: AgentEvent; result: AgentEvent | null }) {
  const input = (call.input && typeof call.input === "object" ? call.input : {}) as Record<string, unknown>;
  if (call.kind === "shell_command") {
    return (
      <div className="space-y-2">
        {typeof input.description === "string" ? (
          <p className="text-xs text-muted-foreground">{input.description}</p>
        ) : null}
        {result ? <OutputBlock event={result} /> : <PendingNote />}
      </div>
    );
  }
  if (call.kind === "file_edit") {
    const hunks = result?.file?.hunks ?? call.file?.hunks ?? [];
    const created = typeof input.content === "string" && result?.file?.op === "create";
    return (
      <div className="space-y-2">
        {hunks.length ? <DiffView hunks={hunks} /> : null}
        {!hunks.length && created ? (
          <pre className="max-h-64 overflow-auto rounded-md border bg-emerald-500/5 p-3 font-mono text-xs whitespace-pre-wrap">
            {input.content as string}
          </pre>
        ) : null}
        {!hunks.length && !created ? <InputBlock call={call} /> : null}
        {result?.is_error ? <OutputBlock event={result} /> : null}
      </div>
    );
  }
  return (
    <div className="space-y-2">
      {call.kind !== "file_read" ? <InputBlock call={call} /> : null}
      {result ? <OutputBlock event={result} /> : <PendingNote />}
    </div>
  );
}

function PendingNote() {
  return <p className="text-xs text-muted-foreground italic">No result recorded (yet).</p>;
}

function Collapsible({
  header,
  children,
  defaultOpen,
}: {
  header: ReactNode;
  children: ReactNode;
  defaultOpen: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="min-w-0 flex-1">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        className="flex w-full min-w-0 items-center gap-2 rounded-md text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        {open ? (
          <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" />
        ) : (
          <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />
        )}
        {header}
      </button>
      {open ? <div className="mt-2">{children}</div> : null}
    </div>
  );
}

function ToolCard({ call, result }: { call: AgentEvent; result: AgentEvent | null }) {
  const summary = callSummary(call);
  const failed = result?.is_error ?? false;
  return (
    <div className="flex gap-3">
      <Rail icon={toolIcon(call)} tone={failed ? "error" : "muted"} />
      <Collapsible
        defaultOpen={failed || call.kind === "file_edit"}
        header={
          <>
            <span className="shrink-0 text-sm font-medium">{toolLabel(call)}</span>
            <span className="min-w-0 truncate font-mono text-xs text-muted-foreground">{summary}</span>
            <span className="ml-auto flex shrink-0 items-center gap-1.5 pl-2">
              {result ? <ExitChip result={result} /> : null}
              {result?.duration_ms != null ? (
                <span className="text-[11px] text-muted-foreground tabular-nums">
                  {formatDuration(result.duration_ms)}
                </span>
              ) : null}
            </span>
            <Time ts={call.ts} />
          </>
        }
      >
        <ToolBody call={call} result={result} />
        <TraceDetails call={call} result={result} />
      </Collapsible>
    </div>
  );
}

function SubagentCard({
  call,
  result,
  steps,
}: {
  call: AgentEvent;
  result: AgentEvent | null;
  steps: Item[];
}) {
  const input = (call.input && typeof call.input === "object" ? call.input : {}) as Record<string, unknown>;
  const kind = typeof input.subagent_type === "string" ? input.subagent_type : "subagent";
  return (
    <div className="flex gap-3">
      <Rail icon={<Bot />} tone="primary" />
      <Collapsible
        defaultOpen={false}
        header={
          <>
            <span className="shrink-0 text-sm font-medium">Subagent</span>
            <Chip tone="accent">{kind}</Chip>
            <span className="min-w-0 truncate text-xs text-muted-foreground">{callSummary(call)}</span>
            <span className="ml-auto shrink-0 pl-2 text-[11px] text-muted-foreground">
              {plural(steps.length, "step")}
              {result?.duration_ms != null ? ` · ${formatDuration(result.duration_ms)}` : ""}
            </span>
            <Time ts={call.ts} />
          </>
        }
      >
        <div className="space-y-3 border-l-2 border-primary/20 pl-4">
          {steps.map((c, i) => (
            <TimelineItemView key={i} item={c} />
          ))}
          {result?.output?.preview ? (
            <div className="rounded-md border bg-card p-3">
              <p className="mb-1 text-[11px] font-medium text-muted-foreground uppercase">Result</p>
              <Markdown text={result.output.preview} />
            </div>
          ) : null}
        </div>
      </Collapsible>
    </div>
  );
}

function MessageCard({ event }: { event: AgentEvent }) {
  const text = event.text ?? "";
  switch (event.kind) {
    case "user_prompt":
      return (
        <div className="flex gap-3">
          <Rail icon={<User />} tone="primary" />
          <div className="min-w-0 flex-1 rounded-lg border border-primary/20 bg-primary/5 px-3 py-2">
            <div className="mb-1 flex items-center gap-2">
              <span className="text-xs font-semibold text-primary">{event.agent_id ? "Task" : "Prompt"}</span>
              <Time ts={event.ts} />
            </div>
            <p className="text-sm whitespace-pre-wrap break-words">{text}</p>
          </div>
        </div>
      );
    case "assistant_message":
      return (
        <div className="flex gap-3">
          <Rail icon={<Bot />} />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold">Assistant</span>
              {event.model ? <span className="text-[11px] text-muted-foreground">{shortModel(event.model)}</span> : null}
              <Time ts={event.ts} />
            </div>
            <Markdown text={text} />
          </div>
        </div>
      );
    case "thinking":
      return (
        <div className="flex gap-3">
          <Rail icon={<Brain />} />
          <Collapsible
            defaultOpen={false}
            header={
              <>
                <span className="text-xs font-medium text-muted-foreground">Thinking</span>
                <span className="min-w-0 truncate text-xs text-muted-foreground/70 italic">{text}</span>
                <Time ts={event.ts} />
              </>
            }
          >
            <p className="text-sm whitespace-pre-wrap text-muted-foreground italic">{text}</p>
          </Collapsible>
        </div>
      );
    case "error":
      return (
        <div className="flex gap-3">
          <Rail icon={<TriangleExclamationPoint />} tone="error" />
          <div className="min-w-0 flex-1 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold text-destructive">Error</span>
              <Time ts={event.ts} />
            </div>
            <p className="text-sm whitespace-pre-wrap break-words">{text}</p>
          </div>
        </div>
      );
    default:
      return (
        <div className="flex gap-3">
          <Rail icon={<Info />} />
          <div className="flex min-w-0 flex-1 items-start gap-2">
            <p className="min-w-0 text-xs whitespace-pre-wrap break-words text-muted-foreground">{text}</p>
            <Time ts={event.ts} />
          </div>
        </div>
      );
  }
}

export function TimelineItemView({ item, active = false }: { item: Item; active?: boolean }) {
  const severity = itemSeverity(item);
  const decisions = useDecisionsFor(
    ...(item.type === "tool" || item.type === "subagent" ? [item.call.id, item.result?.id] : [item.event.id]),
  );
  let body: ReactNode;
  switch (item.type) {
    case "message":
      body = <MessageCard event={item.event} />;
      break;
    case "tool":
      body = <ToolCard call={item.call} result={item.result} />;
      break;
    case "subagent":
      body = <SubagentCard call={item.call} result={item.result} steps={item.children} />;
      break;
    case "result":
      body = (
        <div className="flex gap-3">
          <Rail icon={<Wrench />} />
          <div className="min-w-0 flex-1">
            <p className="mb-1 text-xs text-muted-foreground">Tool result {item.event.tool_name ?? ""}</p>
            <OutputBlock event={item.event} />
          </div>
        </div>
      );
      break;
  }
  return (
    <div
      data-severity={severity}
      className={cn(
        "rounded-xl px-3 py-2.5 transition-colors",
        riskRing(severity),
        active && "bg-accent/60 ring-1 ring-primary/40",
      )}
    >
      {body}
      <DecisionNotes decisions={decisions} />
      <RiskNotes risks={itemRisks(item)} />
      <TraceBackLink event={itemRiskyEvent(item)} />
    </div>
  );
}

const DECISION_TONE: Record<DecisionTone, string> = {
  block: "border-destructive/30 bg-destructive/5 [&_svg]:text-destructive",
  ask: "border-amber-500/30 bg-amber-500/5 [&_svg]:text-amber-600 dark:[&_svg]:text-amber-400",
  warn: "border-amber-500/30 bg-amber-500/5 [&_svg]:text-amber-600 dark:[&_svg]:text-amber-400",
  info: "border-border bg-muted/40 [&_svg]:text-muted-foreground",
};

/**
 * What helmlock itself did about this action (from its receipts), so a
 * blocked call doesn't look like an ordinary tool error. Messages and
 * guidance are helmlock's own text; rendered as text all the same.
 */
function DecisionNotes({ decisions }: { decisions: Decision[] }) {
  const shown = decisions.flatMap((d) => {
    const v = describeDecision(d);
    return v ? [{ d, v }] : [];
  });
  if (!shown.length) return null;
  return (
    <ul className="mt-2 ml-10 space-y-1.5" aria-label="helmlock decisions">
      {shown.map(({ d, v }) => (
        <li key={d.id} className={cn("space-y-0.5 rounded-md border px-2 py-1.5 text-xs", DECISION_TONE[v.tone])}>
          <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <ShieldAlert className="size-3.5 shrink-0" aria-hidden />
            <span className="font-medium">{v.label}</span>
            {d.rules.map((r) => (
              <code key={r.id} className="font-mono text-[11px] text-muted-foreground">
                {r.id}
              </code>
            ))}
          </p>
          {d.message ? <p className="break-words text-muted-foreground">{d.message}</p> : null}
          {d.guidance ? <p className="break-words text-muted-foreground">Told the agent: {d.guidance}</p> : null}
        </li>
      ))}
    </ul>
  );
}

/** Why an item was flagged: one line per rule, always visible. */
function RiskNotes({ risks }: { risks: RiskTag[] }) {
  if (!risks.length) return null;
  return (
    <ul className="mt-2 ml-10 space-y-1.5" aria-label="Risk findings">
      {risks.map((r) => (
        <li key={r.rule_id} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-xs">
          <RiskBadge severity={r.severity} />
          <span className="font-medium">{r.title}</span>
          {r.heuristic ? <HeuristicChip confidence={r.confidence} /> : null}
          <ControlTags controls={r.controls} />
          <p className="w-full break-words text-muted-foreground">{r.explanation}</p>
        </li>
      ))}
    </ul>
  );
}

/** Event model v2 details: where the action reached, and its trace ids. */
function TraceDetails({ call, result }: { call: AgentEvent; result: AgentEvent | null }) {
  const ctx = call.context ?? result?.context ?? null;
  const sql = call.context?.sql ?? result?.context?.sql ?? null;
  const rows = result?.context?.sql?.rows ?? sql?.rows;
  const parts: string[] = [];
  if (ctx?.domains?.length) parts.push(`domains: ${ctx.domains.join(", ")}`);
  if (sql?.operations?.length || sql?.tables?.length) {
    parts.push(
      `sql: ${[sql.client, sql.operations?.join("/"), sql.tables?.length ? `on ${sql.tables.join(", ")}` : null]
        .filter(Boolean)
        .join(" ")}`,
    );
  }
  if (rows != null) parts.push(plural(rows, "row"));
  if (!parts.length && !call.span_id) return null;
  return (
    <p className="mt-2 font-mono text-[11px] text-muted-foreground" aria-label="Trace details">
      {parts.length ? <span>{parts.join(" · ")}</span> : null}
      {call.span_id ? (
        <span className="block opacity-70" title={`trace ${call.trace_id ?? "?"}`}>
          {call.surface ?? "?"} · span {call.span_id}
          {result?.surface ? ` · result ${result.surface}` : ""}
        </span>
      ) : null}
    </p>
  );
}

/** From a risky event to the chain of events that led to it. */
function TraceBackLink({ event }: { event: AgentEvent | null }) {
  if (!event) return null;
  return (
    <Link
      to={chainHref(event.id)}
      className="mt-1.5 ml-10 inline-flex items-center gap-1 text-xs text-primary underline-offset-2 hover:underline"
    >
      <Route className="size-3.5" />
      Why did this happen? Trace it back
    </Link>
  );
}
