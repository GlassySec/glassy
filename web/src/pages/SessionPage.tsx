import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowLeft, Clock, Coins, Cpu, Download, FolderGit2, GitBranch, Layers, Radio, ShieldAlert } from "lucide-react";

import { Chip, RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { TimelineItemView } from "@/components/EventCards";
import { Loading, QueryError } from "@/components/QueryState";
import {
  fetchAllEvents,
  fetchSession,
  fetchSessionDecisions,
  type Session,
  type SessionDecisions,
  type Surface,
} from "@/lib/api";
import { byEvent, decisionCounts, DecisionsContext, describeDecision, integrityLabel } from "@/lib/decisions";
import {
  formatCost,
  formatDateTime,
  formatDuration,
  formatTokens,
  noun,
  plural,
  projectName,
  shortModel,
} from "@/lib/format";
import { useHotkeys } from "@/lib/hotkeys";
import { Link } from "@/components/Link";
import { buildTimeline, filterBySurface, itemIndexOf, itemKey, itemSeverity, type Item } from "@/lib/timeline";
import { cn } from "@/lib/utils";

function Meta({ icon, children, title }: { icon: ReactNode; children: ReactNode; title?: string }) {
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground [&_svg]:size-3.5" title={title}>
      {icon}
      <span className="truncate">{children}</span>
    </span>
  );
}

function SessionHeader({ s }: { s: Session }) {
  const duration = s.started_at != null && s.ended_at != null ? s.ended_at - s.started_at : null;
  const tokens = s.tokens.input + s.tokens.output + s.tokens.cache_read + s.tokens.cache_creation;
  return (
    <div className="border-b px-4 py-3">
      <div className="flex items-center gap-3">
        <Link
          to="/sessions"
          aria-label="Back to sessions"
          className="rounded-md p-1 text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <ArrowLeft className="size-4" />
        </Link>
        <h1 className="min-w-0 truncate text-base font-semibold tracking-tight">{s.title ?? "Untitled session"}</h1>
        <RiskBadge severity={s.risk_max} />
        <ExportLinks id={s.id} />
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 pl-9">
        <Meta icon={<FolderGit2 />} title={s.project_path ?? undefined}>
          {projectName(s.project_path)}
        </Meta>
        {s.git_branch ? <Meta icon={<GitBranch />}>{s.git_branch}</Meta> : null}
        <Meta icon={<Clock />}>
          {formatDateTime(s.started_at)} · {formatDuration(duration)}
        </Meta>
        <Meta icon={<Layers />}>
          {plural(s.action_count, "action")} · {plural(s.files_changed, "file")} changed · {plural(s.event_count, "event")}
        </Meta>
        <Meta
          icon={<Coins />}
          title={`input ${s.tokens.input}, output ${s.tokens.output}, cache read ${s.tokens.cache_read}, cache write ${s.tokens.cache_creation}`}
        >
          {formatTokens(tokens)} {noun(tokens, "token")} · {formatCost(s.cost_usd)}
        </Meta>
        {s.models.length ? (
          <Meta icon={<Cpu />}>
            <span className="inline-flex gap-1">
              {s.models.map((m) => (
                <Chip key={m}>{shortModel(m)}</Chip>
              ))}
            </span>
          </Meta>
        ) : null}
      </div>
    </div>
  );
}

const RISK_TICK: Record<string, string> = {
  critical: "bg-risk-critical",
  high: "bg-risk-high",
  medium: "bg-risk-medium",
  low: "bg-risk-low",
  info: "bg-risk-info",
};

const TICK_TONE: Record<Item["type"], string> = {
  message: "bg-muted-foreground/30",
  tool: "bg-muted-foreground/50",
  subagent: "bg-primary/60",
  result: "bg-muted-foreground/50",
};

/** A scrubber: one tick per timeline item, risky ones in risk colors. */
function Minimap({ items, active, onJump }: { items: Item[]; active: number; onJump: (i: number) => void }) {
  const n = Math.max(items.length, 1);
  return (
    <div className="relative w-4 shrink-0 border-l bg-muted/30" aria-label="Timeline overview">
      {items.map((item, i) => {
        const sev = itemSeverity(item);
        const risky = sev !== "none";
        if (!risky && items.length > 600 && i % Math.ceil(items.length / 600) !== 0) return null;
        return (
          <button
            key={itemKey(item)}
            type="button"
            tabIndex={-1}
            aria-label={`Jump to item ${i + 1}${risky ? ` (risk ${sev})` : ""}`}
            onClick={() => onJump(i)}
            className={cn(
              "absolute left-0.5 h-[3px] w-3 rounded-sm",
              risky ? cn("h-1", RISK_TICK[sev]) : TICK_TONE[item.type],
              i === active && "bg-primary",
            )}
            style={{ top: `${(i / n) * 100}%` }}
          />
        );
      })}
    </div>
  );
}

function Timeline({ items, focusEvent }: { items: Item[]; focusEvent?: string | null }) {
  const scrollRef = useRef<HTMLDivElement>(null);
  // Deep links (`?event=`) start on the item containing that event.
  const [active, setActive] = useState(() => (focusEvent ? itemIndexOf(items, focusEvent) : -1));
  // eslint-disable-next-line react-hooks/incompatible-library -- TanStack Virtual returns unmemoizable functions; this build doesn't use the React Compiler.
  const virtualizer = useVirtualizer({
    count: items.length,
    // Measurements follow the item, not its position: newest-first lists
    // gain items at the top on every live update.
    getItemKey: (i) => {
      const it = items[i];
      return it ? itemKey(it) : i;
    },
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 72,
    overscan: 8,
    initialRect: { width: 1024, height: 768 },
  });
  const risky = useMemo(
    () => items.flatMap((it, i) => (itemSeverity(it) !== "none" ? [i] : [])),
    [items],
  );
  // Bring a deep-linked item into view once, when the timeline first renders.
  const initial = useRef(active);
  useEffect(() => {
    if (initial.current >= 0) virtualizer.scrollToIndex(initial.current, { align: "center" });
  }, [virtualizer]);

  const go = (i: number) => {
    if (!items.length) return;
    const next = Math.max(0, Math.min(items.length - 1, i));
    setActive(next);
    virtualizer.scrollToIndex(next, { align: "center" });
  };
  useHotkeys({
    j: () => go(active + 1),
    k: () => go(active - 1),
    g: () => go(0),
    G: () => go(items.length - 1),
    n: () => {
      const next = risky.find((i) => i > active);
      if (next !== undefined) go(next);
    },
    N: () => {
      const prev = [...risky].reverse().find((i) => i < active);
      if (prev !== undefined) go(prev);
    },
  });

  return (
    <div className="flex min-h-0 flex-1">
      <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto" aria-label="Session timeline" role="feed">
        <div className="relative mx-auto w-full max-w-4xl" style={{ height: virtualizer.getTotalSize() }}>
          {virtualizer.getVirtualItems().map((v) => {
            const item = items[v.index];
            if (!item) return null;
            return (
              <div
                key={itemKey(item)}
                data-index={v.index}
                ref={virtualizer.measureElement}
                role="article"
                aria-posinset={v.index + 1}
                aria-setsize={items.length}
                className="absolute top-0 left-0 w-full px-4 py-1"
                style={{ transform: `translateY(${v.start}px)` }}
              >
                <TimelineItemView item={item} active={v.index === active} />
              </div>
            );
          })}
        </div>
      </div>
      <Minimap items={items} active={active} onJump={go} />
    </div>
  );
}

/** Timeline order, remembered in the browser. Newest first by default, so a
 * live session shows its latest activity at the top. */
export type TimelineOrder = "newest" | "oldest";
export const ORDER_KEY = "helmlock.timeline-order";

function initialOrder(): TimelineOrder {
  try {
    return window.localStorage.getItem(ORDER_KEY) === "oldest" ? "oldest" : "newest";
  } catch {
    return "newest";
  }
}

export function SessionPage({ id, focusEvent }: { id: string; focusEvent?: string | null }) {
  const session = useQuery({ queryKey: ["session", id], queryFn: () => fetchSession(id) });
  const events = useQuery({ queryKey: ["events", id], queryFn: () => fetchAllEvents(id) });
  // helmlock's own decisions (local mode; the team server returns none).
  const decisions = useQuery({
    queryKey: ["decisions", id],
    queryFn: () => fetchSessionDecisions(id),
    retry: false,
  });
  const decided = useMemo(() => byEvent(decisions.data?.decisions ?? []), [decisions.data]);
  const [surface, setSurface] = useState<Surface | null>(null);
  const [order, setOrder] = useState<TimelineOrder>(initialOrder);
  const all = useMemo(() => buildTimeline(events.data ?? []), [events.data]);
  const items = useMemo(() => {
    const shown = filterBySurface(all, surface);
    return order === "newest" ? [...shown].reverse() : shown;
  }, [all, surface, order]);
  const changeOrder = (o: TimelineOrder) => {
    setOrder(o);
    try {
      window.localStorage.setItem(ORDER_KEY, o);
    } catch {
      // Private mode: the choice lasts for this page only.
    }
  };

  if (session.isPending) return <Loading label="Loading session…" />;
  if (session.isError) return <QueryError error={session.error} what="Session" />;
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <SessionHeader s={session.data} />
      {decisions.data ? <HelmlockPanel data={decisions.data} /> : null}
      <div className="flex flex-wrap items-center gap-3 border-b px-4 py-1.5 text-[11px] text-muted-foreground">
        <SurfaceFilter value={surface} onChange={setSurface} />
        <OrderToggle value={order} onChange={changeOrder} />
        <span>
          <kbd>j</kbd>/<kbd>k</kbd> step · <kbd>n</kbd>/<kbd>N</kbd> next/previous risky · <kbd>g</kbd>/<kbd>G</kbd> top/bottom
        </span>
        <span className="ml-auto">Exit codes are best-effort: Claude Code transcripts don't record them.</span>
      </div>
      {events.isPending ? (
        <Loading label="Loading events…" />
      ) : events.isError ? (
        <QueryError error={events.error} what="Events" />
      ) : all.length === 0 ? (
        <EmptyState icon={<Radio />} title="No events in this session yet">
          If the session is still running, new activity appears here as it happens.
        </EmptyState>
      ) : items.length === 0 ? (
        <EmptyState icon={<Radio />} title="No events on this surface">
          Choose “All” to see every event.
        </EmptyState>
      ) : (
        <DecisionsContext.Provider value={decided}>
          <Timeline key={`${surface ?? "all"}-${order}`} items={items} focusEvent={focusEvent} />
        </DecisionsContext.Provider>
      )}
    </div>
  );
}

/**
 * What helmlock did in this session: its decisions, counted, the ones not
 * linked to an event yet, and integrity events such as a pause. Each linked
 * decision also shows on its event in the timeline.
 */
function HelmlockPanel({ data }: { data: SessionDecisions }) {
  const counted = decisionCounts(data.decisions);
  const unlinked = data.decisions.filter((d) => !d.event_id && describeDecision(d));
  if (!counted && !data.integrity.length) return null;
  return (
    <section aria-label="helmlock in this session" className="space-y-1 border-b px-4 py-2 text-xs">
      {counted ? (
        <p className="flex items-center gap-2">
          <ShieldAlert className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
          <span className="font-medium">helmlock in this session:</span> {counted}
        </p>
      ) : null}
      {data.integrity.map((i) => (
        <p key={i.id} className="text-amber-700 dark:text-amber-400">
          {formatDateTime(i.ts)} · {integrityLabel(i.kind)}: {i.detail}
        </p>
      ))}
      {unlinked.length ? (
        <details>
          <summary className="cursor-pointer text-muted-foreground">
            {plural(unlinked.length, "decision")} not linked to an event yet
          </summary>
          <ul className="mt-1 space-y-0.5">
            {unlinked.map((d) => (
              <li key={d.id}>
                {formatDateTime(d.ts)} · {describeDecision(d)?.label}:{" "}
                <code className="font-mono text-[11px]">{d.summary}</code>
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </section>
  );
}

/** Download a redacted export (generated by the server). */
function ExportLinks({ id }: { id: string }) {
  const base = `/api/v1/sessions/${encodeURIComponent(id)}/export?format=`;
  return (
    <div className="ml-auto flex shrink-0 items-center gap-1 text-xs" aria-label="Export this session">
      <Download className="size-3.5 text-muted-foreground" />
      {[
        ["html", "HTML"],
        ["md", "Markdown"],
        ["json", "JSON"],
      ].map(([fmt, label]) => (
        <a
          key={fmt}
          href={`${base}${fmt}`}
          download
          title={`Download a redacted ${label} export`}
          className="rounded-md border px-2 py-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          {label}
        </a>
      ))}
    </div>
  );
}

const SURFACES: { value: Surface | null; label: string; title: string }[] = [
  { value: null, label: "All", title: "Show every event" },
  { value: "operational", label: "Actions", title: "Operational: tool calls, commands, edits" },
  { value: "cognitive", label: "Reasoning", title: "Cognitive: prompts, replies, thinking" },
  { value: "contextual", label: "Inputs", title: "Contextual: what the agent read (tool results, files, web pages)" },
];

/** Filter the replay by AgentTrace surface. */
function SurfaceFilter({ value, onChange }: { value: Surface | null; onChange: (s: Surface | null) => void }) {
  return (
    <div role="radiogroup" aria-label="Filter by surface" className="flex items-center gap-1">
      {SURFACES.map((s) => (
        <button
          key={s.label}
          type="button"
          role="radio"
          aria-checked={value === s.value}
          title={s.title}
          onClick={() => onChange(s.value)}
          className={cn(
            "rounded-md border px-2 py-0.5 outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50",
            value === s.value && "bg-muted text-foreground",
          )}
        >
          {s.label}
        </button>
      ))}
    </div>
  );
}

function OrderToggle({ value, onChange }: { value: TimelineOrder; onChange: (o: TimelineOrder) => void }) {
  return (
    <div className="flex items-center gap-1" role="group" aria-label="Order">
      {(
        [
          ["newest", "Newest first"],
          ["oldest", "Oldest first"],
        ] as const
      ).map(([o, label]) => (
        <button
          key={o}
          type="button"
          aria-pressed={value === o}
          onClick={() => onChange(o)}
          className={cn(
            "rounded-md border px-2 py-0.5 outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50",
            value === o && "bg-muted text-foreground",
          )}
        >
          {label}
        </button>
      ))}
    </div>
  );
}
