import { Fragment, useMemo, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, ChevronRight, GitBranch, ShieldCheck, X } from "lucide-react";

import { ControlTags, HeuristicChip, RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { Select } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/InfoTip";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import { SortTh, Table, Td, Th, type SortDir } from "@/components/ui/Table";
import {
  chainHref,
  eventHref,
  fetchControls,
  fetchRiskFeed,
  fetchRiskSummary,
  fetchSessions,
  type ControlCatalog,
  type RiskItem,
  type RuleSummary,
} from "@/lib/api";
import {
  agentLabel,
  applyFindingFilters,
  findingsHref,
  guidanceFor,
  parseFindingFilters,
  sortFindings,
  type FindingFilters,
  type FindingSort,
} from "@/lib/findings";
import { formatDateTime, plural, projectName, relativeTime } from "@/lib/format";
import { controlLabel } from "@/lib/risk";
import { WhatIf } from "@/pages/WhatIf";
import { replace, useSearchParams } from "@/lib/router";
import { cn } from "@/lib/utils";

/** The feed API returns at most this many findings, newest first. */
const FEED_CAP = 1000;
const PAGE = 100;

const WINDOWS = [1, 7, 30, 90];

/** Filter width: two per row on small screens, all four in one row from `lg` up. */
const FILTER = "w-full sm:w-[calc(50%-0.25rem)] lg:w-auto lg:min-w-0 lg:max-w-64 lg:flex-1";

/**
 * Every finding, as a sortable table. Filters (severity, rule, control,
 * time window) live in the URL so links from the overview land filtered.
 */
export function FindingsPage() {
  const params = useSearchParams();
  const filters = parseFindingFilters(params);
  const [sort, setSort] = useState<{ by: FindingSort; dir: SortDir }>({ by: "severity", dir: "desc" });
  const [shown, setShown] = useState(PAGE);
  const [open, setOpen] = useState<string | null>(null);

  // The server filters by minimum severity, rule and control; an exact
  // severity is a minimum on the server and an exact match here.
  const min = filters.severity ?? filters.min;
  const summary = useQuery({ queryKey: ["risk-summary"], queryFn: fetchRiskSummary });
  const controls = useQuery({ queryKey: ["controls"], queryFn: fetchControls });
  const feed = useQuery({
    queryKey: ["risk-feed", filters.rule, filters.control, min],
    queryFn: () => fetchRiskFeed(filters.rule, filters.control, min),
  });
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: fetchSessions, retry: false });
  const agentOf = useMemo(() => new Map((sessions.data ?? []).map((s) => [s.id, s.agent] as const)), [sessions.data]);

  const rows = useMemo(
    () => (feed.data ? sortFindings(applyFindingFilters(feed.data, filters), sort.by, sort.dir) : []),
    // `filters` is rebuilt every render; its fields are what matter.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [feed.data, filters.severity, filters.days, sort],
  );

  // When every finding shown is from one agent, say so once instead of in a column.
  const agents = new Set(rows.map((r) => agentLabel(agentOf.get(r.session_id))));
  const oneAgent = agents.size === 1 ? [...agents][0] ?? null : null;
  const showAgent = agents.size > 1;

  const set = (next: Partial<FindingFilters>) => {
    const f = { ...filters, ...next };
    setShown(PAGE);
    setOpen(null);
    replace(findingsHref({ severity: f.severity, min: f.min, rule: f.rule, control: f.control, days: f.days }));
  };
  const filtered = Object.values(filters).some((v) => v !== null);
  const clear = () => set({ severity: null, min: null, rule: null, control: null, days: null });
  const toggleSort = (by: FindingSort) =>
    setSort((s) => (s.by === by ? { by, dir: s.dir === "desc" ? "asc" : "desc" } : { by, dir: "desc" }));

  return (
    <PageBody width="wide">
      <PageHeader
        title="Findings"
        description="Actions your agents took that matched a risk rule, most severe first. Open one to see why it matters and what to do."
      >
        <Filters
          filters={filters}
          rules={summary.data ?? []}
          catalog={controls.data ?? null}
          onChange={set}
          onClear={filtered ? clear : null}
        />
        {filters.control && controls.data ? (
          <p className="max-w-3xl text-meta text-muted-foreground" role="note">
            {controls.data.disclaimer}
          </p>
        ) : null}
        {/* The policy simulator (C6): what this rule would have done if it decided. */}
        {filters.rule ? (
          <div className="overflow-hidden rounded-xl bg-card shadow-xs ring-1 ring-border">
            <WhatIf key={filters.rule} rule={filters.rule} />
          </div>
        ) : null}
      </PageHeader>
      {summary.isPending || feed.isPending ? (
        <Loading label="Loading findings…" />
      ) : summary.isError ? (
        <QueryError error={summary.error} what="Findings" />
      ) : feed.isError ? (
        <QueryError error={feed.error} what="Findings" />
      ) : summary.data.length === 0 ? (
        <EmptyState icon={<ShieldCheck />} title="No risky actions recorded">
          Nothing your agents did matched a risk rule. The rules, and how to add your own, are described in the README.
        </EmptyState>
      ) : rows.length === 0 ? (
        <EmptyState
          icon={<ShieldCheck />}
          title="No findings match these filters"
          action={
            filtered ? (
              <button type="button" onClick={clear} className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted">
                Clear filters
              </button>
            ) : null
          }
        >
          Try a wider time window or a lower severity.
        </EmptyState>
      ) : (
        <div className="space-y-3">
          <p className="text-meta text-muted-foreground" aria-live="polite">
            {plural(rows.length, "finding")}
            {oneAgent ? `, all by ${oneAgent}` : ""}
            {feed.data.length >= FEED_CAP ? ` (from the newest ${FEED_CAP}; narrow the filters to see older ones)` : ""}
          </p>
          <Table label="Findings">
            <thead>
              <tr>
                <SortTh dir={sort.by === "severity" ? sort.dir : null} onSort={() => toggleSort("severity")} className="w-28">
                  Severity
                </SortTh>
                <Th>Finding</Th>
                {showAgent ? <Th className="hidden w-32 md:table-cell">Agent</Th> : null}
                <Th className="hidden lg:table-cell">Session</Th>
                <SortTh dir={sort.by === "time" ? sort.dir : null} onSort={() => toggleSort("time")} className="w-36">
                  Time
                </SortTh>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, shown).map((item) => {
                const key = `${item.event_id}:${item.risk.rule_id}`;
                return (
                  <FindingRow
                    key={key}
                    id={key}
                    item={item}
                    agent={agentLabel(agentOf.get(item.session_id))}
                    showAgent={showAgent}
                    open={open === key}
                    onToggle={() => setOpen((o) => (o === key ? null : key))}
                  />
                );
              })}
            </tbody>
          </Table>
          {rows.length > shown ? (
            <button
              type="button"
              onClick={() => setShown((n) => n + PAGE)}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              Show {Math.min(PAGE, rows.length - shown)} more
            </button>
          ) : null}
        </div>
      )}
    </PageBody>
  );
}

function Filters({
  filters,
  rules,
  catalog,
  onChange,
  onClear,
}: {
  filters: FindingFilters;
  rules: RuleSummary[];
  catalog: ControlCatalog | null;
  onChange: (f: Partial<FindingFilters>) => void;
  onClear: (() => void) | null;
}) {
  const sevValue = filters.severity ?? (filters.min ? `min:${filters.min}` : "");
  const minOptions = ["high", "medium", "low"];
  if (filters.min && !minOptions.includes(filters.min)) minOptions.push(filters.min);
  const ruleKnown = !filters.rule || rules.some((r) => r.rule_id === filters.rule);
  const controlKnown =
    !filters.control ||
    !catalog ||
    catalog.frameworks.some((f) => f.id === filters.control || f.controls.some((c) => c.control === filters.control)) ||
    catalog.custom.some((c) => c.control === filters.control);
  const windows = filters.days && !WINDOWS.includes(filters.days) ? [...WINDOWS, filters.days].sort((a, b) => a - b) : WINDOWS;

  return (
    <div className="flex flex-wrap items-center gap-2 lg:flex-nowrap" role="group" aria-label="Filter findings">
      <Select
        label="Severity"
        value={sevValue}
        onChange={(e) => {
          const v = e.target.value;
          if (v.startsWith("min:")) onChange({ severity: null, min: v.slice(4) as FindingFilters["min"] });
          else onChange({ severity: (v || null) as FindingFilters["severity"], min: null });
        }}
        className={FILTER}
      >
        <option value="">Any severity</option>
        {minOptions.map((m) => (
          <option key={m} value={`min:${m}`}>
            {m[0]!.toUpperCase() + m.slice(1)} and above
          </option>
        ))}
        {(["critical", "high", "medium", "low", "info"] as const).map((s) => (
          <option key={s} value={s}>
            {s === "info" ? "Info only" : `${s[0]!.toUpperCase() + s.slice(1)} only`}
          </option>
        ))}
      </Select>
      <Select label="Rule" value={filters.rule ?? ""} onChange={(e) => onChange({ rule: e.target.value || null })} className={FILTER}>
        <option value="">Any rule</option>
        {ruleKnown ? null : <option value={filters.rule!}>Rules starting with {filters.rule}</option>}
        {rules.map((r) => (
          <option key={r.rule_id} value={r.rule_id}>
            {r.title} ({r.count})
          </option>
        ))}
      </Select>
      <Select
        label="Control"
        value={filters.control ?? ""}
        onChange={(e) => onChange({ control: e.target.value || null })}
        className={FILTER}
        adornment={<InfoTip term="control-tag" label="What are controls?" />}
      >
          <option value="">Any control</option>
          {controlKnown ? null : <option value={filters.control!}>{controlLabel(filters.control!)}</option>}
          {catalog?.frameworks.map((f) => (
            <optgroup key={f.id} label={f.name}>
              <option value={f.id}>All {f.name} controls</option>
              {f.controls.map((c) => (
                <option key={c.control} value={c.control} disabled={c.findings === 0}>
                  {c.id} {c.title} ({c.findings})
                </option>
              ))}
            </optgroup>
          ))}
          {catalog?.custom.length ? (
            <optgroup label="Custom">
              {catalog.custom.map((c) => (
                <option key={c.control} value={c.control}>
                  {c.control} ({c.findings})
                </option>
              ))}
            </optgroup>
          ) : null}
      </Select>
      <Select
        label="Time window"
        value={filters.days ?? ""}
        onChange={(e) => onChange({ days: e.target.value ? Number(e.target.value) : null })}
        className={FILTER}
      >
        <option value="">All time</option>
        {windows.map((d) => (
          <option key={d} value={d}>
            {d === 1 ? "Last 24 hours" : `Last ${d} days`}
          </option>
        ))}
      </Select>
      {onClear ? (
        <button
          type="button"
          onClick={onClear}
          className="inline-flex h-9 shrink-0 items-center gap-1 rounded-lg px-3 text-sm text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <X className="size-3.5" aria-hidden /> Clear
        </button>
      ) : null}
    </div>
  );
}

function FindingRow({
  id,
  item,
  agent,
  showAgent,
  open,
  onToggle,
}: {
  id: string;
  item: RiskItem;
  agent: string | null;
  /** False when every row has the same agent (the column is hidden). */
  showAgent: boolean;
  open: boolean;
  onToggle: () => void;
}) {
  const detailId = `finding-${id}`;
  return (
    <Fragment>
      <tr className={cn("cursor-pointer hover:bg-muted/40", open && "bg-muted/40")} onClick={onToggle}>
        <Td>
          <RiskBadge severity={item.risk.severity} />
        </Td>
        <Td className="max-w-0 w-full">
          <button
            type="button"
            aria-expanded={open}
            aria-controls={open ? detailId : undefined}
            onClick={(e) => {
              e.stopPropagation();
              onToggle();
            }}
            className="flex w-full min-w-0 items-start gap-1.5 rounded text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            <ChevronRight
              className={cn("mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
              aria-hidden
            />
            <span className="min-w-0">
              <span className="font-medium">{item.risk.title}</span>
              <span className="block truncate font-mono text-meta text-muted-foreground">{item.summary}</span>
            </span>
          </button>
        </Td>
        {showAgent ? (
          <Td className="hidden max-w-32 truncate whitespace-nowrap text-muted-foreground md:table-cell">{agent ?? "—"}</Td>
        ) : null}
        <Td className="hidden max-w-72 lg:table-cell">
          <span className="block truncate">{item.session_title ?? "Untitled session"}</span>
          <span className="block truncate text-meta text-muted-foreground">{projectName(item.project_path)}</span>
        </Td>
        <Td className="whitespace-nowrap text-muted-foreground tabular-nums">
          <span title={formatDateTime(item.ts)}>{relativeTime(item.ts)}</span>
        </Td>
      </tr>
      {open ? (
        <tr id={detailId} className="bg-muted/20">
          <td colSpan={showAgent ? 5 : 4} className="border-b border-border/60 px-4 pt-2 pb-5">
            <FindingDetail item={item} agent={agent} />
          </td>
        </tr>
      ) : null}
    </Fragment>
  );
}

function DetailBlock({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-1">
      <h3 className="text-meta font-semibold tracking-wide text-muted-foreground uppercase">{title}</h3>
      <div className="text-sm leading-relaxed">{children}</div>
    </section>
  );
}

function FindingDetail({ item, agent }: { item: RiskItem; agent: string | null }) {
  const where = [agent, projectName(item.project_path), formatDateTime(item.ts)].filter(Boolean).join(" · ");
  return (
    <div className="grid gap-5 pl-6 md:grid-cols-3">
      <DetailBlock title="What happened">
        <p>{item.risk.title}.</p>
        <p className="mt-1 font-mono text-meta break-all text-muted-foreground">{item.summary}</p>
        <p className="mt-1 text-meta text-muted-foreground">
          {item.session_title ?? "Untitled session"} · {where}
        </p>
      </DetailBlock>
      <DetailBlock title="Why it matters">
        <p className="break-words">{item.risk.explanation}</p>
        {item.risk.heuristic ? (
          <p className="mt-2 inline-flex items-center gap-1">
            <HeuristicChip confidence={item.risk.confidence} />
            <InfoTip term="heuristic" label="What does heuristic mean?" />
          </p>
        ) : null}
      </DetailBlock>
      <DetailBlock title="What to do">
        <p>{guidanceFor(item.risk.rule_id)}</p>
      </DetailBlock>
      <div className="flex flex-wrap items-center gap-2 md:col-span-3">
        <Link
          to={eventHref(item.session_id, item.event_id)}
          className="inline-flex items-center gap-1 rounded-lg px-3 py-1.5 text-sm font-medium ring-1 ring-border outline-none hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          Open in replay <ArrowRight className="size-3.5" aria-hidden />
        </Link>
        <Link
          to={chainHref(item.event_id)}
          className="inline-flex items-center gap-1 rounded-lg px-3 py-1.5 text-sm ring-1 ring-border outline-none hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <GitBranch className="size-3.5" aria-hidden /> Trace the cause
        </Link>
        <InfoTip term="causal-chain" label="What is the causal chain?" />
        <span className="ml-auto inline-flex items-center gap-2">
          <ControlTags controls={item.risk.controls} />
          <span className="font-mono text-[10px] text-muted-foreground">{item.risk.rule_id}</span>
        </span>
      </div>
    </div>
  );
}
