import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, ChevronRight, Radio, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";

import { HeuristicChip, RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { Card, Section } from "@/components/ui/Card";
import { Segmented } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/InfoTip";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import {
  eventHref,
  fetchIntegrity,
  fetchOverview,
  fetchSessions,
  fetchVerify,
  type FirstSeen,
  type Overview,
  type RiskItem,
} from "@/lib/api";
import { integrityLabel } from "@/lib/decisions";
import {
  COUNTED_SEVERITIES,
  DEFAULT_OVERVIEW_DAYS,
  agentLabel,
  countedTotal,
  findingSentence,
  findingsHref,
  parseOverviewDays,
  sharedContext,
  statusLine,
  topFindings,
  windowPhrase,
} from "@/lib/findings";
import { formatDateTime, plural, projectName } from "@/lib/format";
import { replace, useSearchParams } from "@/lib/router";
import { cn } from "@/lib/utils";

const WINDOWS = [
  { value: 7, label: "7 days" },
  { value: 30, label: "30 days" },
  { value: 0, label: "All time" },
] as const;

/**
 * The home screen. It answers one question first, "is anything wrong, and
 * where?", and everything links to the exact moment in a session replay.
 */
export function OverviewPage() {
  // The window lives in the URL so going back to the overview keeps it.
  const days = parseOverviewDays(useSearchParams());
  const setDays = (d: number) => replace(d === DEFAULT_OVERVIEW_DAYS ? "/" : `/?days=${d}`);
  const overview = useQuery({ queryKey: ["overview", days], queryFn: () => fetchOverview(days) });

  return (
    <PageBody>
      <PageHeader
        title="Security overview"
        description="What your coding agents did that needs your attention."
        actions={
          <>
            <Segmented<number> label="Time window" value={days} options={WINDOWS} onChange={setDays} />
            <LogBadge />
          </>
        }
      />
      {overview.isPending ? (
        <Loading label="Loading the security overview…" />
      ) : overview.isError ? (
        <QueryError error={overview.error} what="Security overview" />
      ) : overview.data.sessions === 0 ? (
        <EmptyState icon={<Radio />} title="No sessions yet">
          Use a coding agent as usual: helmlock picks its sessions up live. To import history from somewhere else, run{" "}
          <code className="font-mono">helmlock import --path &lt;dir&gt;</code>. To look around with sample data, run{" "}
          <code className="font-mono">helmlock demo</code>.
        </EmptyState>
      ) : (
        <OverviewBody o={overview.data} days={days} />
      )}
    </PageBody>
  );
}

/** Log integrity as a small badge: verified on demand against the hash chain and signatures. */
function LogBadge() {
  const v = useQuery({ queryKey: ["verify"], queryFn: fetchVerify, staleTime: 5 * 60_000 });
  let state: "checking" | "unknown" | "intact" | "tampered";
  let text: string;
  let detail: string;
  if (v.isPending) {
    [state, text, detail] = ["checking", "…", "Verifying the log…"];
  } else if (v.isError) {
    [state, text, detail] = ["unknown", "?", "Couldn't verify the log. Run helmlock verify in a terminal."];
  } else if (v.data.ok) {
    state = "intact";
    text = "Intact";
    detail = `${plural(v.data.records, "record")} verified${
      v.data.uncovered === 1
        ? "; the newest isn't signed yet"
        : v.data.uncovered
          ? `; the ${v.data.uncovered} newest aren't signed yet`
          : ""
    }.`;
  } else {
    [state, text, detail] = ["tampered", "Tampered", v.data.problem ?? "Verification failed."];
  }
  const Icon = state === "intact" ? ShieldCheck : state === "tampered" ? ShieldAlert : ShieldQuestion;
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        role="status"
        aria-label={`Log integrity: ${text}`}
        title={detail}
        className={cn(
          "inline-flex h-7 items-center gap-1.5 rounded-full px-2.5 text-meta font-medium",
          state === "intact" && "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
          state === "tampered" && "bg-destructive/10 text-destructive ring-1 ring-destructive/40",
          (state === "checking" || state === "unknown") && "bg-muted text-muted-foreground",
        )}
      >
        <Icon className="size-3.5" aria-hidden />
        {state === "intact" ? "Log intact" : state === "tampered" ? `Log tampered: ${detail}` : `Log ${text}`}
      </span>
      <InfoTip term="tamper-evident-log" label="What does log integrity mean?" />
    </span>
  );
}

function OverviewBody({ o, days }: { o: Overview; days: number }) {
  // Which agent each session belongs to, for the plain-language sentences.
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: fetchSessions, retry: false });
  const agentOf = useMemo(() => new Map((sessions.data ?? []).map((s) => [s.id, s.agent] as const)), [sessions.data]);
  const status = statusLine(o.by_severity, days);
  const top = topFindings(o);
  const window = days || null;
  // The same total the severity tiles add up to (info is left out), and the
  // "see all" link filters the same way, so both pages show the same number.
  const total = countedTotal(o.by_severity);
  // Agent and project for each top finding; what they all share is said once.
  const rows = top.map((item) => ({ item, agent: agentLabel(agentOf.get(item.session_id)), project: projectName(item.project_path) }));
  const shared = sharedContext(rows);

  return (
    <>
      <Card
        className={cn(
          "flex flex-wrap items-center gap-4 px-5 py-4",
          status.tone === "alert" && "ring-risk-high/40",
        )}
      >
        <span
          className={cn(
            "flex size-10 shrink-0 items-center justify-center rounded-full [&_svg]:size-5",
            status.tone === "alert" ? "bg-risk-high/15 text-risk-high" : "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
          )}
          aria-hidden
        >
          {status.tone === "alert" ? <ShieldAlert /> : <ShieldCheck />}
        </span>
        <p className="min-w-0 flex-1 text-lg font-medium" role="status">
          {status.text}
        </p>
        {status.tone === "alert" ? (
          <Link
            to={findingsHref({ min: "high", days: window })}
            className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3 py-2 text-sm font-medium text-primary-foreground outline-none hover:bg-primary/90 focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            Review findings <ArrowRight className="size-4" aria-hidden />
          </Link>
        ) : null}
      </Card>

      <section aria-label="Findings by severity" className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {COUNTED_SEVERITIES.map((sev) => {
          const n = o.by_severity[sev] ?? 0;
          return (
            <Link
              key={sev}
              to={findingsHref({ severity: sev, days: window })}
              aria-label={`${sev[0]?.toUpperCase()}${sev.slice(1)}: ${n}`}
              className="group rounded-xl bg-card px-4 py-3 shadow-xs ring-1 ring-border outline-none hover:bg-muted/50 focus-visible:ring-2 focus-visible:ring-ring/50"
            >
              <span className="flex items-center gap-2 text-meta font-medium text-muted-foreground capitalize">
                <span className={cn("size-2 rounded-full", DOT[sev])} aria-hidden />
                {sev}
              </span>
              <span className={cn("mt-1 block text-2xl font-semibold tabular-nums", n === 0 && "text-muted-foreground/60")}>
                {n}
              </span>
            </Link>
          );
        })}
      </section>

      <Section
        title="Top findings"
        action={
          <Link
            to={findingsHref({ min: "low", days: window })}
            className="text-muted-foreground hover:text-foreground hover:underline"
          >
            See all {plural(total, "finding")}
          </Link>
        }
      >
        {top.length === 0 ? (
          <Card className="px-5 py-6 text-sm text-muted-foreground">
            Nothing was flagged in {windowPhrase(days)}. helmlock keeps recording; findings appear here as they happen.
          </Card>
        ) : (
          <>
            {shared.agent || shared.project ? (
              <p className="-mt-1 text-meta text-muted-foreground">
                All{shared.agent ? ` by ${shared.agent}` : ""}
                {shared.project ? ` in ${shared.project}` : ""}
              </p>
            ) : null}
            <Card>
              <ul aria-label="Top findings" className="divide-y divide-border/60">
                {rows.map(({ item, agent, project }) => (
                  <TopFinding
                    key={`${item.event_id}:${item.risk.rule_id}`}
                    item={item}
                    agent={shared.agent ? null : agent}
                    project={shared.project ? null : project}
                  />
                ))}
              </ul>
            </Card>
          </>
        )}
      </Section>

      <IntegrityEvents />

      <Footer o={o} days={days} />
    </>
  );
}

/**
 * helmlock's own integrity events (a pause, a removed hook, a policy
 * fallback), newest first; shown only when there are some. Local mode: the
 * team server returns none for now.
 */
function IntegrityEvents() {
  const q = useQuery({ queryKey: ["integrity"], queryFn: () => fetchIntegrity(5), retry: false });
  if (!q.data?.length) return null;
  return (
    <Section title="Integrity events">
      <Card>
        <ul aria-label="Integrity events" className="divide-y divide-border/60">
          {q.data.map((i) => (
            <li key={i.id} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 px-5 py-2.5 text-sm">
              <span className="font-medium">{integrityLabel(i.kind)}</span>
              <span className="min-w-0 flex-1 break-words text-muted-foreground">{i.detail}</span>
              {i.session_id ? (
                <Link to={`/sessions/${encodeURIComponent(i.session_id)}`} className="text-meta hover:underline">
                  Session
                </Link>
              ) : null}
              <span className="text-meta text-muted-foreground tabular-nums">{formatDateTime(i.ts)}</span>
            </li>
          ))}
        </ul>
      </Card>
    </Section>
  );
}

const DOT: Record<(typeof COUNTED_SEVERITIES)[number], string> = {
  critical: "bg-risk-critical",
  high: "bg-risk-high",
  medium: "bg-risk-medium",
  low: "bg-risk-low",
};

function TopFinding({ item, agent, project }: { item: RiskItem; agent: string | null; project: string | null }) {
  return (
    <li>
      <Link
        to={eventHref(item.session_id, item.event_id)}
        title="Open in replay"
        className="group flex items-center gap-4 px-5 py-3.5 outline-none hover:bg-muted/50 focus-visible:bg-muted"
      >
        <span className="w-20 shrink-0">
          <RiskBadge severity={item.risk.severity} />
        </span>
        <span className="block min-w-0 flex-1 text-sm">
          {findingSentence(item, { agent, project })}
          {item.risk.heuristic ? (
            <span className="ml-2 align-middle">
              <HeuristicChip confidence={item.risk.confidence} />
            </span>
          ) : null}
          <span className="block truncate text-meta text-muted-foreground" title={formatDateTime(item.ts)}>
            Session: {item.session_title ?? "Untitled session"}
          </span>
        </span>
        <ChevronRight
          className="size-4 shrink-0 text-muted-foreground/60 transition-transform group-hover:translate-x-0.5 group-hover:text-foreground"
          aria-hidden
        />
      </Link>
    </li>
  );
}

/** Secondary facts, kept small: what's new, and how many sessions had findings. */
function Footer({ o, days }: { o: Overview; days: number }) {
  const rows: (FirstSeen & { label: string })[] = [
    ...o.new_mcp_servers.map((s) => ({ ...s, label: "MCP server" })),
    ...o.new_domains.map((d) => ({ ...d, label: "Domain" })),
  ];
  return (
    <div className="space-y-3 text-sm text-muted-foreground">
      {rows.length ? (
        <details className="group">
          <summary className="cursor-pointer rounded outline-none select-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50">
            First seen in {windowPhrase(days)}: {plural(o.new_mcp_servers.length, "new MCP server")},{" "}
            {plural(o.new_domains.length, "new domain")}
          </summary>
          <Card className="mt-3">
            <ul aria-label="First seen" className="divide-y divide-border/60">
              {rows.slice(0, 12).map((r) => {
                const content = (
                  <>
                    <span className="w-24 shrink-0 text-meta">{r.label}</span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs text-foreground">{r.value}</span>
                    <span className="text-meta tabular-nums">{formatDateTime(r.first_seen)}</span>
                  </>
                );
                return (
                  <li key={`${r.kind}:${r.value}`}>
                    {r.session_id && r.event_id ? (
                      <Link
                        to={eventHref(r.session_id, r.event_id)}
                        className="flex items-center gap-3 px-5 py-2.5 outline-none hover:bg-muted/50 focus-visible:bg-muted"
                      >
                        {content}
                      </Link>
                    ) : (
                      <div className="flex items-center gap-3 px-5 py-2.5">{content}</div>
                    )}
                  </li>
                );
              })}
            </ul>
          </Card>
          <p className="mt-2 flex items-center gap-1.5">
            <Link to="/tools" className="hover:text-foreground hover:underline">
              See every tool and MCP server
            </Link>
            <InfoTip term="mcp-server" label="What is an MCP server?" />
          </p>
        </details>
      ) : null}
      <p>
        {plural(o.sessions_with_findings, "session")} had findings in {windowPhrase(days)} (
        {plural(o.sessions, "session")} recorded in all) ·{" "}
        <Link to="/sessions" className="hover:text-foreground hover:underline">
          All sessions
        </Link>
      </p>
    </div>
  );
}
