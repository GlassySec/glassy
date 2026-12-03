import type { ReactNode } from "react";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Globe,
  KeyRound,
  ListVideo,
  Plug,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Siren,
  TriangleExclamationPoint,
} from "lucide-react";

import { ControlTags, HeuristicChip, RiskBadge } from "@/components/Chips";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import {
  eventHref,
  fetchOverview,
  fetchVerify,
  type FindingGroup,
  type FirstSeen,
  type Overview,
  type RiskItem,
} from "@/lib/api";
import { formatDateTime, projectName } from "@/lib/format";
import { cn } from "@/lib/utils";

const WINDOWS = [
  { days: 7, label: "7 days" },
  { days: 30, label: "30 days" },
  { days: 0, label: "All time" },
];

/**
 * The home screen: what agents did that matters for security, at a glance.
 * Everything links to the exact moment in a session replay.
 */
export function OverviewPage() {
  const [days, setDays] = useState(30);
  const overview = useQuery({ queryKey: ["overview", days], queryFn: () => fetchOverview(days) });

  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div className="mx-auto w-full max-w-6xl space-y-6 px-4 py-6">
        <header className="flex flex-wrap items-end gap-3">
          <div className="min-w-0 flex-1">
            <h1 className="text-xl font-semibold tracking-tight">Security overview</h1>
            <p className="text-sm text-muted-foreground">
              What your coding agents did that matters: risky actions, secrets they read, outside input that tried to
              steer them, new hosts and tools, and whether this record can be trusted.
            </p>
          </div>
          <div role="radiogroup" aria-label="Time window" className="flex gap-1 text-xs">
            {WINDOWS.map((w) => (
              <button
                key={w.days}
                type="button"
                role="radio"
                aria-checked={days === w.days}
                onClick={() => setDays(w.days)}
                className={cn("rounded-md border px-2 py-1 hover:bg-muted", days === w.days && "bg-muted text-foreground")}
              >
                {w.label}
              </button>
            ))}
          </div>
        </header>
        {overview.isPending ? (
          <Loading label="Loading the security overview…" />
        ) : overview.isError ? (
          <QueryError error={overview.error} what="Security overview" />
        ) : (
          <OverviewBody o={overview.data} />
        )}
      </div>
    </div>
  );
}

function OverviewBody({ o }: { o: Overview }) {
  const critical = o.by_severity.critical ?? 0;
  return (
    <>
      <section aria-label="At a glance" className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6">
        <Tile
          icon={<Siren />}
          label="Risky actions"
          value={o.risky.count}
          hint={critical ? `${critical} critical` : "high or critical"}
          tone={o.risky.count ? "bad" : "good"}
          to="/risks?min=high"
        />
        <Tile
          icon={<KeyRound />}
          label="Secrets sent out"
          value={o.secret_exposures.count}
          hint={`${o.secrets.count} secret reads`}
          tone={o.secret_exposures.count ? "bad" : o.secrets.count ? "warn" : "good"}
          to={o.secret_exposures.count ? "/risks?rule=secret-exposure." : "/risks?rule=secret-read."}
        />
        <Tile
          icon={<TriangleExclamationPoint />}
          label="Prompt injection"
          value={o.injection.count}
          hint="heuristic"
          tone={o.injection.count ? "warn" : "good"}
          to="/risks?rule=injection."
        />
        <Tile icon={<Globe />} label="New domains" value={o.new_domains.length} hint="first contact" tone="neutral" />
        <Tile icon={<Plug />} label="New MCP servers" value={o.new_mcp_servers.length} hint="first use" tone="neutral" />
        <LedgerTile records={o.ledger.records} />
      </section>
      <p className="text-xs text-muted-foreground">
        {o.sessions_with_findings} of {o.sessions} sessions had findings in this window ·{" "}
        <Link to="/sessions" className="inline-flex items-center gap-1 underline">
          <ListVideo className="size-3" /> all sessions
        </Link>{" "}
        ·{" "}
        <Link to="/risks" className="underline">
          all findings
        </Link>
      </p>
      <div className="grid gap-6 lg:grid-cols-2">
        <FindingsSection
          title="Risky actions"
          icon={<Siren />}
          group={o.risky}
          empty="No high or critical actions in this window."
          more="/risks?min=high"
        />
        <FindingsSection
          title="Secrets seen, then sent out"
          icon={<KeyRound />}
          group={o.secret_exposures}
          empty="No secret the agents saw was sent anywhere or written to a file."
          more="/risks?rule=secret-exposure."
          note="Tracked by fingerprint; secret values are never stored."
        />
        <FindingsSection
          title="Secrets the agents read"
          icon={<KeyRound />}
          group={o.secrets}
          empty="No secret files or credentials were read."
          more="/risks?rule=secret-read."
        />
        <FindingsSection
          title="Possible prompt injection"
          icon={<TriangleExclamationPoint />}
          group={o.injection}
          empty="No outside content tried to give the agent instructions."
          more="/risks?rule=injection."
          note="Heuristic: pattern-based, it can misfire."
        />
        <FirstSeenSection domains={o.new_domains} servers={o.new_mcp_servers} />
      </div>
    </>
  );
}

const TONE = {
  bad: "border-red-500/40 bg-red-500/5",
  warn: "border-amber-500/40 bg-amber-500/5",
  good: "border-emerald-500/30",
  neutral: "",
};

function Tile({
  icon,
  label,
  value,
  hint,
  tone,
  to,
}: {
  icon: ReactNode;
  label: string;
  value: ReactNode;
  hint: string;
  tone: keyof typeof TONE;
  to?: string;
}) {
  const body = (
    <div className={cn("h-full rounded-lg border p-3", TONE[tone], to && "hover:bg-muted/50")}>
      <div className="flex items-center gap-1.5 text-xs text-muted-foreground [&_svg]:size-3.5">
        {icon}
        {label}
      </div>
      <div className="mt-1 text-2xl font-semibold tabular-nums">{value}</div>
      <div className="text-[11px] text-muted-foreground">{hint}</div>
    </div>
  );
  return to ? (
    <Link to={to} aria-label={`${label}: ${String(value)}`} className="rounded-lg outline-none focus-visible:ring-2 focus-visible:ring-ring/50">
      {body}
    </Link>
  ) : (
    <div aria-label={`${label}: ${String(value)}`}>{body}</div>
  );
}

/** Log integrity: verified on demand against the hash chain and signatures. */
function LedgerTile({ records }: { records: number }) {
  const v = useQuery({ queryKey: ["verify"], queryFn: fetchVerify, staleTime: 5 * 60_000 });
  const [icon, value, hint, tone]: [ReactNode, string, string, keyof typeof TONE] = v.isPending
    ? [<ShieldQuestion key="i" />, "…", "verifying the log", "neutral"]
    : v.isError
      ? [<ShieldQuestion key="i" />, "?", "couldn't verify", "warn"]
      : v.data.ok
        ? [
            <ShieldCheck key="i" />,
            "Intact",
            v.data.uncovered ? `${v.data.uncovered} newest not yet signed` : `${records.toLocaleString()} records`,
            "good",
          ]
        : [<ShieldAlert key="i" />, "Tampered", v.data.problem ?? "verification failed", "bad"];
  return <Tile icon={icon} label="Log integrity" value={value} hint={hint} tone={tone} />;
}

function Section({ title, icon, children, more }: { title: string; icon: ReactNode; children: ReactNode; more?: string }) {
  return (
    <section aria-label={title} className="rounded-lg border">
      <header className="flex items-center gap-2 border-b px-3 py-2 text-sm font-medium [&_svg]:size-4 [&_svg]:text-muted-foreground">
        {icon}
        {title}
        {more ? (
          <Link to={more} className="ml-auto text-xs font-normal text-muted-foreground underline">
            see all
          </Link>
        ) : null}
      </header>
      {children}
    </section>
  );
}

function FindingsSection({
  title,
  icon,
  group,
  empty,
  more,
  note,
}: {
  title: string;
  icon: ReactNode;
  group: FindingGroup;
  empty: string;
  more: string;
  note?: string;
}) {
  return (
    <Section title={`${title} (${group.count})`} icon={icon} more={group.count ? more : undefined}>
      {note && group.count ? <p className="px-3 pt-2 text-[11px] text-muted-foreground">{note}</p> : null}
      {group.latest.length === 0 ? (
        <p className="px-3 py-4 text-sm text-muted-foreground">{empty}</p>
      ) : (
        <ul className="divide-y">
          {group.latest.map((item) => (
            <FindingRow key={`${item.event_id}:${item.risk.rule_id}`} item={item} />
          ))}
        </ul>
      )}
    </Section>
  );
}

function FindingRow({ item }: { item: RiskItem }) {
  return (
    <li>
      <Link
        to={eventHref(item.session_id, item.event_id)}
        className="block px-3 py-2 outline-none hover:bg-muted/50 focus-visible:bg-muted"
      >
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <RiskBadge severity={item.risk.severity} />
          <span className="font-medium">{item.risk.title}</span>
          {item.risk.heuristic ? <HeuristicChip confidence={item.risk.confidence} /> : null}
          <span className="ml-auto text-muted-foreground tabular-nums">{formatDateTime(item.ts)}</span>
        </div>
        <p className="mt-0.5 truncate font-mono text-xs">{item.summary}</p>
        <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
          <span>
            {item.session_title ?? "Untitled session"} · {projectName(item.project_path)}
          </span>
          <ControlTags controls={item.risk.controls} />
        </div>
      </Link>
    </li>
  );
}

function FirstSeenSection({ domains, servers }: { domains: FirstSeen[]; servers: FirstSeen[] }) {
  const rows = [...servers.map((s) => ({ ...s, label: "MCP server" })), ...domains.map((d) => ({ ...d, label: "domain" }))];
  return (
    <Section title={`New domains and MCP servers (${rows.length})`} icon={<Globe />}>
      {rows.length === 0 ? (
        <p className="px-3 py-4 text-sm text-muted-foreground">Nothing new: agents only contacted hosts and tools seen before.</p>
      ) : (
        <ul className="divide-y">
          {rows.slice(0, 12).map((r) => {
            const content = (
              <>
                <span className="w-20 shrink-0 text-[11px] text-muted-foreground">{r.label}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-xs">{r.value}</span>
                <span className="text-[11px] text-muted-foreground tabular-nums">{formatDateTime(r.first_seen)}</span>
              </>
            );
            return (
              <li key={`${r.kind}:${r.value}`}>
                {r.session_id && r.event_id ? (
                  <Link
                    to={eventHref(r.session_id, r.event_id)}
                    className="flex items-center gap-2 px-3 py-2 outline-none hover:bg-muted/50 focus-visible:bg-muted"
                  >
                    {content}
                  </Link>
                ) : (
                  <div className="flex items-center gap-2 px-3 py-2">{content}</div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </Section>
  );
}
