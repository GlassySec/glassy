import { useQuery } from "@tanstack/react-query";
import { WhatIf } from "@/pages/WhatIf";
import { ShieldCheck } from "lucide-react";

import { Chip, ControlTags, RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { eventHref, fetchControls, fetchRiskFeed, fetchRiskSummary, type ControlCatalog, type RuleSummary } from "@/lib/api";
import { formatDateTime, projectName } from "@/lib/format";
import { controlLabel } from "@/lib/risk";
import { replace, usePathname, useSearchParams } from "@/lib/router";
import { cn } from "@/lib/utils";

type View = "rules" | "controls";

/**
 * Risk feed: rules or controls that fired (left), findings newest first
 * (right). `?rule=` filters by rule id prefix, `?control=` by a control
 * reference ("SOC2:CC8.1") or a whole framework ("SOC2").
 */
export function RisksPage() {
  const params = useSearchParams();
  const rule = params.get("rule");
  const control = params.get("control");
  const min = params.get("min");
  const view: View = params.get("by") === "controls" || control ? "controls" : "rules";
  const pathname = usePathname();
  const summary = useQuery({ queryKey: ["risk-summary"], queryFn: fetchRiskSummary });
  const controls = useQuery({ queryKey: ["controls"], queryFn: fetchControls, enabled: view === "controls" });
  const feed = useQuery({
    queryKey: ["risk-feed", rule, control, min],
    queryFn: () => fetchRiskFeed(rule, control, min),
  });

  const go = (q: Record<string, string | null>) => {
    const s = new URLSearchParams();
    for (const [k, v] of Object.entries(q)) if (v) s.set(k, v);
    const qs = s.toString();
    replace(qs ? `${pathname}?${qs}` : pathname);
  };

  if (summary.isPending) return <Loading label="Loading risk findings…" />;
  if (summary.isError) return <QueryError error={summary.error} what="Risk findings" />;
  if (summary.data.length === 0) {
    return (
      <EmptyState icon={<ShieldCheck />} title="No risky actions recorded">
        Nothing matched a risk rule. Rules and how to add your own are described in the README.
      </EmptyState>
    );
  }
  return (
    <div className="flex min-h-0 flex-1">
      <nav className="w-80 shrink-0 overflow-auto border-r" aria-label="Risk filters">
        <div role="tablist" aria-label="Group findings" className="flex gap-1 border-b p-2 text-xs">
          {(
            [
              ["rules", "By rule"],
              ["controls", "By control"],
            ] as const
          ).map(([v, label]) => (
            <button
              key={v}
              type="button"
              role="tab"
              aria-selected={view === v}
              onClick={() => go({ by: v === "controls" ? "controls" : null })}
              className={cn("rounded-md border px-2 py-0.5 hover:bg-muted", view === v && "bg-muted")}
            >
              {label}
            </button>
          ))}
        </div>
        {view === "rules" ? (
          <RuleList rules={summary.data} selected={rule} onSelect={(id) => go({ rule: id })} />
        ) : controls.isPending ? (
          <Loading label="Loading controls…" />
        ) : controls.isError ? (
          <QueryError error={controls.error} what="Controls" />
        ) : (
          <ControlList catalog={controls.data} selected={control} onSelect={(c) => go({ by: "controls", control: c })} />
        )}
      </nav>
      <div className="min-h-0 flex-1 overflow-auto">
        {view === "rules" && rule ? <WhatIf key={rule} rule={rule} /> : null}
        {view === "controls" && controls.data ? (
          <p className="border-b bg-muted/40 px-4 py-2 text-xs text-muted-foreground" role="note">
            {controls.data.disclaimer}
          </p>
        ) : null}
        {feed.isPending ? (
          <Loading label="Loading…" />
        ) : feed.isError ? (
          <QueryError error={feed.error} what="Risk findings" />
        ) : feed.data.length === 0 ? (
          <EmptyState icon={<ShieldCheck />} title="No findings for this filter">
            Choose “All findings” to see everything.
          </EmptyState>
        ) : (
          <ul className="divide-y" aria-label="Risk findings feed">
            {feed.data.map((item) => (
              <li key={`${item.event_id}:${item.risk.rule_id}`}>
                <Link
                  to={eventHref(item.session_id, item.event_id)}
                  className="block px-4 py-3 outline-none hover:bg-muted/50 focus-visible:bg-muted"
                >
                  <div className="mb-1 flex flex-wrap items-center gap-2 text-xs">
                    <RiskBadge severity={item.risk.severity} />
                    <span className="font-medium">{item.risk.title}</span>
                    <span className="text-muted-foreground">
                      {item.session_title ?? "Untitled session"} · {projectName(item.project_path)}
                    </span>
                    <span className="ml-auto text-muted-foreground tabular-nums">{formatDateTime(item.ts)}</span>
                  </div>
                  <p className="truncate font-mono text-xs">{item.summary}</p>
                  <p className="mt-1 text-xs break-words text-muted-foreground">{item.risk.explanation}</p>
                  <div className="mt-1">
                    <ControlTags controls={item.risk.controls} />
                  </div>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function RuleList({
  rules,
  selected,
  onSelect,
}: {
  rules: RuleSummary[];
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  return (
    <>
      <button
        type="button"
        onClick={() => onSelect(null)}
        className={cn("flex w-full items-center px-4 py-2 text-left text-sm hover:bg-muted", !selected && "bg-accent/60")}
      >
        All findings
      </button>
      {rules.map((r) => (
        <button
          key={r.rule_id}
          type="button"
          onClick={() => onSelect(r.rule_id)}
          aria-pressed={selected === r.rule_id}
          className={cn(
            "flex w-full flex-col gap-1 border-t px-4 py-2 text-left hover:bg-muted",
            selected === r.rule_id && "bg-accent/60",
          )}
        >
          <span className="flex items-center gap-2">
            <RiskBadge severity={r.severity} />
            <span className="text-xs text-muted-foreground tabular-nums">×{r.count}</span>
            {r.heuristic ? <Chip>heuristic</Chip> : null}
          </span>
          <span className="text-sm font-medium">{r.title}</span>
          <span className="font-mono text-[10px] text-muted-foreground">{r.rule_id}</span>
          <ControlTags controls={r.controls} />
        </button>
      ))}
    </>
  );
}

function ControlList({
  catalog,
  selected,
  onSelect,
}: {
  catalog: ControlCatalog;
  selected: string | null;
  onSelect: (control: string | null) => void;
}) {
  return (
    <>
      <button
        type="button"
        onClick={() => onSelect(null)}
        className={cn("flex w-full items-center px-4 py-2 text-left text-sm hover:bg-muted", !selected && "bg-accent/60")}
      >
        All findings
      </button>
      {catalog.frameworks.map((f) => (
        <section key={f.id} aria-label={f.name} className="border-t">
          <button
            type="button"
            onClick={() => onSelect(f.id)}
            aria-pressed={selected === f.id}
            title={`${f.name}. Mappings checked against the official source on ${f.verified}.`}
            className={cn(
              "flex w-full items-baseline justify-between px-4 pt-3 pb-1 text-left text-xs font-semibold tracking-wide text-muted-foreground uppercase hover:bg-muted",
              selected === f.id && "bg-accent/60",
            )}
          >
            {controlLabel(`${f.id}:`)}
            <span className="font-normal normal-case">all</span>
          </button>
          {f.controls.map((c) => (
            <button
              key={c.control}
              type="button"
              disabled={c.findings === 0}
              onClick={() => onSelect(c.control)}
              aria-pressed={selected === c.control}
              className={cn(
                "flex w-full items-baseline gap-2 px-4 py-1.5 text-left text-sm hover:bg-muted disabled:cursor-default disabled:opacity-50 disabled:hover:bg-transparent",
                selected === c.control && "bg-accent/60",
              )}
            >
              <span className="w-12 shrink-0 font-mono text-xs">{c.id}</span>
              <span className="min-w-0 flex-1">{c.title}</span>
              <span className="text-xs text-muted-foreground tabular-nums">{c.findings}</span>
            </button>
          ))}
        </section>
      ))}
      {catalog.custom.length ? (
        <section aria-label="Custom controls" className="border-t">
          <p className="px-4 pt-3 pb-1 text-xs font-semibold tracking-wide text-muted-foreground uppercase">Custom</p>
          {catalog.custom.map((c) => (
            <button
              key={c.control}
              type="button"
              onClick={() => onSelect(c.control)}
              aria-pressed={selected === c.control}
              className={cn("flex w-full items-baseline gap-2 px-4 py-1.5 text-left text-sm hover:bg-muted", selected === c.control && "bg-accent/60")}
            >
              <span className="min-w-0 flex-1 font-mono text-xs">{c.control}</span>
              <span className="text-xs text-muted-foreground tabular-nums">{c.findings}</span>
            </button>
          ))}
        </section>
      ) : null}
    </>
  );
}
