import { useQuery } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";

import { Chip, RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { eventHref, fetchRiskFeed, fetchRiskSummary } from "@/lib/api";
import { formatDateTime, projectName } from "@/lib/format";
import { replace, usePathname, useSearchParams } from "@/lib/router";
import { cn } from "@/lib/utils";

/** Risk feed: rules that fired (left), findings newest first (right). */
export function RisksPage() {
  const rule = useSearchParams().get("rule");
  const pathname = usePathname();
  const summary = useQuery({ queryKey: ["risk-summary"], queryFn: fetchRiskSummary });
  const feed = useQuery({ queryKey: ["risk-feed", rule], queryFn: () => fetchRiskFeed(rule) });

  const select = (id: string | null) => replace(id ? `${pathname}?rule=${encodeURIComponent(id)}` : pathname);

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
      <nav className="w-80 shrink-0 overflow-auto border-r" aria-label="Risk rules">
        <button
          type="button"
          onClick={() => select(null)}
          className={cn("flex w-full items-center px-4 py-2 text-left text-sm hover:bg-muted", !rule && "bg-accent/60")}
        >
          All findings
        </button>
        {summary.data.map((r) => (
          <button
            key={r.rule_id}
            type="button"
            onClick={() => select(r.rule_id)}
            aria-pressed={rule === r.rule_id}
            className={cn(
              "flex w-full flex-col gap-1 border-t px-4 py-2 text-left hover:bg-muted",
              rule === r.rule_id && "bg-accent/60",
            )}
          >
            <span className="flex items-center gap-2">
              <RiskBadge severity={r.severity} />
              <span className="text-xs text-muted-foreground tabular-nums">×{r.count}</span>
              {r.heuristic ? <Chip>heuristic</Chip> : null}
            </span>
            <span className="text-sm font-medium">{r.title}</span>
            <span className="font-mono text-[10px] text-muted-foreground">
              {r.rule_id}
              {r.owasp_id ? ` · OWASP ${r.owasp_id} (unverified)` : ""}
            </span>
          </button>
        ))}
      </nav>
      <div className="min-h-0 flex-1 overflow-auto">
        {feed.isPending ? (
          <Loading label="Loading…" />
        ) : feed.isError ? (
          <QueryError error={feed.error} what="Risk findings" />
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
                </Link>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
