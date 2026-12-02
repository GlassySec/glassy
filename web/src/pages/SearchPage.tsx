import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";

import { Chip, RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { BadQuery, eventHref, searchEvents, type SnippetSegment } from "@/lib/api";
import { formatDateTime, projectName } from "@/lib/format";
import { replace, usePathname, useSearchParams } from "@/lib/router";

const EXAMPLES = ["id_rsa", ".env", '"rm -rf"', "tool:Bash risk:high", "path:.github kind:edit", "risk:secret-read"];

/** Highlighted snippet. Text only: hits are <mark> elements, never markup from data. */
export function Snippet({ segments }: { segments: SnippetSegment[] }) {
  return (
    <p className="font-mono text-xs leading-relaxed break-words whitespace-pre-wrap text-muted-foreground">
      {segments.map((s, i) =>
        s.hit ? (
          <mark key={i} className="rounded-sm bg-primary/25 px-0.5 text-foreground">
            {s.text}
          </mark>
        ) : (
          <span key={i}>{s.text}</span>
        ),
      )}
    </p>
  );
}

export function SearchPage() {
  const params = useSearchParams();
  const pathname = usePathname();
  const urlQuery = params.get("q") ?? "";
  const [text, setText] = useState(urlQuery);
  const inputRef = useRef<HTMLInputElement>(null);

  // Debounce typing into the URL; the URL drives the query.
  useEffect(() => {
    const t = window.setTimeout(() => {
      if (text.trim() !== urlQuery) {
        replace(text.trim() ? `${pathname}?q=${encodeURIComponent(text.trim())}` : pathname);
      }
    }, 300);
    return () => window.clearTimeout(t);
  }, [text, urlQuery, pathname]);
  useEffect(() => inputRef.current?.focus(), []);

  const q = useQuery({
    queryKey: ["search", urlQuery],
    queryFn: () => searchEvents(urlQuery),
    enabled: urlQuery.length > 0,
    retry: false,
  });

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="border-b px-4 py-3">
        <label className="relative block max-w-3xl">
          <span className="sr-only">Search all sessions</span>
          <Search className="pointer-events-none absolute top-2.5 left-3 size-4 text-muted-foreground" />
          <input
            ref={inputRef}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder='Search everything: id_rsa, ".env", tool:Bash risk:high …'
            className="h-9 w-full rounded-md border bg-background pr-3 pl-9 font-mono text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          />
        </label>
        <p className="mt-2 text-[11px] text-muted-foreground">
          Substrings of 3+ characters, all required; quote phrases. Filters: <code>tool:</code> <code>kind:</code>{" "}
          <code>path:</code> <code>risk:</code> <code>project:</code> <code>session:</code> <code>after:</code>{" "}
          <code>before:</code>
        </p>
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        {!urlQuery ? (
          <EmptyState icon={<Search />} title="Search every session">
            <span className="flex flex-wrap justify-center gap-2">
              {EXAMPLES.map((ex) => (
                <button
                  key={ex}
                  type="button"
                  onClick={() => setText(ex)}
                  className="rounded-md border px-2 py-0.5 font-mono text-xs hover:bg-muted"
                >
                  {ex}
                </button>
              ))}
            </span>
          </EmptyState>
        ) : q.isPending ? (
          <Loading label="Searching…" />
        ) : q.isError ? (
          q.error instanceof BadQuery ? (
            <p className="px-4 py-6 text-sm text-destructive" role="alert">
              {q.error.message}
            </p>
          ) : (
            <QueryError error={q.error} what="Search results" />
          )
        ) : q.data.hits.length === 0 ? (
          <EmptyState icon={<Search />} title="No matches">
            Try a shorter substring, or drop a filter.
          </EmptyState>
        ) : (
          <ul className="divide-y" aria-label="Search results">
            {q.data.hits.map((h) => (
              <li key={h.event_id}>
                <Link
                  to={eventHref(h.session_id, h.event_id)}
                  className="block px-4 py-3 outline-none hover:bg-muted/50 focus-visible:bg-muted"
                >
                  <div className="mb-1 flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-medium">{h.session_title ?? "Untitled session"}</span>
                    <span className="text-muted-foreground">{projectName(h.project_path)}</span>
                    <Chip>{h.tool_name ?? h.kind}</Chip>
                    <RiskBadge severity={h.risk_max} />
                    <span className="ml-auto text-muted-foreground tabular-nums">{formatDateTime(h.ts)}</span>
                  </div>
                  <Snippet segments={h.snippet} />
                </Link>
              </li>
            ))}
            {q.data.more ? (
              <li className="px-4 py-3 text-xs text-muted-foreground">
                Showing the newest 200 matches. Add filters to narrow it down.
              </li>
            ) : null}
          </ul>
        )}
      </div>
    </div>
  );
}
