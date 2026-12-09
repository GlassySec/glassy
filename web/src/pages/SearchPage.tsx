import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";

import { Chip, RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { Card } from "@/components/ui/Card";
import { TextInput } from "@/components/ui/Field";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import { BadQuery, eventHref, searchEvents, type SnippetSegment } from "@/lib/api";
import { formatDateTime, plural, projectName, relativeTime } from "@/lib/format";
import { replace, usePathname, useSearchParams } from "@/lib/router";

const EXAMPLES = ["id_rsa", ".env", '"rm -rf"', "tool:Bash risk:high", "path:.github kind:edit", "risk:secret-read"];

/** Highlighted snippet. Text only: hits are <mark> elements, never markup from data. */
export function Snippet({ segments }: { segments: SnippetSegment[] }) {
  return (
    <p className="font-mono text-xs leading-relaxed break-words whitespace-pre-wrap text-muted-foreground">
      {segments.map((s, i) =>
        s.hit ? (
          <mark key={i} className="rounded-sm bg-primary/15 px-0.5 font-semibold text-foreground">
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
    <PageBody>
      <PageHeader title="Search" description="Find any prompt, command, file or output across every recorded session.">
        <div className="max-w-3xl space-y-2">
          <TextInput
            label="Search all sessions"
            icon
            inputRef={inputRef}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Search for a file, command or phrase"
          />
          <p className="text-meta text-muted-foreground">
            Use 3 or more characters; every word must match. Quote phrases. Narrow it with{" "}
            <code className="font-mono">tool:</code> <code className="font-mono">kind:</code>{" "}
            <code className="font-mono">path:</code> <code className="font-mono">risk:</code>{" "}
            <code className="font-mono">project:</code> <code className="font-mono">session:</code>{" "}
            <code className="font-mono">after:</code> <code className="font-mono">before:</code>
          </p>
        </div>
      </PageHeader>
      {!urlQuery ? (
        <EmptyState icon={<Search />} title="Search every session">
          <span className="block">Try one of these:</span>
          <span className="mt-3 flex flex-wrap justify-center gap-2">
            {EXAMPLES.map((ex) => (
              <button
                key={ex}
                type="button"
                onClick={() => setText(ex)}
                className="rounded-md bg-card px-2 py-0.5 font-mono text-xs text-foreground shadow-xs ring-1 ring-border outline-none hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/50"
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
          <p className="text-sm text-destructive" role="alert">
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
        <div className="space-y-3">
          <p className="text-meta text-muted-foreground" aria-live="polite">
            {q.data.more ? `Showing the newest ${plural(q.data.hits.length, "match", "matches")}` : plural(q.data.hits.length, "match", "matches")}
          </p>
          <Card>
            <ul className="divide-y divide-border/60" aria-label="Search results">
              {q.data.hits.map((h) => (
                <li key={h.event_id}>
                  <Link
                    to={eventHref(h.session_id, h.event_id)}
                    className="block px-5 py-3.5 outline-none hover:bg-muted/50 focus-visible:bg-muted"
                  >
                    <div className="mb-1 flex flex-wrap items-center gap-2 text-sm">
                      <RiskBadge severity={h.risk_max} />
                      <span className="font-medium">{h.session_title ?? "Untitled session"}</span>
                      <span className="text-meta text-muted-foreground">{projectName(h.project_path)}</span>
                      <Chip>{h.tool_name ?? h.kind}</Chip>
                      <span className="ml-auto text-meta text-muted-foreground tabular-nums" title={formatDateTime(h.ts)}>
                        {relativeTime(h.ts)}
                      </span>
                    </div>
                    <Snippet segments={h.snippet} />
                  </Link>
                </li>
              ))}
            </ul>
          </Card>
          {q.data.more ? (
            <p className="text-meta text-muted-foreground">Add a filter to see older matches.</p>
          ) : null}
        </div>
      )}
    </PageBody>
  );
}
