import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { FileText } from "lucide-react";

import { Chip } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { eventHref, fetchFileTouches, fetchFiles } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";

function Touches({ path }: { path: string }) {
  const q = useQuery({ queryKey: ["file-touches", path], queryFn: () => fetchFileTouches(path) });
  if (q.isPending) return <p className="px-4 py-2 text-xs text-muted-foreground">Loading…</p>;
  if (q.isError) return <QueryError error={q.error} what="File history" />;
  return (
    <ul className="border-t bg-muted/30" aria-label={`History of ${path}`}>
      {q.data.map((t) => (
        <li key={`${t.event_id}:${t.op}`}>
          <Link
            to={eventHref(t.session_id, t.event_id)}
            className="flex items-center gap-3 px-8 py-1.5 text-xs hover:bg-muted"
          >
            <Chip tone={t.op === "read" ? "muted" : "accent"}>{t.op}</Chip>
            <span className="truncate">{t.session_title ?? "Untitled session"}</span>
            <span className="ml-auto text-muted-foreground tabular-nums">{formatDateTime(t.ts)}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

/** Which files agents touched most, and when. */
export function FilesPage() {
  const [filter, setFilter] = useState("");
  const [recent, setRecent] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["files", filter, recent], queryFn: () => fetchFiles(filter, recent) });

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-3 border-b px-4 py-3">
        <h1 className="mr-2 text-base font-semibold tracking-tight">Files</h1>
        <input
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter by path…"
          aria-label="Filter files by path"
          className="h-8 w-80 rounded-md border bg-background px-3 font-mono text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        />
        <div className="flex rounded-md border text-xs" role="group" aria-label="Sort">
          {[
            ["Most touched", false],
            ["Most recent", true],
          ].map(([label, value]) => (
            <button
              key={String(label)}
              type="button"
              aria-pressed={recent === value}
              onClick={() => setRecent(value as boolean)}
              className={cn("px-3 py-1.5", recent === value && "bg-accent")}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        {q.isPending ? (
          <Loading label="Loading files…" />
        ) : q.isError ? (
          <QueryError error={q.error} what="Files" />
        ) : q.data.length === 0 ? (
          <EmptyState icon={<FileText />} title={filter ? "No matching files" : "No file activity yet"}>
            {filter ? "Try a shorter part of the path." : "Files appear here once an agent reads or edits them."}
          </EmptyState>
        ) : (
          <ul aria-label="Files">
            {q.data.map((f) => (
              <li key={f.path} className="border-b">
                <button
                  type="button"
                  aria-expanded={open === f.path}
                  onClick={() => setOpen(open === f.path ? null : f.path)}
                  className="grid w-full grid-cols-[minmax(0,1fr)_5rem_5rem_5rem_9rem] items-center gap-3 px-4 py-2 text-left text-sm hover:bg-muted/50"
                >
                  <span className="truncate font-mono text-xs" title={f.path}>
                    {f.path}
                  </span>
                  <span className="text-right text-xs tabular-nums">{f.touches} touches</span>
                  <span className="text-right text-xs text-muted-foreground tabular-nums">{f.edits} edits</span>
                  <span className="text-right text-xs text-muted-foreground tabular-nums">{f.sessions} sessions</span>
                  <span className="text-right text-xs text-muted-foreground tabular-nums">{formatDateTime(f.last_ts)}</span>
                </button>
                {open === f.path ? <Touches path={f.path} /> : null}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
