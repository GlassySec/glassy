import { Fragment, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, FileText } from "lucide-react";

import { Chip, RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { Segmented, TextInput } from "@/components/ui/Field";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import { Table, Td, Th } from "@/components/ui/Table";
import { eventHref, fetchFileTouches, fetchFiles, fetchSessions, type FileSummary } from "@/lib/api";
import { formatDateTime, relativeTime, splitProjectPath, tildePath } from "@/lib/format";
import { cn } from "@/lib/utils";

const SORTS = [
  { value: false, label: "Most touched" },
  { value: true, label: "Most recent" },
] as const;

function Touches({ path }: { path: string }) {
  const q = useQuery({ queryKey: ["file-touches", path], queryFn: () => fetchFileTouches(path) });
  if (q.isPending) return <p className="px-2 py-2 text-meta text-muted-foreground">Loading…</p>;
  if (q.isError) return <QueryError error={q.error} what="File history" />;
  return (
    <ul className="divide-y divide-border/60" aria-label={`History of ${path}`}>
      {q.data.map((t) => (
        <li key={`${t.event_id}:${t.op}`}>
          <Link
            to={eventHref(t.session_id, t.event_id)}
            className="flex items-center gap-3 rounded-md px-2 py-2 text-sm outline-none hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            <Chip tone={t.op === "read" ? "muted" : "accent"}>{t.op}</Chip>
            <span className="min-w-0 truncate">{t.session_title ?? "Untitled session"}</span>
            <span className="ml-auto text-meta whitespace-nowrap text-muted-foreground tabular-nums">
              {formatDateTime(t.ts)}
            </span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function FileRow({
  f,
  roots,
  open,
  onToggle,
}: {
  f: FileSummary;
  roots: readonly string[];
  open: boolean;
  onToggle: () => void;
}) {
  const detailId = `file-${f.path}`;
  const { project, rel } = splitProjectPath(f.path, roots);
  return (
    <Fragment>
      <tr className={cn("cursor-pointer hover:bg-muted/40", open && "bg-muted/40")} onClick={onToggle}>
        <Td className="w-full max-w-0">
          <button
            type="button"
            aria-expanded={open}
            aria-controls={open ? detailId : undefined}
            onClick={(e) => {
              e.stopPropagation();
              onToggle();
            }}
            className="flex w-full min-w-0 items-center gap-1.5 rounded text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            <ChevronRight
              className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
              aria-hidden
            />
            {project ? <Chip title={`Project: ${project}`}>{project}</Chip> : null}
            <span className="truncate font-mono text-xs" title={f.path}>
              {project ? rel : tildePath(f.path)}
            </span>
          </button>
        </Td>
        <Td className="w-24">
          <RiskBadge severity={f.risk_max} />
        </Td>
        <Td className="text-right tabular-nums">{f.touches}</Td>
        <Td className="hidden text-right text-muted-foreground tabular-nums sm:table-cell">{f.edits}</Td>
        <Td className="hidden text-right text-muted-foreground tabular-nums md:table-cell">{f.sessions}</Td>
        <Td className="text-right whitespace-nowrap text-muted-foreground tabular-nums">
          <span title={formatDateTime(f.last_ts)}>{relativeTime(f.last_ts)}</span>
        </Td>
      </tr>
      {open ? (
        <tr id={detailId} className="bg-muted/20">
          <td colSpan={6} className="border-b border-border/60 px-4 pt-1 pb-3 pl-10">
            <Touches path={f.path} />
          </td>
        </tr>
      ) : null}
    </Fragment>
  );
}

/** Which files agents touched most, and when. */
export function FilesPage() {
  const [filter, setFilter] = useState("");
  const [recent, setRecent] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["files", filter, recent], queryFn: () => fetchFiles(filter, recent) });
  // Project roots, to show each path relative to its project.
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: fetchSessions, retry: false });
  const roots = useMemo(
    () => [...new Set((sessions.data ?? []).map((s) => s.project_path).filter((p): p is string => !!p))],
    [sessions.data],
  );

  return (
    <PageBody width="wide">
      <PageHeader title="Files" description="Every file your agents read or changed. Open one to see each time it was touched.">
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Filter files">
          <TextInput
            label="Filter files by path"
            icon
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter by path"
            className="w-full sm:w-80"
          />
          <Segmented label="Sort" value={recent} options={SORTS} onChange={setRecent} />
        </div>
      </PageHeader>
      {q.isPending ? (
        <Loading label="Loading files…" />
      ) : q.isError ? (
        <QueryError error={q.error} what="Files" />
      ) : q.data.length === 0 ? (
        <EmptyState icon={<FileText />} title={filter ? "No matching files" : "No file activity yet"}>
          {filter ? "Try a shorter part of the path." : "Files appear here once an agent reads or edits them."}
        </EmptyState>
      ) : (
        <Table label="Files">
          <thead>
            <tr>
              <Th>File</Th>
              <Th>Risk</Th>
              <Th className="text-right">Touches</Th>
              <Th className="hidden text-right sm:table-cell">Edits</Th>
              <Th className="hidden text-right md:table-cell">Sessions</Th>
              <Th className="text-right">Last touched</Th>
            </tr>
          </thead>
          <tbody>
            {q.data.map((f) => (
              <FileRow key={f.path} f={f} roots={roots} open={open === f.path} onToggle={() => setOpen(open === f.path ? null : f.path)} />
            ))}
          </tbody>
        </Table>
      )}
    </PageBody>
  );
}
