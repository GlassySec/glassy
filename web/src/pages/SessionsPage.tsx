import { useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { GitBranch, Radio, Search } from "lucide-react";

import { Chip, RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Loading, QueryError } from "@/components/QueryState";
import { fetchDirectory, fetchMode, fetchSessions, type Session } from "@/lib/api";
import {
  formatCost,
  formatDateTime,
  formatDuration,
  formatTokens,
  projectName,
  shortModel,
} from "@/lib/format";
import { useHotkeys } from "@/lib/hotkeys";
import { Link } from "@/components/Link";
import { navigate } from "@/lib/router";
import { cn } from "@/lib/utils";

const ROW_HEIGHT = 60;
const GRID =
  "grid grid-cols-[minmax(0,2.4fr)_minmax(0,1fr)_5rem_minmax(0,1fr)_4.5rem_4rem_6rem_4.5rem] items-center gap-3";

function matches(s: Session, q: string): boolean {
  if (!q) return true;
  const hay = [s.title, s.project_path, s.git_branch, s.id, ...s.models].join(" ").toLowerCase();
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => hay.includes(w));
}

function SessionRow({ s, active, owner }: { s: Session; active: boolean; owner?: string }) {
  const duration = s.started_at != null && s.ended_at != null ? s.ended_at - s.started_at : null;
  return (
    <Link
      to={`/sessions/${encodeURIComponent(s.id)}`}
      className={cn(
        GRID,
        "h-full border-b px-4 text-sm transition-colors outline-none hover:bg-muted/60 focus-visible:bg-muted",
        active && "bg-accent/60",
      )}
    >
      <div className="min-w-0">
        <div className="truncate font-medium">{s.title ?? "Untitled session"}</div>
        <div className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
          {owner ? <span className="shrink-0 font-medium text-foreground/80">{owner}</span> : null}
          <span className="truncate" title={s.project_path ?? undefined}>
            {projectName(s.project_path)}
          </span>
          {s.git_branch ? (
            <span className="inline-flex min-w-0 items-center gap-0.5 truncate">
              <GitBranch className="size-3 shrink-0" />
              {s.git_branch}
            </span>
          ) : null}
        </div>
      </div>
      <div className="text-xs text-muted-foreground tabular-nums">{formatDateTime(s.started_at)}</div>
      <div className="text-xs text-muted-foreground tabular-nums">{formatDuration(duration)}</div>
      <div className="flex min-w-0 gap-1 overflow-hidden">
        {s.models.slice(0, 2).map((m) => (
          <Chip key={m} className="truncate">
            {shortModel(m)}
          </Chip>
        ))}
      </div>
      <div className="text-right tabular-nums" title={`${s.event_count} events`}>
        {s.action_count}
      </div>
      <div className="text-right tabular-nums">{s.files_changed}</div>
      <div>
        <RiskBadge severity={s.risk_max} count={s.risk_max === "none" ? undefined : s.risk_counts?.[s.risk_max]} />
      </div>
      <div
        className="text-right text-xs text-muted-foreground tabular-nums"
        title={`${formatTokens(s.tokens.input + s.tokens.output + s.tokens.cache_read + s.tokens.cache_creation)} tokens`}
      >
        {formatCost(s.cost_usd)}
      </div>
    </Link>
  );
}

export function SessionsPage() {
  const q = useQuery({ queryKey: ["sessions"], queryFn: fetchSessions });
  const [text, setText] = useState("");
  const [project, setProject] = useState("");
  const [developer, setDeveloper] = useState("");
  const [repo, setRepo] = useState("");
  // Team server: developer and project filters.
  const mode = useQuery({ queryKey: ["app-mode"], queryFn: fetchMode, retry: false, staleTime: Infinity });
  const dir = useQuery({
    queryKey: ["team-directory"],
    queryFn: fetchDirectory,
    enabled: mode.data?.mode === "team",
    retry: false,
  });
  const names = useMemo(
    () => new Map((dir.data?.members ?? []).map((m) => [m.user_id, m.display_name] as const)),
    [dir.data],
  );
  const [active, setActive] = useState(0);
  const scrollRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  const sessions = useMemo(() => q.data ?? [], [q.data]);
  const projects = useMemo(
    () => [...new Set(sessions.map((s) => s.project_path).filter((p): p is string => !!p))].sort(),
    [sessions],
  );
  const shown = useMemo(
    () =>
      sessions.filter(
        (s) =>
          (!project || s.project_path === project) &&
          (!developer || s.user_id === developer) &&
          (!repo || s.git_repo === repo) &&
          matches(s, text),
      ),
    [sessions, project, developer, repo, text],
  );

  // eslint-disable-next-line react-hooks/incompatible-library -- TanStack Virtual returns unmemoizable functions; this build doesn't use the React Compiler.
  const virtualizer = useVirtualizer({
    count: shown.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
    initialRect: { width: 1024, height: 768 },
  });

  const move = (delta: number) => {
    if (!shown.length) return;
    const next = Math.max(0, Math.min(shown.length - 1, active + delta));
    setActive(next);
    virtualizer.scrollToIndex(next, { align: "auto" });
  };
  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    Enter: () => {
      const s = shown[active];
      if (s) navigate(`/sessions/${encodeURIComponent(s.id)}`);
    },
    "/": () => searchRef.current?.focus(),
  });

  if (q.isPending) return <Loading label="Loading sessions…" />;
  if (q.isError) return <QueryError error={q.error} what="Sessions" />;
  if (!sessions.length) {
    return (
      <EmptyState icon={<Radio />} title="No sessions recorded yet">
        Use Claude Code in any project; glassbox picks new sessions up live. To import from somewhere else,
        run <code className="font-mono">glassbox import --path &lt;dir&gt;</code>.
      </EmptyState>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-3 border-b px-4 py-3">
        <h1 className="mr-2 text-base font-semibold tracking-tight">Sessions</h1>
        <label className="relative">
          <span className="sr-only">Filter sessions</span>
          <Search className="pointer-events-none absolute top-2 left-2.5 size-4 text-muted-foreground" />
          <input
            ref={searchRef}
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setActive(0);
            }}
            placeholder="Filter by title, project, branch, model…  ( / )"
            className="h-8 w-80 rounded-md border bg-background pr-3 pl-8 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          />
        </label>
        <label>
          <span className="sr-only">Project</span>
          <select
            value={project}
            onChange={(e) => {
              setProject(e.target.value);
              setActive(0);
            }}
            className="h-8 max-w-64 rounded-md border bg-background px-2 text-sm"
          >
            <option value="">All projects</option>
            {projects.map((p) => (
              <option key={p} value={p}>
                {projectName(p)}
              </option>
            ))}
          </select>
        </label>
        {dir.data ? (
          <>
            <label>
              <span className="sr-only">Developer</span>
              <select
                value={developer}
                onChange={(e) => {
                  setDeveloper(e.target.value);
                  setActive(0);
                }}
                className="h-8 max-w-56 rounded-md border bg-background px-2 text-sm"
              >
                <option value="">All developers</option>
                {dir.data.members.map((m) => (
                  <option key={m.user_id} value={m.user_id}>
                    {m.display_name}
                  </option>
                ))}
              </select>
            </label>
            {dir.data.projects.length ? (
              <label>
                <span className="sr-only">Team project</span>
                <select
                  value={repo}
                  onChange={(e) => {
                    setRepo(e.target.value);
                    setActive(0);
                  }}
                  className="h-8 max-w-56 rounded-md border bg-background px-2 text-sm"
                >
                  <option value="">All team projects</option>
                  {dir.data.projects.map((p) => (
                    <option key={p.id} value={p.git_repo}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </label>
            ) : null}
          </>
        ) : null}
        <span className="ml-auto text-xs text-muted-foreground">
          {shown.length} of {sessions.length} · <kbd>j</kbd>/<kbd>k</kbd> to move, <kbd>Enter</kbd> to open
        </span>
      </div>
      <div
        className={cn(
          GRID,
          "border-b bg-muted/40 px-4 py-2 text-[11px] font-medium tracking-wide text-muted-foreground uppercase",
        )}
      >
        <div>Session</div>
        <div>Started</div>
        <div>Duration</div>
        <div>Model</div>
        <div className="text-right">Actions</div>
        <div className="text-right">Files</div>
        <div>Risk</div>
        <div className="text-right">Cost</div>
      </div>
      {shown.length === 0 ? (
        <EmptyState icon={<Search />} title="No matching sessions">
          Nothing matches this filter. Clear the search box or pick “All projects”.
        </EmptyState>
      ) : (
        <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto" role="list" aria-label="Sessions">
          <div className="relative w-full" style={{ height: virtualizer.getTotalSize() }}>
            {virtualizer.getVirtualItems().map((v) => {
              const s = shown[v.index];
              if (!s) return null;
              return (
                <div
                  key={s.id}
                  role="listitem"
                  className="absolute top-0 left-0 w-full"
                  style={{ height: v.size, transform: `translateY(${v.start}px)` }}
                >
                  <SessionRow s={s} active={v.index === active} owner={s.user_id ? names.get(s.user_id) : undefined} />
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
