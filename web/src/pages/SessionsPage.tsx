import { useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { GitBranch, Radio, Search } from "lucide-react";

import { RiskBadge } from "@/components/Chips";
import { EmptyState } from "@/components/EmptyState";
import { Loading, QueryError } from "@/components/QueryState";
import { Select, TextInput } from "@/components/ui/Field";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import { fetchDirectory, fetchMode, fetchSessions, type Session } from "@/lib/api";
import {
  formatCost,
  formatDateTime,
  formatDuration,
  formatTokens,
  noun,
  plural,
  projectName,
  shortModel,
} from "@/lib/format";
import { useHotkeys } from "@/lib/hotkeys";
import { Link } from "@/components/Link";
import { navigate } from "@/lib/router";
import { cn } from "@/lib/utils";

const ROW_HEIGHT = 60;
// Rows are virtualized, so each is its own grid; tracks must be fixed to line
// up. Session flexes and takes all the room left; the others are sized to their
// content. Columns appear as the screen widens: Actions and Files from `md`,
// Duration from `lg`, Model and Cost from `xl`.
const GRID =
  "grid items-center gap-x-3 grid-cols-[minmax(0,1fr)_6.5rem_6rem] md:grid-cols-[minmax(0,1fr)_6.5rem_3.5rem_2.5rem_6rem] lg:grid-cols-[minmax(0,1fr)_6.5rem_4rem_3.5rem_2.5rem_6rem] xl:grid-cols-[minmax(0,1fr)_6.5rem_4rem_6rem_3.5rem_2.5rem_6rem_3.5rem]";
const MD = "hidden md:block";
const LG = "hidden lg:block";
const XL = "hidden xl:block";

function matches(s: Session, q: string): boolean {
  if (!q) return true;
  const hay = [s.title, s.project_path, s.git_branch, s.id, ...s.models].join(" ").toLowerCase();
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => hay.includes(w));
}

function tokenTitle(s: Session): string {
  const n = s.tokens.input + s.tokens.output + s.tokens.cache_read + s.tokens.cache_creation;
  return `${formatTokens(n)} ${noun(n, "token")}`;
}

/** One line of text that ends in an ellipsis when cut, with the full value on hover. */
function Clip({ text, className }: { text: string; className?: string }) {
  return (
    <span className={cn("block min-w-0 truncate", className)} title={text}>
      {text}
    </span>
  );
}

function SessionRow({ s, active, owner }: { s: Session; active: boolean; owner?: string }) {
  const duration = s.started_at != null && s.ended_at != null ? s.ended_at - s.started_at : null;
  const models = s.models.map(shortModel);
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
        <Clip text={s.title ?? "Untitled session"} className="font-medium" />
        <div className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
          {owner ? <Clip text={owner} className="max-w-[40%] shrink-0 font-medium text-foreground/80" /> : null}
          <span className="block min-w-0 shrink truncate" title={s.project_path ?? undefined}>
            {projectName(s.project_path)}
          </span>
          {s.git_branch ? (
            <span className="flex min-w-0 shrink-[2] items-center gap-0.5" title={`Branch: ${s.git_branch}`}>
              <GitBranch className="size-3 shrink-0" aria-hidden />
              <span className="min-w-0 truncate">{s.git_branch}</span>
            </span>
          ) : null}
        </div>
      </div>
      <Clip text={formatDateTime(s.started_at)} className="text-xs text-muted-foreground tabular-nums" />
      <div className={cn(LG, "truncate text-xs text-muted-foreground tabular-nums")}>{formatDuration(duration)}</div>
      <div className={cn(XL, "min-w-0")} title={models.join(", ")}>
        {models[0] ? (
          <span className="flex min-w-0 items-center gap-1">
            <span className="min-w-0 truncate rounded-full border bg-muted px-2 text-[11px] leading-5 font-medium text-muted-foreground">
              {models[0]}
            </span>
            {models.length > 1 ? <span className="shrink-0 text-meta text-muted-foreground">+{models.length - 1}</span> : null}
          </span>
        ) : null}
      </div>
      <div className={cn(MD, "text-right tabular-nums")} title={plural(s.event_count, "event")}>
        {s.action_count}
      </div>
      <div className={cn(MD, "text-right tabular-nums")}>{s.files_changed}</div>
      <div className="min-w-0">
        <RiskBadge severity={s.risk_max} count={s.risk_max === "none" ? undefined : s.risk_counts?.[s.risk_max]} />
      </div>
      <div className={cn(XL, "text-right text-xs text-muted-foreground tabular-nums")} title={tokenTitle(s)}>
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

  const header = (filters: boolean) => (
    <PageHeader
      title="Sessions"
      description="Every recorded agent session. Open one to replay it step by step."
    >
      {filters ? (
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Filter sessions">
          <TextInput
            label="Filter sessions"
            icon
            inputRef={searchRef}
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setActive(0);
            }}
            placeholder="Filter by title, project, branch or model"
            className="w-full sm:w-80"
          />
          <Select
            label="Project"
            value={project}
            onChange={(e) => {
              setProject(e.target.value);
              setActive(0);
            }}
            className="w-48"
          >
            <option value="">All projects</option>
            {projects.map((p) => (
              <option key={p} value={p}>
                {projectName(p)}
              </option>
            ))}
          </Select>
          {dir.data ? (
            <>
              <Select
                label="Developer"
                value={developer}
                onChange={(e) => {
                  setDeveloper(e.target.value);
                  setActive(0);
                }}
                className="w-48"
              >
                <option value="">All developers</option>
                {dir.data.members.map((m) => (
                  <option key={m.user_id} value={m.user_id}>
                    {m.display_name}
                  </option>
                ))}
              </Select>
              {dir.data.projects.length ? (
                <Select
                  label="Team project"
                  value={repo}
                  onChange={(e) => {
                    setRepo(e.target.value);
                    setActive(0);
                  }}
                  className="w-48"
                >
                  <option value="">All team projects</option>
                  {dir.data.projects.map((p) => (
                    <option key={p.id} value={p.git_repo}>
                      {p.name}
                    </option>
                  ))}
                </Select>
              ) : null}
            </>
          ) : null}
        </div>
      ) : null}
    </PageHeader>
  );

  if (q.isPending || q.isError || !sessions.length) {
    return (
      <PageBody width="wide">
        {header(false)}
        {q.isPending ? (
          <Loading label="Loading sessions…" />
        ) : q.isError ? (
          <QueryError error={q.error} what="Sessions" />
        ) : (
          <EmptyState icon={<Radio />} title="No sessions recorded yet">
            Use a coding agent in any project; helmlock picks new sessions up live. To import from somewhere else,
            run <code className="font-mono">helmlock import --path &lt;dir&gt;</code>.
          </EmptyState>
        )}
      </PageBody>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="mx-auto w-full max-w-7xl px-6 pt-8 pb-6">{header(true)}</div>
      <div className="mx-auto flex min-h-0 w-full max-w-7xl flex-1 flex-col gap-3 px-6 pb-8">
        <p className="flex flex-wrap items-center gap-x-3 text-meta text-muted-foreground" aria-live="polite">
          <span>
            {shown.length === sessions.length
              ? plural(sessions.length, "session")
              : `${shown.length} of ${plural(sessions.length, "session")}`}
          </span>
          <span className="ml-auto max-md:hidden">
            <kbd className="font-sans">j</kbd>/<kbd className="font-sans">k</kbd> to move, <kbd className="font-sans">Enter</kbd> to
            open, <kbd className="font-sans">/</kbd> to filter
          </span>
        </p>
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl bg-card shadow-xs ring-1 ring-border">
          <div className={cn(GRID, "border-b bg-muted/40 px-4 py-2.5 text-meta font-medium text-muted-foreground")}>
            <div>Session</div>
            <div>Started</div>
            <div className={LG}>Duration</div>
            <div className={XL}>Model</div>
            <div className={cn(MD, "text-right")}>Actions</div>
            <div className={cn(MD, "text-right")}>Files</div>
            <div>Risk</div>
            <div className={cn(XL, "text-right")}>Cost</div>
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
      </div>
    </div>
  );
}
