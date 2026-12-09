import { useState } from "react";
import { CircleUserRound, Search } from "lucide-react";

import { Link } from "@/components/Link";
import { Logo } from "@/components/Logo";
import { ThemeToggle } from "@/components/ThemeToggle";
import { selectTeamOrg, teamSignOut, type TeamMe } from "@/lib/api";
import { modKey } from "@/lib/hotkeys";
import { navGroups } from "@/lib/nav";
import type { LiveState } from "@/lib/live";
import type { Theme } from "@/lib/theme";
import { cn } from "@/lib/utils";

function LiveIndicator({ state }: { state: LiveState }) {
  const label = state === "live" ? "Live" : state === "connecting" ? "Connecting…" : "Offline";
  const help =
    state === "live"
      ? "New agent activity appears automatically."
      : "Not receiving live updates. Is glassbox still running? Reload to retry.";
  return (
    <span className="flex items-center gap-2 px-2 text-meta text-muted-foreground" title={help} aria-live="polite">
      <span
        aria-hidden
        className={cn(
          "size-2 shrink-0 rounded-full",
          state === "live" && "animate-pulse bg-emerald-500",
          state === "connecting" && "bg-amber-400",
          state === "offline" && "bg-muted-foreground/50",
        )}
      />
      <span className="max-lg:sr-only">{label}</span>
    </span>
  );
}

/** Team server: the organization switcher, who's signed in, sign out. */
function TeamMenu({ team }: { team: TeamMe }) {
  async function switchOrg(org: string) {
    if (await selectTeamOrg(org)) window.location.assign("/");
  }
  return (
    <div className="space-y-2 text-meta text-muted-foreground">
      {team.orgs.length > 1 ? (
        <select
          aria-label="Organization"
          value={team.org ?? ""}
          onChange={(e) => void switchOrg(e.target.value)}
          className="w-full rounded-md border bg-background px-2 py-1 text-foreground"
        >
          {team.orgs.map((o) => (
            <option key={o.org_id} value={o.org_id}>
              {o.org_name}
            </option>
          ))}
        </select>
      ) : (
        <p className="truncate font-medium text-foreground">{team.orgs.find((o) => o.org_id === team.org)?.org_name}</p>
      )}
      <p className="truncate" title="Signed in">
        {team.user.email}
      </p>
      <button
        type="button"
        className="w-full rounded-md border px-2 py-1 text-left hover:bg-muted"
        onClick={() => void teamSignOut().then(() => window.location.assign("/"))}
      >
        Sign out
      </button>
    </div>
  );
}

/**
 * The app's left sidebar. Full width with labels on large screens, an icon
 * rail below that (labels stay as accessible names and tooltips).
 */
export function AppSidebar({
  path,
  team,
  live,
  theme,
  onTheme,
  onPalette,
  waiting = 0,
}: {
  path: string;
  team: TeamMe | null;
  live: LiveState;
  theme: Theme;
  onTheme: (t: Theme) => void;
  onPalette: () => void;
  /** Approval requests waiting for an answer, badged on Approvals. */
  waiting?: number;
}) {
  const [account, setAccount] = useState(false);
  return (
    <aside className="flex w-16 shrink-0 flex-col border-r border-sidebar-border bg-sidebar lg:w-60">
      <Link
        to="/"
        aria-label="glassbox home"
        className="flex h-16 items-center gap-2.5 px-5 outline-none focus-visible:ring-2 focus-visible:ring-ring/50 max-lg:justify-center max-lg:px-0"
      >
        <Logo className="size-7 shrink-0" />
        <span className="font-semibold tracking-tight max-lg:sr-only">glassbox</span>
      </Link>
      <nav aria-label="Main" className="min-h-0 flex-1 space-y-6 overflow-y-auto px-3 py-2">
        {navGroups(team).map((g, i) => (
          <div key={g.title ?? i} className="space-y-1">
            {g.title ? (
              <p className="px-2 pb-1 text-[11px] font-semibold tracking-wider text-muted-foreground/80 uppercase max-lg:sr-only">
                {g.title}
              </p>
            ) : null}
            {g.items.map((n) => {
              const current = n.match(path);
              const badge = n.to === "/approvals" && waiting > 0 ? waiting : 0;
              return (
                <Link
                  key={n.to}
                  to={n.to}
                  title={badge ? `${n.label} (${badge} waiting)` : n.label}
                  aria-label={badge ? `${n.label} (${badge} waiting)` : undefined}
                  aria-current={current ? "page" : undefined}
                  className={cn(
                    "relative flex items-center gap-3 rounded-lg px-2 py-2 text-sm text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 max-lg:justify-center [&_svg]:size-4 [&_svg]:shrink-0",
                    current && "bg-muted font-medium text-foreground [&_svg]:text-foreground",
                  )}
                >
                  {n.icon}
                  <span className="max-lg:sr-only">{n.label}</span>
                  {badge ? (
                    <span
                      aria-hidden
                      className="ml-auto min-w-5 rounded-full bg-amber-500 px-1.5 text-center text-[11px] leading-5 font-semibold text-white tabular-nums max-lg:absolute max-lg:top-1 max-lg:right-1 max-lg:ml-0 max-lg:size-2 max-lg:min-w-0 max-lg:p-0 max-lg:text-[0px]"
                    >
                      {badge}
                    </span>
                  ) : null}
                </Link>
              );
            })}
          </div>
        ))}
      </nav>
      <div className="space-y-2 border-t border-sidebar-border p-3">
        <LiveIndicator state={live} />
        <div className="flex items-center gap-1 max-lg:flex-col">
          <button
            type="button"
            onClick={onPalette}
            title={`Jump to… (${modKey("K")})`}
            className="flex min-w-0 flex-1 items-center gap-2 rounded-md px-2 py-1.5 text-meta text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            <Search className="size-3.5 shrink-0" aria-hidden />
            <span className="max-lg:sr-only">Jump to…</span>
            <kbd className="ml-auto font-sans text-[10px] max-lg:hidden">{modKey("K")}</kbd>
          </button>
          <ThemeToggle theme={theme} onChange={onTheme} />
        </div>
        {team ? (
          <div className="relative">
            <button
              type="button"
              aria-label="Account"
              aria-expanded={account}
              onClick={() => setAccount((a) => !a)}
              className="flex w-full justify-center rounded-md py-1.5 text-muted-foreground hover:bg-muted lg:hidden"
            >
              <CircleUserRound className="size-4" />
            </button>
            <div
              className={cn(
                "lg:static lg:block lg:p-0 lg:shadow-none lg:ring-0",
                account
                  ? "absolute bottom-0 left-full z-50 ml-2 w-56 rounded-lg bg-popover p-3 shadow-lg ring-1 ring-border"
                  : "hidden",
              )}
            >
              <TeamMenu team={team} />
            </div>
          </div>
        ) : null}
      </div>
    </aside>
  );
}
