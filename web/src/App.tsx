import { useCallback, useEffect, useState } from "react";
import { QueryClientProvider, useQuery, type QueryClient } from "@tanstack/react-query";

import { CommandPalette } from "@/components/CommandPalette";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Logo } from "@/components/Logo";
import { ThemeToggle } from "@/components/ThemeToggle";
import { useLiveUpdates, type LiveState } from "@/lib/live";
import { makeQueryClient } from "@/lib/queryClient";
import { matchPath, usePathname, useSearchParams } from "@/lib/router";
import { applyTheme, initialTheme, type Theme } from "@/lib/theme";
import { cn } from "@/lib/utils";
import { FilesPage } from "@/pages/FilesPage";
import { RisksPage } from "@/pages/RisksPage";
import { SearchPage } from "@/pages/SearchPage";
import { SessionPage } from "@/pages/SessionPage";
import { SessionsPage } from "@/pages/SessionsPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { ChainPage } from "@/pages/ChainPage";
import { ToolsPage } from "@/pages/ToolsPage";
import { ApprovalsPage } from "@/pages/ApprovalsPage";
import { TeamApprovalsPage } from "@/pages/TeamApprovalsPage";
import { DevicePage } from "@/pages/DevicePage";
import { AccessLogPage, DevicesPage } from "@/pages/TeamPages";
import { SignInForm } from "@/components/SignInForm";
import { fetchMode, selectTeamOrg, teamSignOut, type TeamMe } from "@/lib/api";

function Routes({ team }: { team: TeamMe | null }) {
  const path = usePathname();
  const focus = useSearchParams().get("event");
  if (path === "/") return <OverviewPage />;
  if (path === "/sessions") return <SessionsPage />;
  if (path === "/search") return <SearchPage />;
  if (path === "/risks") return <RisksPage />;
  if (path === "/files") return <FilesPage />;
  if (path === "/tools") return <ToolsPage />;
  if (!team && path === "/approvals") return <ApprovalsPage />;
  if (team && path === "/devices") return <DevicesPage />;
  if (team && isAdmin(team) && path === "/access-log") return <AccessLogPage />;
  if (team && isAdmin(team) && path === "/approvals") return <TeamApprovalsPage />;
  const ch = matchPath("/chain/:id", path);
  if (ch?.id) return <ChainPage key={ch.id} id={ch.id} />;
  const s = matchPath("/sessions/:id", path);
  if (s?.id) return <SessionPage key={s.id} id={s.id} focusEvent={focus} />;
  return (
    <EmptyState title="Page not found">
      <Link to="/" className="text-primary underline">
        Back to the overview
      </Link>
    </EmptyState>
  );
}

const NAV = [
  { to: "/", label: "Overview", match: (p: string) => p === "/" },
  { to: "/sessions", label: "Sessions", match: (p: string) => p === "/sessions" || p.startsWith("/sessions/") },
  { to: "/search", label: "Search", match: (p: string) => p === "/search" },
  { to: "/risks", label: "Risks", match: (p: string) => p === "/risks" },
  { to: "/files", label: "Files", match: (p: string) => p === "/files" },
  { to: "/tools", label: "Tools", match: (p: string) => p === "/tools" },
];

/** Owners and admins of the selected organization. */
function isAdmin(team: TeamMe): boolean {
  const role = team.orgs.find((o) => o.org_id === team.org)?.role;
  return role === "owner" || role === "admin";
}

function teamNav(team: TeamMe | null) {
  if (!team) return [...NAV, { to: "/approvals", label: "Approvals", match: (p: string) => p === "/approvals" }];
  const extra: { to: string; label: string; match: (p: string) => boolean }[] = [
    { to: "/devices", label: "Computers", match: (p: string) => p === "/devices" },
  ];
  if (isAdmin(team)) {
    extra.push({ to: "/approvals", label: "Approvals", match: (p: string) => p === "/approvals" });
    extra.push({ to: "/access-log", label: "Access log", match: (p: string) => p === "/access-log" });
  }
  return [...NAV, ...extra];
}

/** Team server: the organization switcher, who's signed in, sign out. */
function TeamMenu({ team }: { team: TeamMe }) {
  async function switchOrg(org: string) {
    if (await selectTeamOrg(org)) window.location.assign("/");
  }
  return (
    <div className="flex items-center gap-2 text-xs text-muted-foreground">
      {team.orgs.length > 1 ? (
        <select
          aria-label="Organization"
          value={team.org ?? ""}
          onChange={(e) => void switchOrg(e.target.value)}
          className="rounded-md border bg-background px-1.5 py-1"
        >
          {team.orgs.map((o) => (
            <option key={o.org_id} value={o.org_id}>
              {o.org_name}
            </option>
          ))}
        </select>
      ) : (
        <span>{team.orgs.find((o) => o.org_id === team.org)?.org_name}</span>
      )}
      <span title="Signed in">{team.user.email}</span>
      <button
        type="button"
        className="rounded-md border px-2 py-1 hover:bg-muted"
        onClick={() => void teamSignOut().then(() => window.location.assign("/"))}
      >
        Sign out
      </button>
    </div>
  );
}

/**
 * Local app: straight to the UI. Team server: sign in first, then choose an
 * organization if there are several.
 */
function Gate({ client }: { client: QueryClient }) {
  const mode = useQuery({ queryKey: ["app-mode"], queryFn: fetchMode, retry: false });
  if (mode.isPending) return null;
  if (mode.isError || mode.data.mode === "local") return <Shell client={client} team={null} />;
  const me = mode.data.me;
  const refresh = () => client.invalidateQueries({ queryKey: ["app-mode"] });
  if (!me) {
    return (
      <div className="mx-auto flex min-h-screen max-w-sm flex-col justify-center gap-6 p-6">
        <div className="flex items-center gap-2 text-lg font-semibold">
          <Logo className="size-7" /> glassbox
        </div>
        <SignInForm hint="Sign in to your team's glassbox." onSignedIn={refresh} />
      </div>
    );
  }
  if (!me.org) {
    return (
      <div className="mx-auto flex min-h-screen max-w-sm flex-col justify-center gap-3 p-6">
        <h1 className="text-lg font-semibold">Choose an organization</h1>
        {me.orgs.length === 0 ? (
          <p className="text-sm text-muted-foreground">You aren&apos;t a member of any organization yet.</p>
        ) : null}
        {me.orgs.map((o) => (
          <button
            key={o.org_id}
            type="button"
            className="rounded-md border px-3 py-2 text-left text-sm hover:bg-muted"
            onClick={() => void selectTeamOrg(o.org_id).then(refresh)}
          >
            {o.org_name} <span className="text-muted-foreground">({o.role})</span>
          </button>
        ))}
      </div>
    );
  }
  return <Shell client={client} team={me} />;
}

function LiveIndicator({ state }: { state: LiveState }) {
  const label = state === "live" ? "Live" : state === "connecting" ? "Connecting…" : "Offline";
  const help =
    state === "live"
      ? "New agent activity appears automatically."
      : "Not receiving live updates. Is glassbox still running? Reload to retry.";
  return (
    <span className="flex items-center gap-1.5 text-xs text-muted-foreground" title={help} aria-live="polite">
      <span
        className={cn(
          "size-2 rounded-full",
          state === "live" && "animate-pulse bg-emerald-500",
          state === "connecting" && "bg-amber-400",
          state === "offline" && "bg-muted-foreground/50",
        )}
      />
      {label}
    </span>
  );
}

function Shell({ client, team }: { client: QueryClient; team: TeamMe | null }) {
  const path = usePathname();
  const live = useLiveUpdates(client);
  const [palette, setPalette] = useState(false);
  const [theme, setTheme] = useState<Theme>(() => {
    const t = initialTheme();
    applyTheme(t);
    return t;
  });
  const changeTheme = useCallback((t: Theme) => {
    applyTheme(t);
    setTheme(t);
  }, []);
  const toggleTheme = useCallback(() => changeTheme(theme === "dark" ? "light" : "dark"), [changeTheme, theme]);
  const closePalette = useCallback(() => setPalette(false), []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((p) => !p);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="flex h-dvh flex-col">
      <header className="z-10 flex h-14 shrink-0 items-center gap-4 border-b bg-background/80 px-4 backdrop-blur">
        <Link to="/" className="flex items-center gap-3 rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring/50">
          <Logo className="size-7" />
          <span className="font-semibold tracking-tight">glassbox</span>
        </Link>
        <nav aria-label="Main" className="flex items-center gap-1">
          {teamNav(team).map((n) => (
            <Link
              key={n.to}
              to={n.to}
              aria-current={n.match(path) ? "page" : undefined}
              className={cn(
                "rounded-md px-2.5 py-1 text-sm text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50",
                n.match(path) && "bg-muted text-foreground",
              )}
            >
              {n.label}
            </Link>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-3">
          <LiveIndicator state={live} />
          <button
            type="button"
            onClick={() => setPalette(true)}
            className="hidden rounded-md border px-2 py-1 text-xs text-muted-foreground hover:bg-muted sm:block"
          >
            Jump to… <kbd className="ml-1 font-mono">Ctrl K</kbd>
          </button>
          {team ? <TeamMenu team={team} /> : null}
          <ThemeToggle theme={theme} onChange={changeTheme} />
        </div>
      </header>
      <main className="flex min-h-0 flex-1 flex-col">
        <Routes team={team} />
      </main>
      {palette ? <CommandPalette onClose={closePalette} onToggleTheme={toggleTheme} /> : null}
    </div>
  );
}

export function App({ client }: { client?: QueryClient }) {
  const [queryClient] = useState(() => client ?? makeQueryClient());
  return (
    <QueryClientProvider client={queryClient}>
      {/* The team server's device approval page stands alone (no shell). */}
      {window.location.pathname === "/device" ? <DevicePage /> : <Gate client={queryClient} />}
    </QueryClientProvider>
  );
}
