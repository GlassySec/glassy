import { useCallback, useEffect, useState } from "react";
import { QueryClientProvider, useQuery, type QueryClient } from "@tanstack/react-query";

import { AppSidebar } from "@/components/AppSidebar";
import { ApprovalBanner } from "@/components/ApprovalBanner";
import { titleWith, usePendingApprovals } from "@/lib/approvals";
import { isAdmin } from "@/lib/nav";
import { CommandPalette } from "@/components/CommandPalette";
import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Logo } from "@/components/Logo";
import { useLiveUpdates } from "@/lib/live";
import { makeQueryClient } from "@/lib/queryClient";
import { matchPath, replace, usePathname, useSearchParams } from "@/lib/router";
import { applyTheme, initialTheme, type Theme } from "@/lib/theme";
import { FilesPage } from "@/pages/FilesPage";
import { FindingsPage } from "@/pages/FindingsPage";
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
import { fetchMode, selectTeamOrg, type TeamMe } from "@/lib/api";

/** Old URLs that moved. The query string is kept, so old deep links still work. */
const MOVED: Record<string, string> = { "/risks": "/findings" };

function Redirect({ to }: { to: string }) {
  useEffect(() => replace(to + window.location.search), [to]);
  return null;
}

function Routes({ team }: { team: TeamMe | null }) {
  const path = usePathname();
  const focus = useSearchParams().get("event");
  const moved = MOVED[path];
  if (moved) return <Redirect to={moved} />;
  if (path === "/") return <OverviewPage />;
  if (path === "/sessions") return <SessionsPage />;
  if (path === "/search") return <SearchPage />;
  if (path === "/findings") return <FindingsPage />;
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
  // Requests waiting for an answer: badged in the sidebar, counted in the
  // tab title, and announced on every page but Approvals (local mode).
  const pending = usePendingApprovals(!team);
  useEffect(() => {
    document.title = titleWith("glassbox", pending.length);
  }, [pending.length]);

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
    <div className="flex h-dvh">
      <AppSidebar
        path={path}
        team={team}
        live={live}
        theme={theme}
        onTheme={changeTheme}
        onPalette={() => setPalette(true)}
        waiting={pending.length}
      />
      <main className="flex min-h-0 min-w-0 flex-1 flex-col">
        {path !== "/approvals" ? <ApprovalBanner pending={pending} /> : null}
        <Routes team={team} />
      </main>
      {palette ? <CommandPalette onClose={closePalette} onToggleTheme={toggleTheme} team={team} /> : null}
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
