import { useCallback, useEffect, useState } from "react";
import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";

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
import { DevicePage } from "@/pages/DevicePage";

function Routes() {
  const path = usePathname();
  const focus = useSearchParams().get("event");
  if (path === "/") return <OverviewPage />;
  if (path === "/sessions") return <SessionsPage />;
  if (path === "/search") return <SearchPage />;
  if (path === "/risks") return <RisksPage />;
  if (path === "/files") return <FilesPage />;
  if (path === "/tools") return <ToolsPage />;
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

function Shell({ client }: { client: QueryClient }) {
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
          {NAV.map((n) => (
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
          <ThemeToggle theme={theme} onChange={changeTheme} />
        </div>
      </header>
      <main className="flex min-h-0 flex-1 flex-col">
        <Routes />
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
      {window.location.pathname === "/device" ? <DevicePage /> : <Shell client={queryClient} />}
    </QueryClientProvider>
  );
}
