import { useState } from "react";
import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";

import { Logo } from "@/components/Logo";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Link } from "@/components/Link";
import { makeQueryClient } from "@/lib/queryClient";
import { matchPath, usePathname } from "@/lib/router";
import { applyTheme, initialTheme, type Theme } from "@/lib/theme";
import { SessionPage } from "@/pages/SessionPage";
import { SessionsPage } from "@/pages/SessionsPage";
import { EmptyState } from "@/components/EmptyState";

function Routes() {
  const path = usePathname();
  if (path === "/") return <SessionsPage />;
  const s = matchPath("/sessions/:id", path);
  if (s?.id) return <SessionPage key={s.id} id={s.id} />;
  return (
    <EmptyState title="Page not found">
      <Link to="/" className="text-primary underline">
        Back to sessions
      </Link>
    </EmptyState>
  );
}

export function App({ client }: { client?: QueryClient }) {
  const [queryClient] = useState(() => client ?? makeQueryClient());
  const [theme, setTheme] = useState<Theme>(() => {
    const t = initialTheme();
    applyTheme(t);
    return t;
  });

  const changeTheme = (t: Theme) => {
    applyTheme(t);
    setTheme(t);
  };

  return (
    <QueryClientProvider client={queryClient}>
      <div className="flex h-dvh flex-col">
        <header className="z-10 flex h-14 shrink-0 items-center gap-3 border-b bg-background/80 px-4 backdrop-blur">
          <Link to="/" className="flex items-center gap-3 rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring/50">
            <Logo className="size-7" />
            <span className="font-semibold tracking-tight">blackbox</span>
          </Link>
          <span className="text-xs text-muted-foreground">flight recorder for coding agents</span>
          <div className="ml-auto">
            <ThemeToggle theme={theme} onChange={changeTheme} />
          </div>
        </header>
        <main className="flex min-h-0 flex-1 flex-col">
          <Routes />
        </main>
      </div>
    </QueryClientProvider>
  );
}
