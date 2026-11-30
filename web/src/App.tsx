import { useState } from "react";
import { Radio } from "lucide-react";

import { EmptyState } from "@/components/EmptyState";
import { Logo } from "@/components/Logo";
import { ThemeToggle } from "@/components/ThemeToggle";
import { applyTheme, initialTheme, type Theme } from "@/lib/theme";

function Cmd({ children }: { children: string }) {
  return (
    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-foreground">{children}</code>
  );
}

export function App() {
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
    <div className="flex min-h-dvh flex-col">
      <header className="sticky top-0 z-10 flex h-14 items-center gap-3 border-b bg-background/80 px-4 backdrop-blur">
        <Logo className="size-7" />
        <span className="font-semibold tracking-tight">blackbox</span>
        <span className="text-xs text-muted-foreground">flight recorder for coding agents</span>
        <div className="ml-auto">
          <ThemeToggle theme={theme} onChange={changeTheme} />
        </div>
      </header>
      <main className="flex-1">
        <EmptyState icon={<Radio />} title="No sessions recorded yet">
          Run <Cmd>blackbox</Cmd> to import your Claude Code sessions, or <Cmd>blackbox demo</Cmd>{" "}
          to explore with synthetic data.
        </EmptyState>
      </main>
    </div>
  );
}
