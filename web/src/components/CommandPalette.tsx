import { useMemo, useState, type KeyboardEvent, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { FileText, ListVideo, Moon, Search, ShieldExclamationPoint } from "lucide-react";

import { fetchSessions } from "@/lib/api";
import { projectName } from "@/lib/format";
import { navigate } from "@/lib/router";
import { cn } from "@/lib/utils";

interface Action {
  id: string;
  label: string;
  hint?: string;
  icon?: ReactNode;
  run: () => void;
}

/** Ctrl/Cmd+K: jump anywhere. Opened and closed by the app shell. */
export function CommandPalette({ onClose, onToggleTheme }: { onClose: () => void; onToggleTheme: () => void }) {
  const [text, setText] = useState("");
  const [index, setIndex] = useState(0);
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: fetchSessions });

  const actions = useMemo<Action[]>(() => {
    const go = (to: string) => () => {
      navigate(to);
      onClose();
    };
    const t = text.trim().toLowerCase();
    const base: Action[] = [
      { id: "nav:overview", label: "Go to the security overview", icon: <ListVideo />, run: go("/") },
      { id: "nav:sessions", label: "Go to sessions", icon: <ListVideo />, run: go("/sessions") },
      { id: "nav:search", label: "Go to search", icon: <Search />, run: go("/search") },
      { id: "nav:risks", label: "Go to risk feed", icon: <ShieldExclamationPoint />, run: go("/risks") },
      { id: "nav:files", label: "Go to files", icon: <FileText />, run: go("/files") },
      {
        id: "theme",
        label: "Toggle dark mode",
        icon: <Moon />,
        run: () => {
          onToggleTheme();
          onClose();
        },
      },
    ].filter((a) => !t || a.label.toLowerCase().includes(t));
    const searchAction: Action[] =
      text.trim().length >= 3
        ? [{ id: "search", label: `Search for “${text.trim()}”`, icon: <Search />, run: go(`/search?q=${encodeURIComponent(text.trim())}`) }]
        : [];
    const matches: Action[] = t
      ? (sessions.data ?? [])
          .filter((s) => `${s.title ?? ""} ${s.project_path ?? ""} ${s.id}`.toLowerCase().includes(t))
          .slice(0, 8)
          .map((s) => ({
            id: `session:${s.id}`,
            label: s.title ?? "Untitled session",
            hint: projectName(s.project_path),
            icon: <ListVideo />,
            run: go(`/sessions/${encodeURIComponent(s.id)}`),
          }))
      : [];
    return [...searchAction, ...base, ...matches];
  }, [text, sessions.data, onClose, onToggleTheme]);

  const selected = Math.min(index, Math.max(actions.length - 1, 0));
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setIndex((selected + 1) % Math.max(actions.length, 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setIndex((selected - 1 + actions.length) % Math.max(actions.length, 1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      actions[selected]?.run();
    } else if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/40 pt-[15vh]" onMouseDown={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onMouseDown={(e) => e.stopPropagation()}
        className="w-full max-w-lg overflow-hidden rounded-xl border bg-popover text-popover-foreground shadow-2xl"
      >
        <input
          autoFocus
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            setIndex(0);
          }}
          onKeyDown={onKey}
          placeholder="Jump to a page or session, or type to search…"
          aria-label="Command"
          className="h-12 w-full border-b bg-transparent px-4 text-sm outline-none"
        />
        <ul role="listbox" aria-label="Commands" className="max-h-80 overflow-auto py-1">
          {actions.length === 0 ? (
            <li className="px-4 py-3 text-sm text-muted-foreground">No matches.</li>
          ) : (
            actions.map((a, i) => (
              <li
                key={a.id}
                role="option"
                aria-selected={i === selected}
                onMouseEnter={() => setIndex(i)}
                onClick={a.run}
                className={cn(
                  "flex cursor-pointer items-center gap-3 px-4 py-2 text-sm [&_svg]:size-4 [&_svg]:text-muted-foreground",
                  i === selected && "bg-accent",
                )}
              >
                {a.icon}
                <span className="truncate">{a.label}</span>
                {a.hint ? <span className="ml-auto text-xs text-muted-foreground">{a.hint}</span> : null}
              </li>
            ))
          )}
        </ul>
      </div>
    </div>
  );
}
