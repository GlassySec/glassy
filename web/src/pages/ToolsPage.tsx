import { useQuery } from "@tanstack/react-query";
import { Plug, TriangleExclamationPoint, Wrench } from "lucide-react";

import { EmptyState } from "@/components/EmptyState";
import { Link } from "@/components/Link";
import { Loading, QueryError } from "@/components/QueryState";
import { eventHref, fetchInventory, type Inventory, type ToolEntry } from "@/lib/api";
import { formatDateTime } from "@/lib/format";

/**
 * MCP servers and tools the agents used, and changes to them. Descriptions
 * come from outside (tool authors) and are rendered as text only.
 */
export function ToolsPage() {
  const inv = useQuery({ queryKey: ["inventory"], queryFn: fetchInventory });
  if (inv.isPending) return <Loading label="Loading tools…" />;
  if (inv.isError) return <QueryError error={inv.error} what="Tool inventory" />;
  const d = inv.data;
  if (d.tools.length === 0 && d.servers.length === 0) {
    return (
      <EmptyState icon={<Wrench />} title="No tools used yet">
        Tools and MCP servers appear here once agents use them.
      </EmptyState>
    );
  }
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div className="mx-auto w-full max-w-5xl space-y-6 px-4 py-6">
        <header>
          <h1 className="text-xl font-semibold tracking-tight">Tools and MCP servers</h1>
          <p className="text-sm text-muted-foreground">
            Everything the agents could call, when it first appeared, and whether it changed. A tool whose description
            changes after first use can be turned against the agent (tool poisoning).
          </p>
        </header>
        <Changes inv={d} />
        <Servers inv={d} />
        <ToolTable title="Built-in tools" tools={d.tools.filter((t) => t.server === "")} />
      </div>
    </div>
  );
}

function Changes({ inv }: { inv: Inventory }) {
  if (!inv.changes.length) return null;
  return (
    <section aria-label="Changes" className="rounded-lg border border-amber-500/40">
      <h2 className="flex items-center gap-2 border-b px-3 py-2 text-sm font-medium">
        <TriangleExclamationPoint className="size-4 text-amber-600" /> Changes ({inv.changes.length})
      </h2>
      <ul className="divide-y">
        {inv.changes.map((c) => (
          <li key={`${c.ts}:${c.server}:${c.tool ?? ""}:${c.change}`} className="space-y-1 px-3 py-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">
                {c.change === "tool_description" ? "Tool description changed" : "Server version changed"}
              </span>
              <span className="font-mono">
                {c.server}
                {c.tool ? ` / ${c.tool}` : ""}
              </span>
              <span className="ml-auto text-muted-foreground tabular-nums">{formatDateTime(c.ts)}</span>
            </div>
            <p className="break-words whitespace-pre-wrap text-muted-foreground">
              <span className="font-medium text-foreground">Before: </span>
              {c.old_value ?? "—"}
            </p>
            <p className="break-words whitespace-pre-wrap">
              <span className="font-medium">After: </span>
              {c.new_value ?? "—"}
            </p>
            {c.session_id && c.event_id ? (
              <Link to={eventHref(c.session_id, c.event_id)} className="text-primary hover:underline">
                Open in replay
              </Link>
            ) : null}
          </li>
        ))}
      </ul>
    </section>
  );
}

function Servers({ inv }: { inv: Inventory }) {
  if (!inv.servers.length) return null;
  return (
    <section aria-label="MCP servers" className="space-y-3">
      <h2 className="flex items-center gap-2 text-sm font-medium">
        <Plug className="size-4 text-muted-foreground" /> MCP servers ({inv.servers.length})
      </h2>
      {inv.servers.map((s) => (
        <div key={`${s.agent}:${s.server}`} className="rounded-lg border">
          <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2 text-sm">
            <span className="font-mono font-medium">{s.server}</span>
            {s.version ? <span className="text-xs text-muted-foreground">v{s.version}</span> : null}
            <span className="text-xs text-muted-foreground">{s.agent}</span>
            <span className="ml-auto text-xs text-muted-foreground">first used {formatDateTime(s.first_seen)}</span>
          </div>
          <ToolRows tools={inv.tools.filter((t) => t.server === s.server && t.agent === s.agent)} />
        </div>
      ))}
    </section>
  );
}

function ToolTable({ title, tools }: { title: string; tools: ToolEntry[] }) {
  if (!tools.length) return null;
  return (
    <section aria-label={title} className="space-y-3">
      <h2 className="flex items-center gap-2 text-sm font-medium">
        <Wrench className="size-4 text-muted-foreground" /> {title} ({tools.length})
      </h2>
      <div className="rounded-lg border">
        <ToolRows tools={tools} />
      </div>
    </section>
  );
}

function ToolRows({ tools }: { tools: ToolEntry[] }) {
  return (
    <ul className="divide-y">
      {tools.map((t) => (
        <li key={`${t.agent}:${t.server}:${t.name}`} className="px-3 py-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono font-medium">{t.name}</span>
            {t.changed_at ? (
              <span className="rounded border border-amber-500/50 px-1 text-amber-700 dark:text-amber-300">
                description changed {formatDateTime(t.changed_at)}
              </span>
            ) : null}
            <span className="ml-auto text-muted-foreground tabular-nums">
              {t.uses} uses · last {formatDateTime(t.last_seen)}
            </span>
          </div>
          {t.description ? (
            <p className="mt-1 break-words whitespace-pre-wrap text-muted-foreground">{t.description}</p>
          ) : null}
        </li>
      ))}
    </ul>
  );
}
