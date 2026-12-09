import { useMemo } from "react";

import { RiskBadge } from "@/components/Chips";
import { TimelineItemView } from "@/components/EventCards";
import { Logo } from "@/components/Logo";
import type { AgentEvent, Session } from "@/lib/api";
import { formatCost, formatDateTime, formatDuration, formatTokens, noun, plural, projectName } from "@/lib/format";
import { buildTimeline, itemKey } from "@/lib/timeline";

/** The data embedded in an HTML export (same shapes as the API). */
export interface ExportData {
  version: number;
  generator: string;
  exported_at: number;
  redacted: boolean;
  session: Session;
  events: AgentEvent[];
}

/** A read-only replay for a self-contained HTML export: no network, no live updates. */
export function ExportView({ data }: { data: ExportData }) {
  const items = useMemo(() => buildTimeline(data.events), [data.events]);
  const s = data.session;
  const duration = s.started_at != null && s.ended_at != null ? s.ended_at - s.started_at : null;
  const tokens = s.tokens.input + s.tokens.output + s.tokens.cache_read + s.tokens.cache_creation;
  return (
    <div className="mx-auto max-w-4xl px-4 py-6">
      <header className="mb-6 border-b pb-4">
        <div className="flex items-center gap-3">
          <Logo className="size-7" />
          <h1 className="min-w-0 truncate text-lg font-semibold tracking-tight">{s.title ?? "Untitled session"}</h1>
          <RiskBadge severity={s.risk_max} />
        </div>
        <p className="mt-2 text-xs text-muted-foreground">
          {projectName(s.project_path)}
          {s.git_branch ? ` · ${s.git_branch}` : ""} · {formatDateTime(s.started_at)} · {formatDuration(duration)} ·{" "}
          {plural(s.action_count, "action")} · {plural(s.files_changed, "file")} changed · {formatTokens(tokens)}{" "}
          {noun(tokens, "token")} ·{" "}
          {formatCost(s.cost_usd)}
        </p>
        <p className="mt-2 text-[11px] text-muted-foreground">
          Exported by {data.generator} on {formatDateTime(data.exported_at)}.{" "}
          {data.redacted
            ? "Secrets were redacted and long outputs are shortened previews."
            : "NOT REDACTED: this file may contain secrets."}{" "}
          Exit codes are best-effort.
        </p>
      </header>
      <ol className="space-y-1" aria-label="Session timeline">
        {items.map((item) => (
          <li key={itemKey(item)}>
            <TimelineItemView item={item} />
          </li>
        ))}
      </ol>
    </div>
  );
}
