import { Hand } from "lucide-react";

import { Link } from "@/components/Link";
import type { ApprovalRequest } from "@/lib/api";
import { agentLabel } from "@/lib/findings";

/**
 * Shown on every page but Approvals while a request waits: what the agent
 * wants, and a way to answer. The action is agent-influenced: text only.
 */
export function ApprovalBanner({ pending }: { pending: ApprovalRequest[] }) {
  const newest = pending[0];
  if (!newest) return null;
  const who = agentLabel(newest.agent) ?? "An agent";
  return (
    <div
      role="status"
      aria-label="Approvals waiting"
      className="flex items-center gap-3 border-b border-amber-500/30 bg-amber-500/10 px-4 py-2 text-sm"
    >
      <Hand className="size-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden />
      <p className="min-w-0 flex-1 truncate">
        <span className="font-medium">
          {pending.length === 1 ? "Approval needed:" : `${pending.length} approvals waiting. Newest:`}
        </span>{" "}
        {who} wants to run <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs">{newest.summary}</code>
      </p>
      <Link
        to="/approvals"
        className="shrink-0 rounded-md border border-amber-500/40 px-2.5 py-1 text-xs font-medium outline-none hover:bg-amber-500/15 focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        Review
      </Link>
    </div>
  );
}
