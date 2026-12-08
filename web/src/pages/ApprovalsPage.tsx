import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";

import { EmptyState } from "@/components/EmptyState";
import { Loading, QueryError } from "@/components/QueryState";
import { Button } from "@/components/ui/button";
import { answerApproval, fetchApprovals, type ApprovalRequest, type ApprovalScope } from "@/lib/api";
import { formatDateTime } from "@/lib/format";

/**
 * Approval requests waiting for a person (Phase C, C3). Everything shown
 * comes from the hook's request and is rendered as text only: the action is
 * agent-influenced and hostile.
 */
export function ApprovalsPage() {
  const q = useQuery({ queryKey: ["approvals"], queryFn: fetchApprovals, refetchInterval: 3000 });
  if (q.isPending) return <Loading label="Loading approvals…" />;
  if (q.isError) return <QueryError error={q.error} what="Approvals" />;
  const { approvals, csrf } = q.data;
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div className="mx-auto w-full max-w-3xl space-y-6 px-4 py-6">
        <header>
          <h1 className="text-xl font-semibold tracking-tight">Approvals</h1>
          <p className="text-sm text-muted-foreground">
            An agent wants to do something a rule says to ask about. Read why, then decide. If the agent stopped
            waiting, approving still lets its retry of the same action through.
          </p>
        </header>
        {approvals.length === 0 ? (
          <EmptyState icon={<ShieldCheck />} title="Nothing waiting">
            Requests appear here while `glassbox up` runs.
          </EmptyState>
        ) : (
          <ul className="space-y-4">
            {approvals.map((a) => (
              <ApprovalCard key={a.id} a={a} csrf={csrf} />
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function ApprovalCard({ a, csrf }: { a: ApprovalRequest; csrf: string }) {
  const client = useQueryClient();
  const [scope, setScope] = useState<ApprovalScope>("once");
  const [minutes, setMinutes] = useState(60);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function answer(approve: boolean) {
    setBusy(true);
    setError(null);
    const err = await answerApproval(a.id, csrf, approve, scope, scope === "window" ? minutes : undefined);
    setBusy(false);
    if (err) setError(err);
    else void client.invalidateQueries({ queryKey: ["approvals"] });
  }

  return (
    <li className="space-y-3 rounded-lg border p-4" aria-label={`Approval ${a.id}`}>
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs text-muted-foreground">
        <span>
          {a.agent} · session <span className="font-mono">{a.session}</span>
          {a.project ? ` · ${a.project}` : ""}
        </span>
        <span>
          asked {formatDateTime(a.created)} · code <span className="font-mono text-foreground">{a.code}</span>
        </span>
      </div>
      <p className="text-sm font-medium">{a.why}</p>
      <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 font-mono text-xs">
        {a.summary}
      </pre>
      <p className="text-xs text-muted-foreground">Rules: {a.rules.join(", ")}</p>
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-1 text-xs">
          Scope
          <select
            className="rounded border bg-background px-1 py-0.5"
            value={scope}
            onChange={(e) => setScope(e.target.value as ApprovalScope)}
          >
            <option value="once">This call only</option>
            <option value="session">This action, this session</option>
            <option value="window">This action, for a while</option>
          </select>
        </label>
        {scope === "window" ? (
          <label className="flex items-center gap-1 text-xs">
            minutes
            <input
              type="number"
              min={1}
              max={1440}
              className="w-20 rounded border bg-background px-1 py-0.5"
              value={minutes}
              onChange={(e) => setMinutes(Number(e.target.value))}
            />
          </label>
        ) : null}
        <div className="ml-auto flex gap-2">
          <Button variant="outline" disabled={busy} onClick={() => void answer(false)}>
            Deny
          </Button>
          <Button disabled={busy} onClick={() => void answer(true)}>
            Approve
          </Button>
        </div>
      </div>
      {error ? (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      ) : null}
    </li>
  );
}
