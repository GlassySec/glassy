import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";

import { EmptyState } from "@/components/EmptyState";
import { Loading, QueryError } from "@/components/QueryState";
import { Button } from "@/components/ui/button";
import { answerTeamApproval, fetchTeamApprovals, type ApprovalScope, type TeamApproval } from "@/lib/api";
import { formatDateTime } from "@/lib/format";

/**
 * Team approvals (Phase C, C8b): requests a rule sent to the team, for
 * owners and admins to answer. Someone other than the requester answers;
 * the server signs the answer and the requester's computer checks it.
 * Everything shown came from a laptop's hook and is rendered as text only.
 */
export function TeamApprovalsPage() {
  const q = useQuery({ queryKey: ["team-approvals"], queryFn: fetchTeamApprovals, refetchInterval: 3000 });
  if (q.isPending) return <Loading label="Loading approvals…" />;
  if (q.isError) return <QueryError error={q.error} what="Approvals" />;
  const { approvals, me } = q.data;
  const pending = approvals.filter((a) => a.status === "pending");
  const done = approvals.filter((a) => a.status !== "pending");
  return (
    <div className="min-h-0 flex-1 overflow-auto">
      <div className="mx-auto w-full max-w-3xl space-y-6 px-4 py-6">
        <header>
          <h1 className="text-xl font-semibold tracking-tight">Team approvals</h1>
          <p className="text-sm text-muted-foreground">
            A teammate&apos;s agent wants to do something your organization&apos;s policy sends to the team. Read why,
            then decide. You can&apos;t answer your own requests.
          </p>
        </header>
        {pending.length === 0 ? (
          <EmptyState icon={<ShieldCheck />} title="Nothing waiting">
            Requests appear here while a teammate&apos;s `glassbox up` runs.
          </EmptyState>
        ) : (
          <ul className="space-y-4">
            {pending.map((a) => (
              <TeamApprovalCard key={a.id} a={a} own={a.requester_id === me} />
            ))}
          </ul>
        )}
        {done.length > 0 ? (
          <section aria-label="Recent answers" className="space-y-2">
            <h2 className="text-sm font-medium">Last 24 hours</h2>
            <ul className="space-y-1 text-xs text-muted-foreground">
              {done.map((a) => (
                <li key={a.id}>
                  <span className="font-mono">{a.id}</span> · {a.requester} · {a.status}
                </li>
              ))}
            </ul>
          </section>
        ) : null}
      </div>
    </div>
  );
}

function TeamApprovalCard({ a, own }: { a: TeamApproval; own: boolean }) {
  const client = useQueryClient();
  const [scope, setScope] = useState<ApprovalScope>("once");
  const [minutes, setMinutes] = useState(60);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function answer(approve: boolean) {
    setBusy(true);
    setError(null);
    const err = await answerTeamApproval(a.id, approve, scope, scope === "window" ? minutes : undefined);
    setBusy(false);
    if (err) setError(err);
    else void client.invalidateQueries({ queryKey: ["team-approvals"] });
  }

  return (
    <li className="space-y-3 rounded-lg border p-4" aria-label={`Approval ${a.id}`}>
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs text-muted-foreground">
        <span>
          {a.requester} · {a.agent}
          {a.project ? ` · ${a.project}` : ""}
        </span>
        <span>
          asked {formatDateTime(a.created)} · expires {formatDateTime(a.expires)}
        </span>
      </div>
      <p className="text-sm font-medium">{a.why}</p>
      <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 font-mono text-xs">
        {a.summary}
      </pre>
      <p className="text-xs text-muted-foreground">Rules: {a.rules.join(", ")}</p>
      {own ? (
        <p className="text-xs text-muted-foreground">This is your own request: another owner or admin answers it.</p>
      ) : (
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
      )}
      {error ? (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      ) : null}
    </li>
  );
}
