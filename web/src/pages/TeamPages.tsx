// Team server pages (V1 B5): your connected computers, and (owners and
// admins) the organization's access log. All text is rendered as text.

import { useQuery, useQueryClient } from "@tanstack/react-query";

import { Loading, QueryError } from "@/components/QueryState";
import { Button } from "@/components/ui/button";
import { fetchAccessLog, fetchDevices, revokeDevice } from "@/lib/api";
import { formatDateTime } from "@/lib/format";

export function DevicesPage() {
  const client = useQueryClient();
  const q = useQuery({ queryKey: ["team-devices"], queryFn: fetchDevices });
  if (q.isPending) return <Loading label="Loading your computers…" />;
  if (q.isError) return <QueryError error={q.error} what="your computers" />;
  return (
    <div className="mx-auto w-full max-w-4xl overflow-auto p-6">
      <h1 className="mb-1 text-lg font-semibold">Your computers</h1>
      <p className="mb-4 text-sm text-muted-foreground">
        Computers connected with <code className="font-mono">helmlock login</code>. Revoking one stops it from syncing
        immediately.
      </p>
      {q.data.length === 0 ? (
        <p className="text-sm text-muted-foreground">No computers connected yet.</p>
      ) : (
        <table className="w-full text-sm" aria-label="Connected computers">
          <thead className="text-left text-muted-foreground">
            <tr>
              <th className="py-1">Name</th>
              <th>Organization</th>
              <th>Connected</th>
              <th>Last sync</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {q.data.map((d) => (
              <tr key={d.id} className="border-t">
                <td className="py-2">{d.name}</td>
                <td>{d.org_id}</td>
                <td>{formatDateTime(d.created_at)}</td>
                <td>{d.last_seen_at ? formatDateTime(d.last_seen_at) : "never"}</td>
                <td className="text-right">
                  {d.revoked_at ? (
                    <span className="text-muted-foreground">revoked</span>
                  ) : (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() =>
                        void revokeDevice(d.id).then(() => client.invalidateQueries({ queryKey: ["team-devices"] }))
                      }
                    >
                      Revoke
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function AccessLogPage() {
  const q = useQuery({ queryKey: ["team-access-log"], queryFn: fetchAccessLog });
  if (q.isPending) return <Loading label="Loading the access log…" />;
  if (q.isError) return <QueryError error={q.error} what="the access log" />;
  return (
    <div className="mx-auto w-full max-w-5xl overflow-auto p-6">
      <h1 className="mb-1 text-lg font-semibold">Access log</h1>
      <p className="mb-4 text-sm text-muted-foreground">
        Who viewed or exported what in this organization, newest first. Entries can&apos;t be edited or deleted.
      </p>
      <table className="w-full text-sm" aria-label="Access log">
        <thead className="text-left text-muted-foreground">
          <tr>
            <th className="py-1">When</th>
            <th>User</th>
            <th>Action</th>
            <th>What</th>
          </tr>
        </thead>
        <tbody>
          {q.data.map((e, i) => (
            <tr key={`${e.ts}-${i}`} className="border-t">
              <td className="py-1.5 whitespace-nowrap">{formatDateTime(e.ts)}</td>
              <td className="font-mono text-xs">{e.user_id}</td>
              <td>{e.action}</td>
              <td className="font-mono text-xs break-all">{e.target}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
