// Team server: approve a laptop's `glassbox login` (RFC 8628 device flow).
// Standalone (no app shell): sign in if needed, choose the organization,
// check the code and device name, then approve or deny.

import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";

import { Logo } from "@/components/Logo";
import { Button } from "@/components/ui/button";
import { decideDevice, fetchPendingDevice, fetchTeamMe, selectTeamOrg, teamSignIn } from "@/lib/api";
import { useSearchParams } from "@/lib/router";

const input = "w-full rounded-md border bg-background px-3 py-2 text-sm";

export function DevicePage() {
  const client = useQueryClient();
  const [code, setCode] = useState(useSearchParams().get("code") ?? "");
  const [orgPick, setOrgPick] = useState<string | null>(null);
  const [signInError, setSignInError] = useState<string | null>(null);
  const [result, setResult] = useState<string | null>(null);

  const me = useQuery({ queryKey: ["team-me"], queryFn: fetchTeamMe, retry: false });
  const letters = code.replace(/[^A-Za-z]/g, "").length;
  const pending = useQuery({
    queryKey: ["team-device", code.toUpperCase()],
    queryFn: () => fetchPendingDevice(code),
    enabled: Boolean(me.data) && letters === 8 && result === null,
    retry: false,
  });
  const org = orgPick ?? me.data?.org ?? me.data?.orgs[0]?.org_id ?? "";
  const device = pending.data;

  async function signIn(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const err = await teamSignIn(String(f.get("email") ?? ""), String(f.get("password") ?? ""));
    setSignInError(err);
    if (!err) await client.invalidateQueries({ queryKey: ["team-me"] });
  }

  async function decide(approve: boolean) {
    if (!me.data) return;
    if (org && org !== me.data.org && !(await selectTeamOrg(org))) {
      setResult("Couldn't select that organization.");
      return;
    }
    const ok = await decideDevice(code, approve);
    setResult(
      !ok
        ? "That code is unknown or expired. Run `glassbox login` again."
        : approve
          ? "Approved. The computer is now connected; you can close this page."
          : "Denied. The computer was not connected.",
    );
  }

  return (
    <div className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 p-6">
      <div className="flex items-center gap-2 text-lg font-semibold">
        <Logo /> Connect a computer
      </div>
      {me.isPending ? <p className="text-sm text-muted-foreground">Loading…</p> : null}
      {me.isError ? (
        <p className="text-sm text-destructive">This page only works on a glassbox team server.</p>
      ) : null}
      {result ? <p className="text-sm">{result}</p> : null}
      {me.isSuccess && me.data === null ? (
        <form onSubmit={(e) => void signIn(e)} className="flex flex-col gap-3" aria-label="Sign in">
          <p className="text-sm text-muted-foreground">Sign in to approve the computer.</p>
          <input name="email" type="email" autoComplete="username" placeholder="Email" required className={input} />
          <input
            name="password"
            type="password"
            autoComplete="current-password"
            placeholder="Password"
            required
            className={input}
          />
          {signInError ? <p className="text-sm text-destructive">{signInError}</p> : null}
          <Button type="submit">Sign in</Button>
        </form>
      ) : null}
      {me.data && result === null ? (
        <div className="flex flex-col gap-3">
          <p className="text-sm text-muted-foreground">
            Signed in as {me.data.user.email}. Only approve a code you just saw in your own terminal.
          </p>
          <label className="flex flex-col gap-1 text-sm">
            Code
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="XXXX-XXXX"
              className={`${input} font-mono uppercase`}
            />
          </label>
          {me.data.orgs.length > 1 ? (
            <label className="flex flex-col gap-1 text-sm">
              Organization
              <select value={org} onChange={(e) => setOrgPick(e.target.value)} className={input}>
                {me.data.orgs.map((o) => (
                  <option key={o.org_id} value={o.org_id}>
                    {o.org_name}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
          {pending.isSuccess && device === null ? (
            <p className="text-sm text-destructive">No computer is waiting with that code (it may have expired).</p>
          ) : null}
          {typeof device === "string" ? (
            <p className="text-sm">
              Computer: <span className="font-medium">{device}</span>
            </p>
          ) : null}
          <div className="flex gap-2">
            <Button disabled={typeof device !== "string" || !org} onClick={() => void decide(true)}>
              Approve
            </Button>
            <Button variant="outline" disabled={typeof device !== "string"} onClick={() => void decide(false)}>
              Deny
            </Button>
          </div>
          {me.data.orgs.length === 0 ? (
            <p className="text-sm text-destructive">You aren&apos;t a member of any organization yet.</p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
