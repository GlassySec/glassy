import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { teamSignIn } from "@/lib/api";

const input = "w-full rounded-md border bg-background px-3 py-2 text-sm";

/** Email and password sign-in for a team server. */
export function SignInForm({ onSignedIn, hint }: { onSignedIn: () => void | Promise<void>; hint: string }) {
  const [error, setError] = useState<string | null>(null);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const err = await teamSignIn(String(f.get("email") ?? ""), String(f.get("password") ?? ""));
    setError(err);
    if (!err) await onSignedIn();
  }
  return (
    <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3" aria-label="Sign in">
      <p className="text-sm text-muted-foreground">{hint}</p>
      <input name="email" type="email" autoComplete="username" placeholder="Email" required className={input} />
      <input
        name="password"
        type="password"
        autoComplete="current-password"
        placeholder="Password"
        required
        className={input}
      />
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      <Button type="submit">Sign in</Button>
    </form>
  );
}
