// Display formatting. Pure functions, easy to test.

export function formatDuration(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export function formatTokens(n: number): string {
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`;
  return `${(n / 1_000_000).toFixed(1)}M`;
}

export function formatCost(usd: number | null | undefined): string {
  if (usd == null) return "—";
  if (usd > 0 && usd < 0.01) return "<$0.01";
  return `$${usd.toFixed(2)}`;
}

export function formatBytes(n: number | null | undefined): string {
  if (n == null) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

const dateFmt = new Intl.DateTimeFormat(undefined, {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});
const timeFmt = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

export function formatDateTime(ms: number | null | undefined): string {
  return ms == null ? "—" : dateFmt.format(new Date(ms));
}

export function formatTime(ms: number): string {
  return timeFmt.format(new Date(ms));
}

/** Last path component of a project path (POSIX or Windows separators). */
export function projectName(path: string | null | undefined): string {
  if (!path) return "unknown project";
  const parts = path.split(/[\\/]+/).filter(Boolean);
  return parts[parts.length - 1] ?? path;
}

/** Short model label: `claude-sonnet-4-5-20250929` → `sonnet-4-5`. */
export function shortModel(model: string): string {
  return model.replace(/^claude-/, "").replace(/-\d{8}$/, "");
}

const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

/** "5 minutes ago", "yesterday", "3 weeks ago". Falls back to the date after ~2 months. */
export function relativeTime(ms: number, now: number = Date.now()): string {
  const s = Math.round((ms - now) / 1000);
  const abs = Math.abs(s);
  if (abs < 45) return "just now";
  if (abs < 45 * 60) return rtf.format(Math.round(s / 60), "minute");
  if (abs < 22 * 3600) return rtf.format(Math.round(s / 3600), "hour");
  if (abs < 6 * 86400) return rtf.format(Math.round(s / 86400), "day");
  if (abs < 60 * 86400) return rtf.format(Math.round(s / (7 * 86400)), "week");
  return formatDateTime(ms);
}

/**
 * A count with its noun: `plural(1, "session")` → "1 session",
 * `plural(3, "match", "matches")` → "3 matches". The plural form defaults to
 * the noun plus "s". Numbers use the locale's grouping ("1,234 events").
 */
export function plural(n: number, one: string, many: string = `${one}s`): string {
  return `${n.toLocaleString()} ${noun(n, one, many)}`;
}

/** Just the noun for a count, when the number is formatted separately ("1.2k tokens"). */
export function noun(n: number, one: string, many: string = `${one}s`): string {
  return n === 1 ? one : many;
}

/**
 * Split a file path into the project it belongs to and the path inside it,
 * using the longest project root that contains it. Paths outside every
 * project are returned whole. POSIX and Windows separators both work.
 */
export function splitProjectPath(path: string, roots: readonly string[]): { project: string | null; rel: string } {
  let best: string | null = null;
  for (const raw of roots) {
    const root = raw.replace(/[\\/]+$/, "");
    if (!root || path.length <= root.length || !path.startsWith(root)) continue;
    const sep = path[root.length];
    if ((sep === "/" || sep === "\\") && (best === null || root.length > best.length)) best = root;
  }
  if (best === null) return { project: null, rel: path };
  return { project: projectName(best), rel: path.slice(best.length + 1) };
}

/**
 * Show a path under a home directory as `~/…` (`/home/dev/.bashrc` →
 * `~/.bashrc`). The UI doesn't know whose home it is, so it recognizes the
 * usual home roots: `/home/<user>`, `/Users/<user>`, `/root`, `C:\Users\<user>`.
 */
export function tildePath(path: string): string {
  const m = /^(?:\/home\/[^/]+|\/Users\/[^/]+|\/root|[A-Za-z]:\\Users\\[^\\]+)(?=([\\/])|$)/.exec(path);
  if (!m) return path;
  const rest = path.slice(m[0].length);
  return rest ? `~${rest.replace(/\\/g, "/")}` : "~";
}
