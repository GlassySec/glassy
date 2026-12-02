import type { DiffHunk } from "@/lib/api";
import { cn } from "@/lib/utils";

const MAX_LINES = 400;

/** The hunks cut to at most MAX_LINES lines in total. */
function visibleHunks(hunks: DiffHunk[]): DiffHunk[] {
  const out: DiffHunk[] = [];
  let budget = MAX_LINES;
  for (const h of hunks) {
    if (budget <= 0) break;
    out.push({ ...h, lines: h.lines.slice(0, budget) });
    budget -= h.lines.length;
  }
  return out;
}

/** Unified diff from Claude Code's structured hunks. Lines are plain text. */
export function DiffView({ hunks }: { hunks: DiffHunk[] }) {
  const total = hunks.reduce((n, h) => n + h.lines.length, 0);
  return (
    <div className="overflow-x-auto rounded-md border bg-muted/40 font-mono text-xs leading-5">
      {visibleHunks(hunks).map((h, i) => {
        const lines = h.lines;
        return (
          <div key={i}>
            <div className="border-b bg-muted px-3 text-muted-foreground">
              @@ -{h.old_start},{h.old_lines} +{h.new_start},{h.new_lines} @@
            </div>
            {lines.map((line, j) => {
              const sign = line[0];
              return (
                <div
                  key={j}
                  className={cn(
                    "px-3 whitespace-pre",
                    sign === "+" && "bg-emerald-500/12 text-emerald-800 dark:text-emerald-200",
                    sign === "-" && "bg-red-500/12 text-red-800 dark:text-red-200",
                  )}
                >
                  {line || " "}
                </div>
              );
            })}
          </div>
        );
      })}
      {total > MAX_LINES ? (
        <div className="border-t px-3 py-1 text-muted-foreground">
          … {total - MAX_LINES} more lines not shown
        </div>
      ) : null}
    </div>
  );
}
