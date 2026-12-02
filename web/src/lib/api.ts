// Types and fetchers for the local API (docs/api.md). Every string in these
// payloads comes from agent transcripts and is untrusted: render it as text.

export type Severity = "none" | "info" | "low" | "medium" | "high" | "critical";

export interface Session {
  id: string;
  agent: string;
  project_path: string | null;
  git_branch: string | null;
  title: string | null;
  started_at: number | null;
  ended_at: number | null;
  models: string[];
  tokens: { input: number; output: number; cache_read: number; cache_creation: number };
  cost_usd: number | null;
  action_count: number;
  files_changed: number;
  event_count: number;
  risk_max: Severity;
  risk_counts: Record<string, number> | null;
}

export interface DiffHunk {
  old_start: number;
  old_lines: number;
  new_start: number;
  new_lines: number;
  lines: string[];
}

export interface FileInfo {
  path: string;
  op?: "read" | "create" | "edit" | "write" | "delete";
  hunks?: DiffHunk[];
}

export type EventKind =
  | "user_prompt"
  | "assistant_message"
  | "thinking"
  | "tool_call"
  | "tool_result"
  | "file_edit"
  | "file_read"
  | "shell_command"
  | "mcp_call"
  | "web_fetch"
  | "subagent"
  | "error"
  | "system";

export interface RiskTag {
  rule_id: string;
  severity: Exclude<Severity, "none">;
  title: string;
  /** Includes the matched evidence (already redacted). */
  explanation: string;
  /** OWASP Agentic Top 10 id. Not yet verified against the official list. */
  owasp_id?: string | null;
  /** True for rules that can misfire (e.g. prompt-injection detection). */
  heuristic: boolean;
}

export interface AgentEvent {
  id: string;
  parent_id: string | null;
  agent_id: string | null;
  seq: number;
  ts: number;
  kind: EventKind;
  tool_name: string | null;
  tool_use_id: string | null;
  prompt_id: string | null;
  text: string | null;
  input: unknown;
  input_truncated: boolean;
  output: { preview: string; bytes: number | null; truncated: boolean; has_full: boolean } | null;
  exit_code: number | null;
  exit_code_origin: "reported" | "parsed_from_text" | "inferred_success" | null;
  is_error: boolean;
  duration_ms: number | null;
  model: string | null;
  file: FileInfo | null;
  sources: string[] | null;
  risk_max: Severity;
  raw: { origin: string | null; line: number | null } | null;
  /** Why the event is risky, highest severity first. */
  risks?: RiskTag[];
}

export interface EventPage {
  events: AgentEvent[];
  total: number;
  next_offset: number | null;
}

/** The browser has no (valid) session cookie: the user must re-open the sign-in link. */
export class SignInRequired extends Error {
  constructor() {
    super("sign-in required");
    this.name = "SignInRequired";
  }
}

export class NotFound extends Error {
  constructor() {
    super("not found");
    this.name = "NotFound";
  }
}

async function getJson<T>(path: string): Promise<T> {
  const resp = await fetch(path, {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (resp.status === 401) throw new SignInRequired();
  if (resp.status === 404) throw new NotFound();
  if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${path}`);
  return (await resp.json()) as T;
}

export async function fetchSessions(): Promise<Session[]> {
  const data = await getJson<{ sessions: Session[] }>("/api/v1/sessions?limit=10000");
  return data.sessions;
}

export function fetchSession(id: string): Promise<Session> {
  return getJson<Session>(`/api/v1/sessions/${encodeURIComponent(id)}`);
}

/** All events of a session, following `next_offset` pages. */
export async function fetchAllEvents(id: string): Promise<AgentEvent[]> {
  const out: AgentEvent[] = [];
  let offset: number | null = 0;
  while (offset !== null) {
    const page: EventPage = await getJson<EventPage>(
      `/api/v1/sessions/${encodeURIComponent(id)}/events?limit=50000&offset=${offset}`,
    );
    out.push(...page.events);
    offset = page.next_offset;
  }
  return out;
}
