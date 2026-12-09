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
  /** Team server: who synced it. */
  user_id?: string;
  git_repo?: string;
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
  /** OWASP Agentic Top 10 id (also in `controls`). */
  owasp_id?: string | null;
  /** True for rules that can misfire (e.g. prompt-injection detection). */
  heuristic: boolean;
  /** Control references this finding is evidence for, e.g. "SOC2:CC8.1". */
  controls?: string[];
  /** For heuristic detectors (prompt injection): how confident the detection is. */
  confidence?: "low" | "medium" | "high" | null;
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
  /** Event model v2: OpenTelemetry-compatible ids and the AgentTrace surface. */
  trace_id?: string | null;
  span_id?: string | null;
  parent_span_id?: string | null;
  surface?: Surface | null;
  /** External-resource metadata (URLs, domains, SQL), when derivable. */
  context?: EventContext | null;
}

export type Surface = "operational" | "cognitive" | "contextual";

export interface EventContext {
  urls?: string[];
  domains?: string[];
  sql?: { client?: string; operations?: string[]; tables?: string[]; rows?: number };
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

export interface SnippetSegment {
  text: string;
  hit: boolean;
}

export interface SearchHit {
  event_id: string;
  session_id: string;
  ts: number;
  kind: EventKind;
  tool_name: string | null;
  risk_max: Severity;
  session_title: string | null;
  project_path: string | null;
  snippet: SnippetSegment[];
}

/** The server rejected the query; `message` says why (shown to the user). */
export class BadQuery extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BadQuery";
  }
}

export async function searchEvents(q: string): Promise<{ hits: SearchHit[]; more: boolean }> {
  const resp = await fetch(`/api/v1/search?q=${encodeURIComponent(q)}&limit=200`, {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (resp.status === 400) {
    const body = (await resp.json().catch(() => ({}))) as { error?: string };
    throw new BadQuery(body.error ?? "This query can't be run.");
  }
  if (resp.status === 401) throw new SignInRequired();
  if (!resp.ok) throw new Error(`HTTP ${resp.status} for search`);
  return (await resp.json()) as { hits: SearchHit[]; more: boolean };
}

export interface RuleSummary {
  rule_id: string;
  title: string;
  severity: Exclude<Severity, "none">;
  count: number;
  last_ts: number;
  owasp_id: string | null;
  heuristic: boolean;
  controls?: string[];
}

export interface RiskItem {
  event_id: string;
  session_id: string;
  session_title: string | null;
  project_path: string | null;
  ts: number;
  kind: EventKind;
  tool_name: string | null;
  summary: string;
  risk: RiskTag;
}

export async function fetchRiskSummary(): Promise<RuleSummary[]> {
  return (await getJson<{ rules: RuleSummary[] }>("/api/v1/risks/summary")).rules;
}

export async function fetchRiskFeed(
  rule: string | null,
  control: string | null = null,
  min: string | null = null,
): Promise<RiskItem[]> {
  const q =
    (rule ? `&rule=${encodeURIComponent(rule)}` : "") +
    (control ? `&control=${encodeURIComponent(control)}` : "") +
    (min ? `&min=${encodeURIComponent(min)}` : "");
  return (await getJson<{ items: RiskItem[] }>(`/api/v1/risks?limit=1000${q}`)).items;
}

export interface FileSummary {
  path: string;
  touches: number;
  edits: number;
  reads: number;
  sessions: number;
  last_ts: number;
  /** The most severe finding on any event that touched the file. */
  risk_max: Severity;
}

export interface FileTouch {
  event_id: string;
  session_id: string;
  session_title: string | null;
  ts: number;
  op: string;
}

export async function fetchFiles(filter: string, recent: boolean): Promise<FileSummary[]> {
  const params = new URLSearchParams({ limit: "2000" });
  if (filter) params.set("q", filter);
  if (recent) params.set("sort", "recent");
  return (await getJson<{ files: FileSummary[] }>(`/api/v1/files?${params}`)).files;
}

export async function fetchFileTouches(path: string): Promise<FileTouch[]> {
  return (await getJson<{ touches: FileTouch[] }>(`/api/v1/files/touches?path=${encodeURIComponent(path)}`)).touches;
}

/** Link to one event inside its session's replay. */
export function eventHref(sessionId: string, eventId: string): string {
  return `/sessions/${encodeURIComponent(sessionId)}?event=${encodeURIComponent(eventId)}`;
}

export interface ControlEntry {
  /** "FRAMEWORK:ID", e.g. "SOC2:CC8.1". */
  control: string;
  id: string;
  title: string;
  url?: string | null;
  findings: number;
  events: number;
  rules: string[];
  max_severity: Severity | null;
  last_ts: number | null;
}

export interface Framework {
  id: string;
  name: string;
  url: string;
  verified: string;
  controls: ControlEntry[];
}

export interface ControlCatalog {
  disclaimer: string;
  frameworks: Framework[];
  custom: { control: string; findings: number; events: number; rules: string[] }[];
}

export function fetchControls(): Promise<ControlCatalog> {
  return getJson<ControlCatalog>("/api/v1/controls");
}

export interface FirstSeen {
  kind: string;
  value: string;
  first_seen: number;
  event_id: string | null;
  session_id: string | null;
  session_title: string | null;
}

export interface FindingGroup {
  count: number;
  sessions: number;
  latest: RiskItem[];
}

export interface Overview {
  since: number;
  sessions: number;
  sessions_with_findings: number;
  events: number;
  by_severity: Partial<Record<Severity, number>>;
  risky: FindingGroup;
  secrets: FindingGroup;
  secret_exposures: FindingGroup;
  injection: FindingGroup;
  new_domains: FirstSeen[];
  new_mcp_servers: FirstSeen[];
  ledger: { records: number; checkpoints: number; last_checkpoint_at: number | null; uncovered: number };
}

export interface VerifyResult {
  ok: boolean;
  records: number;
  blobs_checked: number;
  checkpoints: number;
  uncovered: number;
  last_checkpoint_at: number | null;
  problem: string | null;
}

export function fetchOverview(days: number): Promise<Overview> {
  return getJson<Overview>(`/api/v1/overview?days=${days}`);
}

export function fetchVerify(): Promise<VerifyResult> {
  return getJson<VerifyResult>("/api/v1/verify");
}

export type ChainRelation =
  | "prompt"
  | "context"
  | "injection"
  | "source"
  | "secret_source"
  | "reasoning"
  | "parent"
  | "target";

export interface ChainStep {
  relation: ChainRelation;
  why: string;
  event: AgentEvent;
}

export interface Chain {
  session_id: string;
  event_id: string;
  steps: ChainStep[];
  note: string;
}

export function fetchChain(eventId: string): Promise<Chain> {
  return getJson<Chain>(`/api/v1/events/${encodeURIComponent(eventId)}/chain`);
}

export function chainHref(eventId: string): string {
  return `/chain/${encodeURIComponent(eventId)}`;
}

export interface ToolEntry {
  agent: string;
  /** MCP server, or "" for built-in tools. */
  server: string;
  name: string;
  uses: number;
  /** Redacted; hostile content, render as text only. */
  description: string | null;
  first_seen: number;
  last_seen: number;
  changed_at: number | null;
}

export interface ServerEntry {
  agent: string;
  server: string;
  version: string | null;
  first_seen: number;
  last_seen: number;
  first_event_id: string | null;
}

export interface InventoryChange {
  ts: number;
  agent: string;
  server: string;
  tool: string | null;
  change: "server_version" | "tool_description";
  old_value: string | null;
  new_value: string | null;
  event_id: string | null;
  session_id: string | null;
}

export interface Inventory {
  servers: ServerEntry[];
  tools: ToolEntry[];
  changes: InventoryChange[];
}

export function fetchInventory(): Promise<Inventory> {
  return getJson<Inventory>("/api/v1/inventory");
}

// ---- Team server (V1 B3): sign-in and device approval ----------------------

export interface TeamOrg {
  org_id: string;
  org_name: string;
  role: "owner" | "admin" | "member";
}

export interface TeamMe {
  user: { id: string; email: string; display_name: string };
  orgs: TeamOrg[];
  org: string | null;
}

/** A same-origin JSON POST (the team server refuses anything else). */
async function postJson(path: string, body: unknown): Promise<Response> {
  return fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
}

/** The signed-in team user, or null when not signed in. */
export async function fetchTeamMe(): Promise<TeamMe | null> {
  try {
    return await getJson<TeamMe>("/api/v1/me");
  } catch (e) {
    if (e instanceof SignInRequired) return null;
    throw e;
  }
}

/** Returns an error message, or null on success. */
export async function teamSignIn(email: string, password: string): Promise<string | null> {
  const resp = await postJson("/api/v1/login", { email, password });
  if (resp.ok) return null;
  if (resp.status === 429) return "Too many failed sign-ins. Try again later.";
  if (resp.status === 401) return "Wrong email or password.";
  return `Sign-in failed (HTTP ${resp.status}).`;
}

export async function selectTeamOrg(org: string): Promise<boolean> {
  return (await postJson(`/api/v1/orgs/${encodeURIComponent(org)}/select`, {})).ok;
}

/** The device name waiting under a user code, or null if unknown/expired. */
export async function fetchPendingDevice(code: string): Promise<string | null> {
  try {
    const d = await getJson<{ device_name: string }>(
      `/api/v1/device/pending?code=${encodeURIComponent(code)}`,
    );
    return d.device_name;
  } catch (e) {
    if (e instanceof NotFound) return null;
    throw e;
  }
}

export async function decideDevice(code: string, approve: boolean): Promise<boolean> {
  return (await postJson("/api/v1/device/approve", { user_code: code, approve })).ok;
}

/** Local app or team server (and whether someone is signed in). */
export type AppMode = { mode: "local" } | { mode: "team"; me: TeamMe | null };

/**
 * Which server the app is talking to. The local app is only reachable after
 * its sign-in link sets a cookie, and has no `/api/v1/me` (404); a team
 * server answers 200 (signed in) or 401 (not signed in).
 */
export async function fetchMode(): Promise<AppMode> {
  try {
    return { mode: "team", me: await getJson<TeamMe>("/api/v1/me") };
  } catch (e) {
    if (e instanceof SignInRequired) return { mode: "team", me: null };
    if (e instanceof NotFound) return { mode: "local" };
    throw e;
  }
}

export async function teamSignOut(): Promise<void> {
  await postJson("/api/v1/logout", {});
}

export interface TeamDevice {
  id: string;
  org_id: string;
  name: string;
  created_at: number;
  last_seen_at: number | null;
  revoked_at: number | null;
}

export async function fetchDevices(): Promise<TeamDevice[]> {
  return (await getJson<{ devices: TeamDevice[] }>("/api/v1/devices")).devices;
}

export async function revokeDevice(id: string): Promise<boolean> {
  return (await postJson(`/api/v1/devices/${encodeURIComponent(id)}/revoke`, {})).ok;
}

export interface AccessEntry {
  ts: number;
  user_id: string;
  action: string;
  target: string;
}

export async function fetchAccessLog(): Promise<AccessEntry[]> {
  return (await getJson<{ entries: AccessEntry[] }>("/api/v1/access-log")).entries;
}

export interface TeamDirectory {
  members: { user_id: string; display_name: string; email: string; role: string }[];
  projects: { id: string; name: string; git_repo: string }[];
}

export function fetchDirectory(): Promise<TeamDirectory> {
  return getJson<TeamDirectory>("/api/v1/team/directory");
}

/** An approval request waiting for a person (Phase C, C3). */
export interface ApprovalRequest {
  id: string;
  created: number;
  expires: number;
  agent: string;
  session: string;
  project: string | null;
  kind: string;
  tool: string | null;
  /** The action, redacted and truncated; shown as inert text. */
  summary: string;
  /** One sentence of why, from glassbox's own facts. */
  why: string;
  rules: string[];
  /** The code `glassbox approve` asks for (only shown to people). */
  code: string;
}

export interface ApprovalList {
  csrf: string;
  approvals: ApprovalRequest[];
}

export function fetchApprovals(): Promise<ApprovalList> {
  return getJson<ApprovalList>("/api/v1/approvals");
}

export type ApprovalScope = "once" | "session" | "window";

/** Answer a request. Returns an error message, or null on success. */
export async function answerApproval(
  id: string,
  csrf: string,
  approve: boolean,
  scope: ApprovalScope,
  windowMinutes?: number,
): Promise<string | null> {
  const resp = await fetch(`/api/v1/approvals/${encodeURIComponent(id)}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", Accept: "application/json", "X-Glassbox-Csrf": csrf },
    body: JSON.stringify({
      verdict: approve ? "approved" : "denied",
      scope,
      window_minutes: windowMinutes,
      // An agent driving the browser reports itself here (a speed bump).
      automated: navigator.webdriver === true,
    }),
  });
  if (resp.ok) return null;
  try {
    const body = (await resp.json()) as { error?: string };
    return body.error ?? `HTTP ${resp.status}`;
  } catch {
    return `HTTP ${resp.status}`;
  }
}

/** How an `ask` ended, from its approval receipts. */
export interface ApprovalOutcome {
  id: string;
  /** The last step: requested, answered, used, timed_out, refused, … */
  step: string;
  verdict: "approved" | "denied" | null;
  scope: string | null;
  channel: string | null;
}

/** What glassbox's hook decided about one action (a receipt). */
export interface Decision {
  id: string;
  /** The tool call it was about, once imported and linked. */
  event_id: string | null;
  tool_use_id: string | null;
  ts: number;
  phase: "pre" | "post" | "prompt";
  decision: "observe" | "warn" | "guide" | "ask" | "block";
  /** The agent was stopped or asked; false for "detected, not prevented" and while paused. */
  enforced: boolean;
  paused: boolean;
  /** Redacted, agent-influenced: render as text. */
  summary: string;
  rules: { id: string; decision: string }[];
  message: string | null;
  guidance: string | null;
  /** Set when glassbox itself failed: "open" (allowed) or "closed" (denied). */
  fail_mode: string | null;
  signed: boolean;
  approval: ApprovalOutcome | null;
}

/** A pause, a removed hook, a policy fallback, a reset session history, … */
export interface IntegrityItem {
  id: string;
  ts: number;
  kind: string;
  agent: string | null;
  session_id: string | null;
  detail: string;
}

export interface SessionDecisions {
  decisions: Decision[];
  integrity: IntegrityItem[];
}

/** A session's decisions; missing lists read as empty, so the replay never breaks on them. */
export async function fetchSessionDecisions(id: string): Promise<SessionDecisions> {
  const r = await getJson<Partial<SessionDecisions>>(`/api/v1/sessions/${encodeURIComponent(id)}/decisions`);
  return {
    decisions: Array.isArray(r.decisions) ? r.decisions : [],
    integrity: Array.isArray(r.integrity) ? r.integrity : [],
  };
}

export async function fetchIntegrity(limit = 10): Promise<IntegrityItem[]> {
  const r = await getJson<unknown>(`/api/v1/integrity?limit=${limit}`);
  return Array.isArray(r) ? (r as IntegrityItem[]) : [];
}

/** A team approval request (Phase C, C8b), as owners and admins see it. */
export interface TeamApproval {
  id: string;
  requester_id: string;
  requester: string;
  device_id: string;
  agent: string;
  session: string;
  project: string | null;
  kind: string;
  tool: string | null;
  /** The action, redacted on the laptop; shown as inert text. */
  summary: string;
  why: string;
  rules: string[];
  created: number;
  expires: number;
  status: "pending" | "approved" | "denied" | "expired";
}

export interface TeamApprovalList {
  approvals: TeamApproval[];
  /** The signed-in user (who can't answer their own requests). */
  me: string;
}

export function fetchTeamApprovals(): Promise<TeamApprovalList> {
  return getJson<TeamApprovalList>("/api/v1/team/approvals");
}

/** Answer a team request. Returns an error message, or null on success. */
export async function answerTeamApproval(
  id: string,
  approve: boolean,
  scope: ApprovalScope,
  windowMinutes?: number,
): Promise<string | null> {
  const resp = await postJson(`/api/v1/team/approvals/${encodeURIComponent(id)}`, {
    verdict: approve ? "approved" : "denied",
    scope,
    window_minutes: windowMinutes,
    automated: navigator.webdriver === true,
  });
  if (resp.ok) return null;
  try {
    const body = (await resp.json()) as { error?: string };
    return body.error ?? `HTTP ${resp.status}`;
  } catch {
    return `HTTP ${resp.status}`;
  }
}

/** What one rule would have done on the recorded history (Phase C, C6). */
export interface RuleSimulation {
  rule_id: string;
  decision: string;
  days: number;
  events: number;
  actions: number;
  sessions: number;
  projects: number;
  examples: { session_id: string; event_id: string; ts: number; kind: string; summary: string }[];
  snippet: string;
  command: string;
}

/** `null` on the team server (simulation runs on the local app). */
export async function fetchRuleSimulation(rule: string, decision: string): Promise<RuleSimulation | null> {
  try {
    return await getJson<RuleSimulation>(
      `/api/v1/simulate?rule=${encodeURIComponent(rule)}&decision=${encodeURIComponent(decision)}`,
    );
  } catch (e) {
    if (e instanceof NotFound) return null;
    throw e;
  }
}
