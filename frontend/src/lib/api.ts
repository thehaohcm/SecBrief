export const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

export type ConnType = "manual" | "local_docker" | "ssh";
export type Server = {
  id: number; name: string; os: string; environment: "prod" | "staging" | "dev" | "lab"; tags: string[]; notes: string;
  connection_type: ConnType; container_name: string | null; ssh_host: string | null; ssh_port: number; ssh_user: string | null;
  ssh_auth_type: "password" | "private_key" | null; has_secret: boolean; ssh_host_key_fingerprint: string | null;
};
export type ConnTest = { ok: boolean; message: string; fingerprint: string | null };
export type ExecResult = { exit_code: number | null; stdout: string; stderr: string; truncated: boolean; output: string };
export type Fact = { id: number; key: string; value: string; raw_output: string | null; collected_at: string };
export type Cve = {
  id: string; description: string; severity: string; cvss_score: number | null; vendor: string; product: string;
  published_at: string | null; known_exploited: boolean; required_action: string; source: string;
};
export type LookupItem = Cve & { match: string | null };
export type LookupResult = {
  query: string; kind: "cve" | "product_version" | "keyword"; items: LookupItem[]; total_found: number;
  truncated: boolean; unanalyzed: number; note: string | null; cached: boolean;
};
export class ApiError extends Error {
  constructor(message: string, public status: number, public retryAfter: number | null) { super(message); }
}
export type Finding = {
  id: number; cve_id: string; pkg_name: string; installed_version: string; fixed_version: string;
  severity: string; target: string; target_kind: string; scanned_at: string;
};
export type ScanResult = { target: string; target_kind: string; total: number; counts_by_severity: Record<string, number>; findings: Finding[] };
export type Command = { purpose: string; command: string; safety_level: string };
export type Step = {
  id: number; step_no: number; ai_status: "need_more_info" | "ready_for_report"; reasoning: string;
  command: Command | null; command_blocked: boolean; user_text: string | null; user_image_path: string | null;
  extracted_facts: { key: string; value: string }[];
};
export type Report = {
  verdict: string; per_cve: { cve_id: string; verdict: string; note: string }[]; risk_summary: string; remediation_steps: string[];
};
export type Summary = {
  id: number; server_id: number; server_name: string; connection_type: ConnType; server_environment: Server["environment"]; cve_ids: string[]; auto: boolean; attack_mode: "whitebox" | "blackbox"; status: "running" | "reported";
  turn_count: number; max_turns: number; verdict: string | null; created_at: string;
};
export type RefLink = { url: string; label: string; tags: string[]; kind: "standard" | "nvd"; exploit: boolean };
export type CveRefs = { cve_id: string; links: RefLink[] };
/** Live mode (ENABLE_LIVE_EXEC): the AI really runs commands on the target, one executed command per round. */
export type LiveCommand = { cve_id: string; technique: string; purpose: string; command: string; timeout_s: number | null };
export type LiveObservation = { cve_id: string; technique: string; evidence: string; success: boolean; note: string };
export type LiveLoot = { key: string; value: string };
export type LiveExploit = { cve_id: string; technique: string; command: string; command_plain?: string; evidence: string; impact: string; steps: string[] };
export type LiveCveVerdict = { cve_id: string; status: string; note: string };
export type LiveFinding = { title: string; severity: string; detail: string; evidence: string; steps: string[] };
export type LiveReport = {
  summary: string; risk: string; per_cve: LiveCveVerdict[]; exploited: LiveExploit[]; extra_findings: LiveFinding[];
  foothold: string; privilege: string; loot: string[]; next_steps: string[];
};
export type LiveStep = {
  id: number; step_no: number; status: "attack" | "done"; reasoning: string; command: LiveCommand | null; command_blocked: boolean;
  output: string | null; exit_code: number | null; observations: LiveObservation[]; loot: LiveLoot[]; facts: LiveLoot[]; created_at: string;
  plain_command?: string | null;
};
/** A proven step taken so far (before the final report): round + command + evidence = the how-to-attack guide. */
export type LiveAttackStep = { round: number; cve_id: string; technique: string; command: string; plain?: string; evidence: string; note: string };
export type Live = {
  assessment_id: number; status: "running" | "done" | null; turns: number; max_rounds: number; model: string;
  attack_mode?: "whitebox" | "blackbox"; cve_ids: string[]; report: LiveReport | null; attack_so_far: LiveAttackStep[]; steps: LiveStep[];
};
/** The round running right now (POST /live/step blocks): polled while busy to show the live log. */
export type LiveProgress = {
  active: boolean; round: number | null; max_rounds: number | null; phase: "thinking" | "executing" | "saving" | null;
  command: string | null; purpose: string; technique: string; cve_id: string; reasoning: string;
  started_at: number | null; phase_since: number | null;
};
export type Assessment = Summary & { final_report: Report | null; steps: Step[]; references: CveRefs[] };



/** Defence in depth: the backend already filters, but a link is only ever rendered if it is plain http(s). */
export const isHttpUrl = (u: string) => { try { return ["http:", "https:"].includes(new URL(u).protocol); } catch { return false; } };

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  let r: Response;
  try {
    r = await fetch(`${API}/api${path}`, {
      ...init,
      headers: init.body && !(init.body instanceof FormData) ? { "Content-Type": "application/json", ...init.headers } : init.headers,
    });
  } catch {
    throw new Error(`Cannot reach backend at ${API}`);
  }
  if (!r.ok) {
    const d = await r.json().catch(() => null);
    const msg = typeof d?.detail === "string" ? d.detail : d?.detail ? JSON.stringify(d.detail) : r.statusText;
    throw new ApiError(msg, r.status, Number(r.headers.get("Retry-After")) || null);
  }
  return r.status === 204 ? (undefined as T) : r.json();
}

export const json = (method: string, body?: unknown): RequestInit => ({ method, body: body === undefined ? undefined : JSON.stringify(body) });
// Backend requires this custom header on endpoints that touch a target: it forces a CORS preflight (anti-CSRF).
export const guard = (method: string): RequestInit => ({ method, headers: { "X-VulnLoop": "1" } });
export const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));
// Plain link target: the server sends Content-Disposition: attachment, so the browser downloads it (no fetch/blob, no CORS exposure needed).
export const exportUrl = (id: number | string, fmt: "md" | "json" | "doc" | "docx", lang?: "vi") =>
  `${API}/api/assessments/${id}/export?format=${fmt}${lang ? `&lang=${lang}` : ""}`;
export const imgUrl = (name: string) => `${API}/api/uploads/${name}`;

export const SEV: Record<string, string> = {
  CRITICAL: "bg-red-500/15 text-red-300 border-red-500/40",
  HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  MEDIUM: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
  LOW: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  UNKNOWN: "bg-zinc-500/15 text-zinc-400 border-zinc-600",
};
export const VERDICT: Record<string, string> = {
  Vulnerable: "bg-red-500/15 text-red-300 border-red-500/40",
  "Not Vulnerable": "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  Inconclusive: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
};
