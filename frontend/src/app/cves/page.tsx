"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { AlertTriangle, Flame, Globe, Loader2, Play, Search } from "lucide-react";
import { ApiError, api, errMsg, json, SEV, type Assessment, type LookupResult, type Server } from "@/lib/api";
import ScanTab from "./scan-tab";

type Nvd = { loading: boolean; error: string | null; retryIn: number | null; result: LookupResult | null };

export default function CvesPage() {
  const router = useRouter();
  const [tab, setTab] = useState<"nvd" | "scan">("nvd");
  const [q, setQ] = useState("");
  const [servers, setServers] = useState<Server[]>([]);
  const [serverId, setServerId] = useState("");
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [starting, setStarting] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [nvd, setNvd] = useState<Nvd>({ loading: false, error: null, retryIn: null, result: null });

  useEffect(() => { api<Server[]>("/servers").then(setServers).catch((e) => setMsg(errMsg(e))); }, []);

  const qTrim = q.trim();

  async function searchNvd() {
    if (!qTrim || nvd.loading) return;
    setTab("nvd");
    setNvd({ loading: true, error: null, retryIn: null, result: null });
    try {
      const result = await api<LookupResult>(`/cves/lookup?${new URLSearchParams({ q: qTrim, limit: "50" })}`);
      setNvd({ loading: false, error: null, retryIn: null, result });
    } catch (e) {
      const ae = e instanceof ApiError ? e : null;
      const text = ae?.status === 429 ? errMsg(e) : ae?.status === 504 ? `${errMsg(e)} NVD can be slow; try again.` : errMsg(e);
      setNvd({ loading: false, error: text, retryIn: ae?.status === 429 ? ae.retryAfter : null, result: null });
    }
  }

  // One step: the backend saves CVEs picked from the last NVD lookup itself when the assessment is created.
  async function start() {
    setStarting(true); setMsg(null);
    try {
      const a = await api<Assessment>("/assessments", json("POST", { server_id: Number(serverId), cve_ids: [...sel] }));
      router.push(`/assessments/${a.id}`);
    } catch (e) { setMsg(errMsg(e)); setStarting(false); }
  }

  // No CVE picked: the AI maps the target, CVEs are matched from the observed facts (NVD) and can be attacked in live mode.
  async function autoStart() {
    setStarting(true); setMsg(null);
    try {
      const a = await api<Assessment>("/assessments", json("POST", { server_id: Number(serverId), cve_ids: [], auto: true }));
      router.push(`/assessments/${a.id}`);
    } catch (e) { setMsg(errMsg(e)); setStarting(false); }
  }

  const toggle = (id: string) => setSel((s) => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n; });
  const canStart = sel.size > 0 && sel.size <= 10 && serverId && !starting;
  const items = nvd.result?.items ?? [];

  return (
    <div className="space-y-4">
      <div className="flex gap-1 border-b border-zinc-800">
        {([["nvd", "Find CVEs (NVD)"], ["scan", "Trivy Scan"]] as const).map(([k, label]) => (
          <button key={k} onClick={() => setTab(k)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === k ? "border-emerald-500 text-zinc-100" : "border-transparent text-zinc-500 hover:text-zinc-300"}`}>
            {label}
          </button>
        ))}
      </div>

      <div className="card flex flex-wrap items-center gap-2 p-3">
        <span className="text-sm text-zinc-400">{sel.size} selected (max 10)</span>
        <select className="inp w-64" value={serverId} onChange={(e) => setServerId(e.target.value)}>
          <option value="">Target server...</option>
          {servers.map((s) => <option key={s.id} value={s.id}>{s.name} [{s.environment}]</option>)}
        </select>
        <button className="btn" disabled={!canStart} onClick={start}>
          {starting ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />} Start Assessment
        </button>
        <button className="btn-ghost" disabled={!serverId || starting} onClick={autoStart}
          title="No CVE needed: the AI maps the target (read-only), CVEs are matched from its facts (NVD), then you can attack it">
          <Globe size={14} /> Auto pentest
        </button>
        {sel.size > 0 && <button className="text-xs text-zinc-500 underline" onClick={() => setSel(new Set())}>clear</button>}
        {servers.length === 0 && <span className="text-xs text-yellow-400">Add a server first.</span>}
        {msg && <span className="text-sm text-red-400">{msg}</span>}
      </div>


      {tab === "scan" ? <ScanTab serverId={serverId} sel={sel} toggle={toggle} /> : (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-60 flex-1">
              <Search size={14} className="absolute left-2.5 top-2.5 text-zinc-500" />
              <input className="inp pl-8" placeholder="CVE ID or 'application version' (e.g. nginx 1.25.5)" value={q}
                onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") searchNvd(); }} />
            </div>
            <button className="btn" disabled={!qTrim || nvd.loading} onClick={searchNvd} title="Search the NVD API (rate-limited without NVD_API_KEY)">
              {nvd.loading ? <Loader2 size={14} className="animate-spin" /> : <Globe size={14} />} Search NVD
            </button>
          </div>

          {nvd.loading && <p className="flex items-center gap-2 text-sm text-zinc-400"><Loader2 size={14} className="animate-spin" /> Searching NVD (rate-limited: can take 10-20 s)...</p>}
          {nvd.error && (
            <p className="flex items-start gap-2 text-sm text-red-400"><AlertTriangle size={15} className="mt-0.5 shrink-0" />
              <span>{nvd.error}{nvd.retryIn ? ` (Retry-After: ${nvd.retryIn}s)` : ""}</span></p>
          )}
          {nvd.result && (
            <div className="card space-y-2 overflow-hidden p-0">
              <div className="flex flex-wrap items-center gap-2 border-b border-zinc-800 bg-zinc-900 px-3 py-2 text-sm">
                <span className="text-zinc-300">Results for <span className="font-mono">{nvd.result.query}</span> ({items.length})</span>
                {nvd.result.cached && <span className="text-xs text-zinc-500">cached (1 h)</span>}
              </div>
              <div className="space-y-1 px-3 text-xs">
                {nvd.result.note && <p className="text-zinc-400">{nvd.result.note}</p>}
                {nvd.result.truncated && <p className="text-yellow-400">NVD has more candidates ({nvd.result.total_found}) than were fetched: the list may be incomplete. Narrow the query or use the Trivy scan.</p>}
                {nvd.result.unanalyzed > 0 && <p className="text-yellow-400">{nvd.result.unanalyzed} candidate CVE(s) are not analysed by NVD yet (no version data), so they could not be checked.</p>}
              </div>
              <table className="w-full text-left text-sm">
                <thead className="bg-zinc-900 text-xs uppercase text-zinc-500">
                  <tr><th className="w-8 p-2" /><th className="p-2">CVE</th><th className="p-2">Severity</th><th className="p-2">Why it matches</th><th className="p-2">Description</th><th className="p-2">Published</th></tr>
                </thead>
                <tbody>
                  {items.map((c) => (
                    <tr key={c.id} className="cursor-pointer border-t border-zinc-800 hover:bg-zinc-800/40" onClick={() => toggle(c.id)}>
                      <td className="p-2"><input type="checkbox" checked={sel.has(c.id)} onChange={() => toggle(c.id)} onClick={(e) => e.stopPropagation()} /></td>
                      <td className="whitespace-nowrap p-2 font-mono text-emerald-300">
                        {c.id} {c.known_exploited && <span title="Known exploited (CISA KEV)"><Flame size={12} className="inline text-orange-400" /></span>}
                      </td>
                      <td className="p-2"><span className={`rounded border px-1.5 py-0.5 text-xs ${SEV[c.severity] ?? SEV.UNKNOWN}`}>{c.severity}{c.cvss_score != null && ` ${c.cvss_score}`}</span></td>
                      <td className="max-w-xs p-2 text-xs text-zinc-400">{c.match ?? "-"}</td>
                      <td className="max-w-md truncate p-2 text-zinc-400" title={c.description}>{c.description}</td>
                      <td className="whitespace-nowrap p-2 text-zinc-500">{c.published_at?.slice(0, 10)}</td>
                    </tr>
                  ))}
                  {items.length === 0 && (
                    <tr><td colSpan={6} className="p-5 text-center text-zinc-500">No matching CVEs found on NVD.</td></tr>
                  )}
                </tbody>
              </table>
              {items.length > 0 && <p className="px-3 pb-2 text-xs text-zinc-500">Selected CVEs are saved automatically when you press Start Assessment.</p>}
            </div>
          )}
          {!nvd.result && !nvd.loading && !nvd.error && (
            <p className="text-sm text-zinc-500">Search NVD by CVE ID or by application + version, or use the Trivy Scan tab to find CVEs in an image, SBOM or lockfile.</p>
          )}
        </div>
      )}
    </div>
  );
}

