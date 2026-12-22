"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { Flame, Globe, Loader2, Play, RefreshCw, Search } from "lucide-react";
import { ApiError, api, errMsg, json, SEV, type Assessment, type Cve, type LookupItem, type LookupResult, type Server } from "@/lib/api";
import { NvdResults, type NvdState } from "./nvd-results";
import ScanTab from "./scan-tab";

const PAGE = 50;
const SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];

export default function CvesPage() {
  const router = useRouter();
  const [tab, setTab] = useState<"feed" | "scan">("feed");
  const [q, setQ] = useState("");
  const [qDeb, setQDeb] = useState("");
  const [severity, setSeverity] = useState("");
  const [kev, setKev] = useState(false);
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<{ items: Cve[]; total: number }>({ items: [], total: 0 });
  const [servers, setServers] = useState<Server[]>([]);
  const [serverId, setServerId] = useState("");
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState<"" | "sync" | "start">("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [nvd, setNvd] = useState<NvdState>({ loading: false, error: null, retryIn: null, result: null });

  useEffect(() => { const t = setTimeout(() => { setQDeb(q); setOffset(0); }, 300); return () => clearTimeout(t); }, [q]);

  const load = useCallback(async () => {
    const p = new URLSearchParams({ q: qDeb, limit: String(PAGE), offset: String(offset) });
    if (severity) p.set("severity", severity);
    if (kev) p.set("kev", "true");
    try { setData(await api(`/cves?${p}`)); } catch (e) { setMsg({ ok: false, text: errMsg(e) }); }
  }, [qDeb, severity, kev, offset]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => { api<Server[]>("/servers").then(setServers).catch((e) => setMsg({ ok: false, text: errMsg(e) })); }, []);

  async function sync() {
    setBusy("sync"); setMsg(null);
    try {
      const r = await api<{ synced: number; total: number }>("/cves/sync", { method: "POST" });
      setMsg({ ok: true, text: `Synced ${r.synced} KEV entries (${r.total} total). CVSS/severity is enriched from NVD in the background; refresh in a minute.` });
      await load();
    } catch (e) { setMsg({ ok: false, text: errMsg(e) }); } finally { setBusy(""); }
  }

  // NVD lookup is read-only on the server. Hits are kept in the browser too, so we know which selected IDs still need saving.
  const nvdIds = useRef<Map<string, LookupItem>>(new Map());
  const qTrim = q.trim();
  const looksNvd = /^CVE-\d{4}-\d{4,}$/i.test(qTrim) || /^\S.*\s+v?\d[\w.+~-]*$/.test(qTrim);

  async function searchNvd() {
    if (!qTrim || nvd.loading) return;
    setNvd({ loading: true, error: null, retryIn: null, result: null });
    try {
      const res = await api<LookupResult>(`/cves/lookup?${new URLSearchParams({ q: qTrim, limit: "50" })}`);
      res.items.forEach((i) => nvdIds.current.set(i.id, i));
      setNvd({ loading: false, error: null, retryIn: null, result: res });
    } catch (e) {
      const ae = e instanceof ApiError ? e : null;
      const text = ae?.status === 429 ? errMsg(e) : ae?.status === 504 ? `${errMsg(e)} NVD can be slow; try again.` : errMsg(e);
      setNvd({ loading: false, error: text, retryIn: ae?.status === 429 ? ae.retryAfter : null, result: null });
    }
  }

  async function start() {
    setBusy("start"); setMsg(null);
    try {
      // Save selected CVEs that came from NVD and are not in the local table yet (the server only accepts IDs from a recent lookup).
      const toSave = [...sel].filter((id) => { const i = nvdIds.current.get(id); return i && !i.in_db; });
      if (toSave.length) await api("/cves/lookup/save", json("POST", { cve_ids: toSave }));
      const a = await api<Assessment>("/assessments", json("POST", { server_id: Number(serverId), cve_ids: [...sel] }));
      router.push(`/assessments/${a.id}`);
    } catch (e) { setMsg({ ok: false, text: errMsg(e) }); setBusy(""); }
  }

  const toggle = (id: string) => setSel((s) => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n; });
  const canStart = sel.size > 0 && sel.size <= 10 && serverId && !busy;

  return (
    <div className="space-y-4">
      <div className="flex gap-1 border-b border-zinc-800">
        {([["feed", "CVE Feed"], ["scan", "Trivy Scan"]] as const).map(([k, label]) => (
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
          {busy === "start" ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />} Start Assessment
        </button>
        {sel.size > 0 && <button className="text-xs text-zinc-500 underline" onClick={() => setSel(new Set())}>clear</button>}
        {busy === "start" && <span className="text-xs text-zinc-500">AI is analysing, this can take a while...</span>}
        {servers.length === 0 && <span className="text-xs text-yellow-400">Add a server first.</span>}
      </div>

      {msg && <p className={`text-sm ${msg.ok ? "text-emerald-400" : "text-red-400"}`}>{msg.text}</p>}

      {tab === "scan" ? <ScanTab serverId={serverId} sel={sel} toggle={toggle} /> : (
      <>
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-60 flex-1">
          <Search size={14} className="absolute left-2.5 top-2.5 text-zinc-500" />
          <input className="inp pl-8" placeholder="CVE ID, vendor, product, keyword, or 'app version' (nginx 1.25.5)" value={q} onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter" && looksNvd) searchNvd(); }} />
        </div>
        {(looksNvd || (qTrim && data.items.length < 5)) && (
          <button className="btn-ghost border-sky-500/40 text-sky-300" disabled={!qTrim || nvd.loading} onClick={searchNvd}
            title="Search the NVD API for this CVE ID or application + version (not limited to CISA KEV)">
            {nvd.loading ? <Loader2 size={14} className="animate-spin" /> : <Globe size={14} />} Search NVD
          </button>
        )}
        <select className="inp w-36" value={severity} onChange={(e) => { setSeverity(e.target.value); setOffset(0); }}>
          <option value="">All severities</option>
          {SEVS.map((s) => <option key={s}>{s}</option>)}
        </select>
        <label className="flex items-center gap-1.5 text-sm text-zinc-400">
          <input type="checkbox" checked={kev} onChange={(e) => { setKev(e.target.checked); setOffset(0); }} /> KEV only
        </label>
        <button className="btn-ghost" onClick={sync} disabled={!!busy}>
          {busy === "sync" ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />} Sync CVEs
        </button>
      </div>


      <NvdResults state={nvd} sel={sel} toggle={toggle} severity={severity} />

      <div className="card overflow-hidden">
        <table className="w-full text-left text-sm">
          <thead className="bg-zinc-900 text-xs uppercase text-zinc-500">
            <tr><th className="w-8 p-2" /><th className="p-2">CVE</th><th className="p-2">Severity</th><th className="p-2">Product</th><th className="p-2">Description</th><th className="p-2">Added</th></tr>
          </thead>
          <tbody>
            {data.items.map((c) => (
              <tr key={c.id} className="cursor-pointer border-t border-zinc-800 hover:bg-zinc-800/40" onClick={() => toggle(c.id)}>
                <td className="p-2"><input type="checkbox" checked={sel.has(c.id)} onChange={() => toggle(c.id)} onClick={(e) => e.stopPropagation()} /></td>
                <td className="whitespace-nowrap p-2 font-mono text-emerald-300">
                  {c.id} {c.known_exploited && <span title="Known exploited (CISA KEV)"><Flame size={13} className="inline text-orange-400" /></span>}
                </td>
                <td className="p-2"><span className={`rounded border px-1.5 py-0.5 text-xs ${SEV[c.severity] ?? SEV.UNKNOWN}`}>{c.severity}{c.cvss_score != null && ` ${c.cvss_score}`}</span></td>
                <td className="p-2 text-zinc-400">{c.vendor} {c.product}</td>
                <td className="max-w-md truncate p-2 text-zinc-400" title={c.description}>{c.description}</td>
                <td className="whitespace-nowrap p-2 text-zinc-500">{c.published_at?.slice(0, 10)}</td>
              </tr>
            ))}
            {data.items.length === 0 && <tr><td colSpan={6} className="p-6 text-center text-zinc-500">No CVEs. Click Sync CVEs.</td></tr>}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between text-sm text-zinc-500">
        <span>{data.total} CVEs</span>
        <div className="flex gap-2">
          <button className="btn-ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Prev</button>
          <button className="btn-ghost" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
        </div>
      </div>
      </>
      )}
    </div>
  );
}
