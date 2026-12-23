"use client";
import { useCallback, useEffect, useState } from "react";
import { FileUp, Loader2, ScanSearch } from "lucide-react";
import { api, errMsg, SEV, type Finding, type ScanResult } from "@/lib/api";

type Props = { serverId: string; sel: Set<string>; toggle: (id: string) => void };

export default function ScanTab({ serverId, sel, toggle }: Props) {
  const [mode, setMode] = useState<"image" | "file">("image");
  const [image, setImage] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [info, setInfo] = useState("");
  const [rows, setRows] = useState<Finding[]>([]);
  const [q, setQ] = useState("");
  const [sev, setSev] = useState("");

  const load = useCallback(async () => {
    if (!serverId) { setRows([]); return; }
    const p = new URLSearchParams({ q });
    if (sev) p.set("severity", sev);
    try { setRows(await api(`/servers/${serverId}/findings?${p}`)); } catch (e) { setErr(errMsg(e)); }
  }, [serverId, q, sev]);

  useEffect(() => { const t = setTimeout(load, 250); return () => clearTimeout(t); }, [load]);

  async function scan() {
    setBusy(true); setErr(""); setInfo("");
    const fd = new FormData();
    fd.append("server_id", serverId);
    if (mode === "image") fd.append("image", image.trim()); else if (file) fd.append("file", file);
    try {
      const r = await api<ScanResult>("/scan/trivy", { method: "POST", body: fd });
      const c = Object.entries(r.counts_by_severity).map(([k, v]) => `${v} ${k}`).join(", ");
      setInfo(`${r.target} (${r.target_kind}): ${r.total} findings${c ? ` - ${c}` : ""}`);
      await load();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }

  const ready = serverId && !busy && (mode === "image" ? image.trim() : file);

  return (
    <div className="space-y-4">
      <div className="card space-y-3 p-3">
        <div className="flex gap-4 text-sm">
          {(["image", "file"] as const).map((m) => (
            <label key={m} className="flex items-center gap-1.5">
              <input type="radio" checked={mode === m} onChange={() => setMode(m)} /> {m === "image" ? "Docker image" : "SBOM / lockfile"}
            </label>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {mode === "image" ? (
            <input className="inp max-w-md font-mono" placeholder="nginx:1.25" value={image} onChange={(e) => setImage(e.target.value)} disabled={busy} />
          ) : (
            <label className="btn-ghost cursor-pointer">
              <FileUp size={14} /> {file ? file.name : "Choose CycloneDX/SPDX JSON or lockfile"}
              <input type="file" className="hidden" disabled={busy} onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </label>
          )}
          <button className="btn" disabled={!ready} onClick={scan}>
            {busy ? <Loader2 size={14} className="animate-spin" /> : <ScanSearch size={14} />} Scan with Trivy
          </button>
        </div>
        <p className="text-xs text-zinc-500">
          Results attach to the target server chosen below. Public registry images only. First scan downloads the Trivy DB (a few minutes).
          A scan shows what the artifact contains, not that this server runs it.
        </p>
        {!serverId && <p className="text-xs text-yellow-400">Pick a target server first.</p>}
        {busy && <p className="text-xs text-zinc-400">Scanning, please wait...</p>}
        {info && <p className="text-sm text-emerald-400">{info}</p>}
        {err && <p className="break-words whitespace-pre-wrap text-sm text-red-400">{err}</p>}
      </div>

      {serverId && (
        <>
          <div className="flex gap-2">
            <input className="inp max-w-xs" placeholder="Filter CVE / package" value={q} onChange={(e) => setQ(e.target.value)} />
            <select className="inp w-36" value={sev} onChange={(e) => setSev(e.target.value)}>
              <option value="">All severities</option>
              {["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"].map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          <div className="card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-zinc-900 text-xs uppercase text-zinc-500">
                <tr><th className="w-8 p-2" /><th className="p-2">CVE</th><th className="p-2">Severity</th><th className="p-2">Package</th><th className="p-2">Installed</th><th className="p-2">Fixed</th><th className="p-2">Target</th></tr>
              </thead>
              <tbody>
                {rows.map((f) => (
                  <tr key={f.id} className="cursor-pointer border-t border-zinc-800 hover:bg-zinc-800/40" onClick={() => toggle(f.cve_id)}>
                    <td className="p-2"><input type="checkbox" checked={sel.has(f.cve_id)} onChange={() => toggle(f.cve_id)} onClick={(e) => e.stopPropagation()} /></td>
                    <td className="whitespace-nowrap p-2 font-mono text-emerald-300">{f.cve_id}</td>
                    <td className="p-2"><span className={`rounded border px-1.5 py-0.5 text-xs ${SEV[f.severity] ?? SEV.UNKNOWN}`}>{f.severity}</span></td>
                    <td className="p-2 font-mono text-xs">{f.pkg_name}</td>
                    <td className="p-2 font-mono text-xs text-zinc-400">{f.installed_version}</td>
                    <td className="p-2 font-mono text-xs">{f.fixed_version || <span className="text-zinc-600">no fix</span>}</td>
                    <td className="max-w-48 truncate p-2 text-xs text-zinc-500" title={f.target}>{f.target}</td>
                  </tr>
                ))}
                {rows.length === 0 && <tr><td colSpan={7} className="p-6 text-center text-zinc-500">No findings for this server yet.</td></tr>}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
