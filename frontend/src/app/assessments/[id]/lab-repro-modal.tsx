"use client";
import { useEffect, useState } from "react";
import { AlertTriangle, Download, Loader2, RefreshCw, ShieldAlert, X } from "lucide-react";
import type { LabRepro } from "@/lib/api";
import { LabReproExtra } from "./lab-repro-extra";
import { CopyButton } from "./parts";

type Tab = "yaml" | "bash";

/** Text-only lab script viewer. There is deliberately NO "run" button: the user copies/downloads and runs it themselves in an isolated lab. */
export function LabReproModal({ cves, cveId, onCve, data, busy, error, onRefresh, onClose }: {
  cves: string[]; cveId: string; onCve: (id: string) => void; data: LabRepro | null; busy: boolean; error: string | null;
  onRefresh: () => void; onClose: () => void;
}) {
  const [tab, setTab] = useState<Tab>("yaml");
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);

  const download = () => {
    if (!data) return;
    const url = URL.createObjectURL(new Blob([data.docker_compose_yaml], { type: "text/yaml;charset=utf-8" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: "docker-compose.lab.yml" });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const text = tab === "yaml" ? data?.docker_compose_yaml : data?.repro_steps_bash;

  return (
    <div className="no-print fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true" aria-labelledby="repro-title">
      <div className="card flex max-h-[92vh] w-full max-w-4xl flex-col gap-3 overflow-hidden border-orange-500/40 p-4">
        <div className="flex items-start gap-2">
          <h3 id="repro-title" className="flex-1 font-semibold text-orange-300">Lab Repro Script <span className="font-mono text-sm text-zinc-400">{cveId}</span></h3>
          {cves.length > 1 && (
            <select className="inp w-48 text-xs" value={cveId} disabled={busy} onChange={(e) => onCve(e.target.value)} aria-label="CVE">
              {cves.map((c) => <option key={c}>{c}</option>)}
            </select>
          )}
          <button className="btn-ghost px-2 py-1" onClick={onRefresh} disabled={busy} title="Ask the AI again (ignores the 1 h cache)"><RefreshCw size={13} /> Regenerate</button>
          <button className="btn-ghost px-2 py-1" onClick={onClose} aria-label="Close"><X size={14} /></button>
        </div>

        <div role="alert" className="flex items-start gap-2 rounded-md border border-red-500/50 bg-red-500/10 p-2.5 text-sm font-semibold text-red-300">
          <ShieldAlert size={18} className="mt-0.5 shrink-0" />
          <span>Review manually before running. Never run on production or exposed hosts.
            <span className="block text-xs font-normal text-red-200/80">AI-generated text. VulnLoop has not run, pulled or downloaded anything and has no button to do so.</span></span>
        </div>

        {busy && <p className="flex items-center gap-2 text-sm text-zinc-400"><Loader2 size={14} className="animate-spin" /> Asking the AI to write the lab spec (can take a minute)...</p>}
        {error && <p className="flex items-start gap-2 whitespace-pre-wrap text-sm text-red-400"><AlertTriangle size={15} className="mt-0.5 shrink-0" />{error}</p>}

        {data && !busy && (
          <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
            <div>
              <div className="flex items-center gap-1 border-b border-zinc-800">
                {([["yaml", "docker-compose.lab.yml"], ["bash", "Repro steps (Bash)"]] as const).map(([k, label]) => (
                  <button key={k} onClick={() => setTab(k)} className={`-mb-px border-b-2 px-3 py-1.5 font-mono text-xs ${tab === k ? "border-orange-400 text-zinc-100" : "border-transparent text-zinc-500 hover:text-zinc-300"}`}>{label}</button>
                ))}
                <div className="flex-1" />
                {text && <CopyButton text={text} />}
                {tab === "yaml" && <button className="btn-ghost px-2 py-1 text-xs" onClick={download}><Download size={13} /> Download .yml</button>}
              </div>
              <pre className="max-h-80 overflow-auto whitespace-pre rounded-b bg-black/60 p-3 font-mono text-xs text-emerald-200">{text}</pre>
              {data.cached && <p className="mt-1 text-xs text-zinc-500">cached (valid 1 h); press Regenerate for a fresh version</p>}
            </div>
            <LabReproExtra data={data} />
          </div>
        )}
      </div>
    </div>
  );
}
