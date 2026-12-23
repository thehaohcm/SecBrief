"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Crosshair, Pencil, Plus, Trash2 } from "lucide-react";
import { api, errMsg, json, type Assessment, type Server } from "@/lib/api";
import { EMPTY, toForm, type Form } from "./conn-fields";
import { ServerForm } from "./server-form";

const ENV_COLOR = { prod: "text-red-300 border-red-500/40", staging: "text-yellow-300 border-yellow-500/40", lab: "text-fuchsia-300 border-fuchsia-500/40", dev: "text-sky-300 border-sky-500/40" };

export default function ServersPage() {
  const router = useRouter();
  const [servers, setServers] = useState<Server[]>([]);
  const [form, setForm] = useState<Form | null>(null);
  const [err, setErr] = useState("");

  const load = () => api<Server[]>("/servers").then(setServers).catch((e) => setErr(errMsg(e)));
  useEffect(() => { load(); }, []);

  async function del(s: Server) {
    if (!confirm(`Delete ${s.name} and all its facts?`)) return;
    try { await api(`/servers/${s.id}`, { method: "DELETE" }); await load(); } catch (e) { setErr(errMsg(e)); }
  }

  // One click: no CVE to pick. The AI maps the target, CVEs are matched from its facts (NVD), then it can attack it.
  async function autoPentest(s: Server) {
    try {
      const a = await api<Assessment>("/assessments", json("POST", { server_id: s.id, cve_ids: [], auto: true }));
      router.push(`/assessments/${a.id}`);
    } catch (e) { setErr(errMsg(e)); }
  }

  return (
    <div className="max-w-3xl space-y-3">
      <div className="flex items-center justify-between">
        <h1 className="text-lg font-semibold">Servers</h1>
        <button className="btn" onClick={() => setForm(EMPTY)}><Plus size={14} /> Add server</button>
      </div>
      {err && <p className="text-sm text-red-400">{err}</p>}

      {form && <ServerForm key={form.id ?? "new"} initial={form} onSaved={load} onClose={() => setForm(null)} />}

      <div className="card divide-y divide-zinc-800">
        {servers.map((s) => (
          <div key={s.id} className="flex items-center gap-2 p-3 text-sm">
            <div className="flex-1">
              <b>{s.name}</b> <span className={`ml-1 rounded border px-1.5 text-xs ${ENV_COLOR[s.environment]}`}>{s.environment}</span>
              <div className="text-xs text-zinc-500">{s.os || "OS unknown"} {s.tags.map((t) => `#${t}`).join(" ")}{s.connection_type !== "manual" && <span className="ml-2 rounded border border-emerald-500/30 px-1 text-emerald-400">{s.connection_type === "ssh" ? `ssh ${s.ssh_user}@${s.ssh_host}` : `docker ${s.container_name}`}</span>}</div>
            </div>
            <button className="text-zinc-500 hover:text-red-300" title="Auto pentest: no CVE needed, the AI maps the target then attacks it" onClick={() => autoPentest(s)}><Crosshair size={14} /></button>
            <button className="text-zinc-500 hover:text-zinc-200" title="Edit" onClick={() => setForm(toForm(s))}><Pencil size={14} /></button>
            <button className="text-zinc-500 hover:text-red-400" title="Delete" onClick={() => del(s)}><Trash2 size={14} /></button>
          </div>
        ))}
        {servers.length === 0 && <p className="p-6 text-center text-zinc-500">No servers yet. Add the machine or container you want to triage.</p>}
      </div>
    </div>
  );
}
