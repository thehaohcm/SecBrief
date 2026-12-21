"use client";
import { useEffect, useState } from "react";
import { Pencil, Plus, Trash2, X } from "lucide-react";
import { api, errMsg, json, type Fact, type Server } from "@/lib/api";

type Form = { id?: number; name: string; os: string; environment: Server["environment"]; tags: string; notes: string };
const EMPTY: Form = { name: "", os: "", environment: "dev", tags: "", notes: "" };
const ENV_COLOR = { prod: "text-red-300 border-red-500/40", staging: "text-yellow-300 border-yellow-500/40", dev: "text-sky-300 border-sky-500/40" };

export default function ServersPage() {
  const [servers, setServers] = useState<Server[]>([]);
  const [form, setForm] = useState<Form | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const [facts, setFacts] = useState<Fact[]>([]);
  const [fk, setFk] = useState("");
  const [fv, setFv] = useState("");
  const [err, setErr] = useState("");

  const load = () => api<Server[]>("/servers").then(setServers).catch((e) => setErr(errMsg(e)));
  useEffect(() => { load(); }, []);

  async function loadFacts(id: number) {
    setOpen(id);
    try { setFacts(await api(`/servers/${id}/facts`)); } catch (e) { setErr(errMsg(e)); }
  }

  async function save() {
    if (!form) return;
    setErr("");
    const body = { name: form.name.trim(), os: form.os, environment: form.environment, notes: form.notes, tags: form.tags.split(",").map((t) => t.trim()).filter(Boolean) };
    try {
      await api(form.id ? `/servers/${form.id}` : "/servers", json(form.id ? "PUT" : "POST", body));
      setForm(null);
      await load();
    } catch (e) { setErr(errMsg(e)); }
  }

  async function del(s: Server) {
    if (!confirm(`Delete ${s.name} and all its facts?`)) return;
    try { await api(`/servers/${s.id}`, { method: "DELETE" }); if (open === s.id) setOpen(null); await load(); } catch (e) { setErr(errMsg(e)); }
  }

  async function addFact() {
    if (open == null || !fk.trim() || !fv.trim()) return;
    try { await api(`/servers/${open}/facts`, json("POST", { key: fk, value: fv })); setFk(""); setFv(""); await loadFacts(open); } catch (e) { setErr(errMsg(e)); }
  }

  async function delFact(id: number) {
    if (open == null) return;
    try { await api(`/servers/${open}/facts/${id}`, { method: "DELETE" }); await loadFacts(open); } catch (e) { setErr(errMsg(e)); }
  }

  const set = (p: Partial<Form>) => setForm((f) => (f ? { ...f, ...p } : f));
  const cur = servers.find((s) => s.id === open);

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h1 className="text-lg font-semibold">Servers</h1>
          <button className="btn" onClick={() => setForm(EMPTY)}><Plus size={14} /> Add server</button>
        </div>
        {err && <p className="text-sm text-red-400">{err}</p>}

        {form && (
          <div className="card space-y-2 p-3">
            <div className="grid grid-cols-2 gap-2">
              <input className="inp" placeholder="Name *" value={form.name} onChange={(e) => set({ name: e.target.value })} />
              <input className="inp" placeholder="OS (e.g. Ubuntu 22.04)" value={form.os} onChange={(e) => set({ os: e.target.value })} />
              <select className="inp" value={form.environment} onChange={(e) => set({ environment: e.target.value as Form["environment"] })}>
                <option>prod</option><option>staging</option><option>dev</option>
              </select>
              <input className="inp" placeholder="tags, comma separated" value={form.tags} onChange={(e) => set({ tags: e.target.value })} />
            </div>
            <textarea className="inp" rows={2} placeholder="Notes" value={form.notes} onChange={(e) => set({ notes: e.target.value })} />
            <div className="flex gap-2">
              <button className="btn" disabled={!form.name.trim()} onClick={save}>Save</button>
              <button className="btn-ghost" onClick={() => setForm(null)}>Cancel</button>
            </div>
          </div>
        )}

        <div className="card divide-y divide-zinc-800">
          {servers.map((s) => (
            <div key={s.id} className={`flex items-center gap-2 p-3 text-sm ${open === s.id ? "bg-zinc-800/50" : ""}`}>
              <button className="flex-1 text-left" onClick={() => loadFacts(s.id)}>
                <b>{s.name}</b> <span className={`ml-1 rounded border px-1.5 text-xs ${ENV_COLOR[s.environment]}`}>{s.environment}</span>
                <div className="text-xs text-zinc-500">{s.os || "OS unknown"} {s.tags.map((t) => `#${t}`).join(" ")}</div>
              </button>
              <button className="text-zinc-500 hover:text-zinc-200" title="Edit" onClick={() => setForm({ ...s, tags: s.tags.join(", ") })}><Pencil size={14} /></button>
              <button className="text-zinc-500 hover:text-red-400" title="Delete" onClick={() => del(s)}><Trash2 size={14} /></button>
            </div>
          ))}
          {servers.length === 0 && <p className="p-6 text-center text-zinc-500">No servers yet.</p>}
        </div>
      </div>

      <div className="space-y-3">
        <h2 className="text-lg font-semibold">Facts {cur && <span className="text-sm font-normal text-zinc-500">- {cur.name}</span>}</h2>
        {cur ? (
          <div className="card p-3">
            <div className="mb-3 flex gap-2">
              <input className="inp font-mono" placeholder="key (pkg.openssl.version)" value={fk} onChange={(e) => setFk(e.target.value)} />
              <input className="inp" placeholder="value" value={fv} onChange={(e) => setFv(e.target.value)} onKeyDown={(e) => e.key === "Enter" && addFact()} />
              <button className="btn" onClick={addFact}><Plus size={14} /></button>
            </div>
            <div className="divide-y divide-zinc-800 text-sm">
              {facts.map((f) => (
                <div key={f.id} className="flex items-start gap-2 py-1.5">
                  <span className="w-1/3 break-all font-mono text-xs text-emerald-300">{f.key}</span>
                  <span className="flex-1 break-all">{f.value}</span>
                  <span className="whitespace-nowrap text-xs text-zinc-600">{f.collected_at.slice(0, 10)}</span>
                  <button className="text-zinc-500 hover:text-red-400" onClick={() => delFact(f.id)}><X size={13} /></button>
                </div>
              ))}
              {facts.length === 0 && <p className="py-4 text-center text-zinc-500">No facts. They are added automatically during assessments.</p>}
            </div>
          </div>
        ) : <p className="text-sm text-zinc-500">Select a server to see its facts.</p>}
      </div>
    </div>
  );
}
