"use client";
import { useEffect, useState } from "react";
import { CheckCircle2, Loader2, Plug, XCircle } from "lucide-react";
import { api, errMsg, guard, json, type ConnTest, type Server } from "@/lib/api";
import { ConnFields, toForm, type Form, type Health } from "./conn-fields";

export function ServerForm({ initial, onSaved, onClose }: { initial: Form; onSaved: () => void; onClose: () => void }) {
  const [f, setF] = useState<Form>(initial);
  const [dirty, setDirty] = useState(!initial.id);
  const [busy, setBusy] = useState<"" | "save" | "test">("");
  const [err, setErr] = useState("");
  const [test, setTest] = useState<ConnTest | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  useEffect(() => { api<Health>("/health").then(setHealth).catch(() => {}); }, []);

  const set = (p: Partial<Form>) => { setF((x) => ({ ...x, ...p })); setDirty(true); setTest(null); };
  const ssh = f.connection_type === "ssh";
  const dock = f.connection_type === "local_docker";

  async function save() {
    setBusy("save"); setErr("");
    const body = {
      name: f.name.trim(), os: f.os, environment: f.environment, notes: f.notes,
      tags: f.tags.split(",").map((t) => t.trim()).filter(Boolean), connection_type: f.connection_type,
      container_name: dock ? f.container_name.trim() : null,
      ssh_host: ssh ? f.ssh_host.trim() : null, ssh_port: Number(f.ssh_port) || 22, ssh_user: ssh ? f.ssh_user.trim() : null,
      ssh_auth_type: ssh ? f.ssh_auth_type : null, ssh_secret: ssh && f.ssh_secret.trim() ? f.ssh_secret : null,
    };
    try {
      const s = await api<Server>(f.id ? `/servers/${f.id}` : "/servers", json(f.id ? "PUT" : "POST", body));
      setF(toForm(s));  // stay open in edit mode (Test uses saved settings); secret box cleared, server only reports has_secret
      setDirty(false); setTest(null);
      onSaved();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(""); }
  }

  async function runTest() {
    setBusy("test"); setErr(""); setTest(null);
    try {
      const t = await api<ConnTest>(`/servers/${f.id}/test-connection`, guard("POST"));
      setTest(t);
      if (t.fingerprint) setF((x) => ({ ...x, fingerprint: t.fingerprint }));
      onSaved();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(""); }
  }

  async function resetKey() {
    if (!confirm("Forget the pinned SSH host key? The next Test will pin whatever key the server presents.")) return;
    try {
      await api(`/servers/${f.id}/ssh-host-key`, guard("DELETE"));
      setF((x) => ({ ...x, fingerprint: null })); setTest(null); onSaved();
    } catch (e) { setErr(errMsg(e)); }
  }

  return (
    <div className="card space-y-2 p-3">
      <div className="grid grid-cols-2 gap-2">
        <input className="inp" placeholder="Name *" value={f.name} onChange={(e) => set({ name: e.target.value })} />
        <input className="inp" placeholder="OS (e.g. Ubuntu 22.04)" value={f.os} onChange={(e) => set({ os: e.target.value })} />
        <select className="inp" value={f.environment} onChange={(e) => set({ environment: e.target.value as Form["environment"] })}>
          <option>prod</option><option>staging</option><option>dev</option><option value="lab">lab (isolated test target)</option>
        </select>
        <input className="inp" placeholder="tags, comma separated" value={f.tags} onChange={(e) => set({ tags: e.target.value })} />
      </div>
      <textarea className="inp" rows={2} placeholder="Notes" value={f.notes} onChange={(e) => set({ notes: e.target.value })} />

      <div className="space-y-2 rounded-md border border-zinc-800 p-2">
        <ConnFields f={f} set={set} health={health} onResetKey={resetKey} />
        {(ssh || dock) && (
          <div className="flex flex-wrap items-center gap-2">
            <button className="btn-ghost" disabled={!f.id || dirty || busy !== ""} onClick={runTest}
              title={!f.id || dirty ? "Save first: the test uses the saved settings" : ""}>
              {busy === "test" ? <Loader2 size={14} className="animate-spin" /> : <Plug size={14} />} Test connection (saved settings)
            </button>
            {test && (
              <span className={`flex items-center gap-1 text-xs ${test.ok ? "text-emerald-400" : "text-red-400"}`}>
                {test.ok ? <CheckCircle2 size={14} /> : <XCircle size={14} />} {test.message}
              </span>
            )}
          </div>
        )}
      </div>

      {err && <p className="break-words whitespace-pre-wrap text-sm text-red-400">{err}</p>}
      <div className="flex gap-2">
        <button className="btn" disabled={!f.name.trim() || busy !== "" || !dirty} onClick={save}>
          {busy === "save" && <Loader2 size={14} className="animate-spin" />} Save
        </button>
        <button className="btn-ghost" onClick={onClose}>{dirty ? "Cancel" : "Close"}</button>
      </div>
    </div>
  );
}
