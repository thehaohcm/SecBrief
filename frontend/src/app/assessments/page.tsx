"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Trash2 } from "lucide-react";
import { api, errMsg, VERDICT, type Summary } from "@/lib/api";

export default function Assessments() {
  const [items, setItems] = useState<Summary[]>([]);
  const [err, setErr] = useState("");
  const load = () => api<Summary[]>("/assessments").then(setItems).catch((e) => setErr(errMsg(e)));
  useEffect(() => { load(); }, []);

  async function del(id: number) {
    if (!confirm(`Delete assessment #${id}?`)) return;
    try { await api(`/assessments/${id}`, { method: "DELETE" }); await load(); } catch (e) { setErr(errMsg(e)); }
  }

  return (
    <div className="space-y-3">
      {err && <p className="text-sm text-red-400">{err}</p>}
      <div className="card divide-y divide-zinc-800">
        {items.map((a) => (
          <div key={a.id} className="flex items-center gap-3 p-3 text-sm">
            <Link href={`/assessments/${a.id}`} className="flex-1 hover:text-emerald-300">
              <span className="font-mono text-zinc-500">#{a.id}</span> <b>{a.server_name}</b>
              <span className="ml-2 font-mono text-xs text-zinc-400">{a.cve_ids.join(", ") || (a.auto ? "auto-discovery" : "")}</span>
            </Link>
            <span className="text-xs text-zinc-500">{new Date(a.created_at).toLocaleString()}</span>
            {a.verdict
              ? <span className={`rounded border px-1.5 py-0.5 text-xs ${VERDICT[a.verdict]}`}>{a.verdict}</span>
              : <span className="rounded border border-zinc-600 px-1.5 py-0.5 text-xs text-zinc-400">running {a.turn_count}/{a.max_turns}</span>}
            <button className="text-zinc-500 hover:text-red-400" title="Delete" onClick={() => del(a.id)}><Trash2 size={14} /></button>
          </div>
        ))}
        {items.length === 0 && <p className="p-6 text-center text-zinc-500">No assessments yet. Pick CVEs and a server on the CVEs page.</p>}
      </div>
    </div>
  );
}
