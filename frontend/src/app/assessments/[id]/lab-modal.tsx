"use client";
import { useEffect, useRef, useState } from "react";
import { Loader2, ShieldAlert } from "lucide-react";

/** Warning modal for Active Lab Mode. The confirm button only lights up when the typed text equals the server name exactly. */
export function LabModal({ serverName, command, busy, onConfirm, onCancel }: {
  serverName: string; command: string; busy: boolean; onConfirm: (typedName: string) => void; onCancel: () => void;
}) {
  const [typed, setTyped] = useState("");
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    input.current?.focus();
    const esc = (e: KeyboardEvent) => e.key === "Escape" && !busy && onCancel();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [busy, onCancel]);
  const ok = typed === serverName;

  return (
    <div className="no-print fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true" aria-labelledby="lab-title">
      <div className="card w-full max-w-lg space-y-3 border-red-500/50 p-4">
        <h3 id="lab-title" className="flex items-center gap-2 font-semibold text-red-300"><ShieldAlert size={18} /> Run active verification (Lab Active)</h3>
        <p className="text-sm text-zinc-300">
          This sends a <b>real request</b> from inside <span className="font-mono text-emerald-300">{serverName}</span>, which may change state
          or crash the service. Only continue if this is an isolated lab target with no real data. Output is shown here only, never saved.
        </p>
        <pre className="max-h-32 overflow-auto whitespace-pre-wrap break-all rounded border border-zinc-700 bg-black/50 p-2 font-mono text-xs text-emerald-300">{command}</pre>
        <label className="block text-sm text-zinc-300">
          Type the server name <span className="font-mono text-emerald-300">{serverName}</span> to confirm:
          <input ref={input} className="inp mt-1 font-mono" value={typed} onChange={(e) => setTyped(e.target.value)} disabled={busy}
            autoComplete="off" spellCheck={false} onKeyDown={(e) => e.key === "Enter" && ok && !busy && onConfirm(typed)} />
        </label>
        <div className="flex justify-end gap-2">
          <button className="btn-ghost" onClick={onCancel} disabled={busy}>Cancel</button>
          <button className="btn bg-red-600 text-white hover:bg-red-500 disabled:bg-zinc-700 disabled:text-zinc-500" disabled={!ok || busy} onClick={() => onConfirm(typed)}>
            {busy && <Loader2 size={14} className="animate-spin" />} Run in lab
          </button>
        </div>
      </div>
    </div>
  );
}
