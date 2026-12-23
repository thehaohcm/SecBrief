"use client";
import { useState } from "react";
import { Check, Copy, Loader2, Play, ShieldAlert } from "lucide-react";
import { VERDICT, type CveRefs, type Report } from "@/lib/api";
import { ReferencesSection } from "./references";

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // clipboard API needs a secure context; fall back when served over plain http from another host
    const t = document.createElement("textarea");
    t.value = text;
    document.body.appendChild(t);
    t.select();
    document.execCommand("copy");
    t.remove();
  }
}

export function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      className="no-print btn-ghost shrink-0 px-2 py-1 text-xs"
      onClick={async () => { await copyText(text); setDone(true); setTimeout(() => setDone(false), 1500); }}
    >
      {done ? <Check size={13} className="text-emerald-400" /> : <Copy size={13} />} {done ? "Copied" : "Copy"}
    </button>
  );
}

export function CommandBox({ command, onRun, running, runLabel, runText = "Run" }: {
  command: string; onRun?: () => void; running?: boolean; runLabel?: string; runText?: string;
}) {
  return (
    <div className="flex items-start gap-2 rounded-md border border-zinc-700 bg-black/50 p-2">
      <pre className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-xs text-emerald-300">{command}</pre>
      <CopyButton text={command} />
      {onRun && (
        <button
          className="no-print btn shrink-0 bg-emerald-600 px-2 py-1 text-xs font-semibold text-white hover:bg-emerald-500"
          disabled={running} onClick={onRun} title={runLabel}
        >
          {running ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />} {running ? "Running" : runText}
        </button>
      )}
    </div>
  );
}

export function PlainCommand({ cmd }: { cmd: string }) {
  return (
    <div className="rounded-md border border-sky-500/40 bg-sky-500/5 p-2">
      <div className="mb-1 text-[11px] font-semibold uppercase text-sky-300">Plain (Kali / no docker)</div>
      <div className="flex items-start gap-2">
        <pre className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-xs text-sky-200">{cmd}</pre>
        <CopyButton text={cmd} />
      </div>
    </div>
  );
}

export function BlockedNotice() {
  return (
    <div className="flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 p-2 text-xs text-red-300">
      <ShieldAlert size={14} className="mt-0.5 shrink-0" />
      The AI proposed a command that the safety guardrail rejected. It was NOT shown. Describe what you can see on the server, or use Force Report.
    </div>
  );
}

function List({ title, items, mono }: { title: string; items: string[]; mono?: boolean }) {
  if (!items.length) return null;
  return (
    <div>
      <h4 className="mb-1 text-xs font-semibold uppercase text-zinc-500">{title}</h4>
      <ol className="list-decimal space-y-1 pl-5 text-sm">
        {items.map((s, i) => <li key={i} className={mono ? "break-all font-mono text-xs" : "break-words"}>{s}</li>)}
      </ol>
    </div>
  );
}

export function ReportView({ r, refs = [] }: { r: Report; refs?: CveRefs[] }) {
  return (
    <div className="card space-y-4 border-emerald-500/30 p-4">
      <div className="flex items-center gap-3">
        <h3 className="font-semibold">Final report</h3>
        <span className={`rounded border px-2 py-0.5 text-sm ${VERDICT[r.verdict]}`}>{r.verdict}</span>
        <span className="text-xs text-zinc-500">AI-generated — verify before changing production.</span>
      </div>
      {r.per_cve.length > 1 && (
        <ul className="space-y-1 text-sm">
          {r.per_cve.map((c) => (
            <li key={c.cve_id}>
              <span className="font-mono text-emerald-300">{c.cve_id}</span>{" "}
              <span className={`rounded border px-1.5 text-xs ${VERDICT[c.verdict]}`}>{c.verdict}</span>{" "}
              <span className="break-words text-zinc-400">{c.note}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="break-words whitespace-pre-wrap text-sm">{r.risk_summary}</p>
      <List title="Remediation" items={r.remediation_steps} />
      <ReferencesSection refs={refs} />
    </div>
  );
}
