"use client";
import { useState } from "react";
import { Check, Copy, FlaskConical, Loader2, Play, ShieldAlert } from "lucide-react";
import { VERDICT, type ActiveVerification, type CveRefs, type Report } from "@/lib/api";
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
      <pre className="flex-1 overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs text-emerald-300">{command}</pre>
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
        {items.map((s, i) => <li key={i} className={mono ? "font-mono text-xs" : ""}>{s}</li>)}
      </ol>
    </div>
  );
}

/** Option 1: text + Copy only. Option 2 (Run in lab) appears only when the parent says the lab gate is open. */
function ActiveVerificationSection({ items, canLab, onLabRun, labResult }: {
  items: ActiveVerification[]; canLab: boolean; onLabRun: (i: number) => void; labResult: { idx: number; text: string } | null;
}) {
  if (!items.length) return null;
  return (
    <div className="space-y-2 rounded-md border border-orange-500/40 bg-orange-500/5 p-3">
      <h4 className="flex items-center gap-2 text-xs font-semibold uppercase text-orange-300"><ShieldAlert size={14} /> ACTIVE VERIFICATION (MANUAL / LAB ONLY)</h4>
      <p className="text-xs text-orange-200/80">Do NOT run these on production. Copy and run them yourself in an isolated lab. VulnLoop never executes this section unless Active Lab Mode is enabled for a lab server.</p>
      {items.map((v, i) => (
        <div key={i} className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {v.cve_id && <span className="font-mono text-emerald-300">{v.cve_id}</span>}
            <span className="rounded border border-zinc-700 px-1.5 text-zinc-400">{v.tool}</span>
            <span className="text-zinc-300">{v.purpose}</span>
          </div>
          <CommandBox command={v.command} onRun={canLab && v.lab_runnable ? () => onLabRun(i) : undefined} runText="Run in lab"
            runLabel="Active Lab Mode: runs inside the lab server after you confirm its name" />
          {canLab && !v.lab_runnable && <p className="text-xs text-zinc-500">Not runnable here (only loopback curl probes can run). Copy it and run it manually in your lab.</p>}
          {v.note && <p className="text-xs text-zinc-500">{v.note}</p>}
          {labResult?.idx === i && (
            <pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded bg-black/50 p-2 font-mono text-xs text-zinc-300">{labResult.text}</pre>
          )}
        </div>
      ))}
    </div>
  );
}

export function ReportView({ r, refs = [], onRepro, lab }: { r: Report; refs?: CveRefs[]; onRepro?: () => void; lab?: { canLab: boolean; onRun: (i: number) => void; result: { idx: number; text: string } | null } }) {
  return (
    <div className="card space-y-4 border-emerald-500/30 p-4">
      <div className="flex items-center gap-3">
        <h3 className="font-semibold">Final report</h3>
        <span className={`rounded border px-2 py-0.5 text-sm ${VERDICT[r.verdict]}`}>{r.verdict}</span>
      </div>
      {r.per_cve.length > 1 && (
        <ul className="space-y-1 text-sm">
          {r.per_cve.map((c) => (
            <li key={c.cve_id}>
              <span className="font-mono text-emerald-300">{c.cve_id}</span>{" "}
              <span className={`rounded border px-1.5 text-xs ${VERDICT[c.verdict]}`}>{c.verdict}</span>{" "}
              <span className="text-zinc-400">{c.note}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="whitespace-pre-wrap text-sm">{r.risk_summary}</p>
      <List title="Verification (safe)" items={r.verification_steps} />
      <List title="Remediation" items={r.remediation_steps} />
      <List title="Rollback" items={r.rollback_steps} />
      {r.verdict !== "Not Vulnerable" && (
        <ActiveVerificationSection items={r.active_verification ?? []} canLab={!!lab?.canLab} onLabRun={lab?.onRun ?? (() => {})} labResult={lab?.result ?? null} />
      )}
      <ReferencesSection refs={refs} />
      {onRepro && r.verdict !== "Not Vulnerable" && (
        <div className="no-print flex flex-wrap items-center gap-2 rounded-md border border-orange-500/30 bg-orange-500/5 p-2.5">
          <button className="btn-ghost border-orange-500/40 text-orange-300" onClick={onRepro}><FlaskConical size={14} /> Generate Lab Repro Script</button>
          <span className="text-xs text-zinc-400">Text only (docker-compose + bash) for you to review and run yourself in an isolated lab. Never executed by VulnLoop.</span>
        </div>
      )}
      <p className="text-xs text-zinc-500">AI-generated. Verify against the vendor advisory and test on staging before changing production.</p>
    </div>
  );
}
