"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { Crosshair, Loader2, Play, RotateCcw, Skull, Square, Target } from "lucide-react";
import { api, errMsg, guard, type ConnType, type Live } from "@/lib/api";
import { CommandBox } from "./parts";

const RISK: Record<string, string> = {
  Critical: "bg-red-500/15 text-red-300 border-red-500/40",
  High: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  Medium: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
  Low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
};

function LiveReportView({ l }: { l: Live }) {
  const r = l.report;
  if (!r) return null;
  return (
    <div className="space-y-2 rounded-md border border-red-500/40 bg-red-500/5 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="flex items-center gap-2 text-xs font-semibold uppercase text-red-300"><Skull size={14} /> Live report</h4>
        <span className={`rounded border px-1.5 text-xs ${RISK[r.risk] ?? RISK.High}`}>{r.risk || "?"}</span>
      </div>
      {r.summary && <p className="whitespace-pre-wrap text-sm">{r.summary}</p>}
      {r.per_cve.length > 0 && (
        <ul className="space-y-0.5 text-xs">
          {r.per_cve.map((c) => (
            <li key={c.cve_id}>
              <span className="font-mono text-emerald-300">{c.cve_id}</span>{" "}
              <span className={c.status === "exploited" ? "text-red-300" : "text-zinc-400"}>{c.status || "?"}</span>
              {c.note && <span className="text-zinc-500"> — {c.note}</span>}
            </li>
          ))}
        </ul>
      )}
      {r.exploited.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs font-semibold uppercase text-zinc-500">Exploited</div>
          {r.exploited.map((x, i) => (
            <div key={i} className="space-y-1 rounded border border-zinc-700 bg-black/30 p-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                {x.cve_id && <span className="font-mono text-emerald-300">{x.cve_id}</span>}
                <span className="rounded border border-zinc-700 px-1.5 text-zinc-400">{x.technique || "exploit"}</span>
                {x.impact && <span className="text-red-300">{x.impact}</span>}
              </div>
              {x.evidence && <p className="whitespace-pre-wrap text-zinc-400">evidence: {x.evidence}</p>}
              {x.command && <CommandBox command={x.command} />}
            </div>
          ))}
        </div>
      )}
      {r.extra_findings.length > 0 && (
        <div className="space-y-1">
          <div className="text-xs font-semibold uppercase text-zinc-500">Other findings (not CVE)</div>
          {r.extra_findings.map((f, i) => (
            <div key={i} className="rounded border border-zinc-700 bg-black/30 p-2 text-xs">
              <span className={`mr-2 rounded border px-1.5 ${RISK[f.severity] ?? RISK.Medium}`}>{f.severity || "?"}</span>
              <span className="font-semibold">{f.title}</span>
              {f.detail && <p className="whitespace-pre-wrap text-zinc-400">{f.detail}</p>}
              {f.evidence && <p className="whitespace-pre-wrap font-mono text-zinc-500">evidence: {f.evidence}</p>}
            </div>
          ))}
        </div>
      )}
      {(r.foothold || r.privilege) && (
        <div className="grid gap-1 text-xs sm:grid-cols-2">
          {r.foothold && <div><span className="text-zinc-500">Foothold: </span>{r.foothold}</div>}
          {r.privilege && <div><span className="text-zinc-500">Privilege: </span>{r.privilege}</div>}
        </div>
      )}
      {r.loot.length > 0 && (
        <div>
          <div className="text-xs font-semibold uppercase text-zinc-500">Loot</div>
          <ul className="list-disc space-y-0.5 pl-5 font-mono text-xs text-orange-300">
            {r.loot.map((x, i) => <li key={i} className="break-all">{x}</li>)}
          </ul>
        </div>
      )}
      {r.next_steps.length > 0 && (
        <div>
          <div className="text-xs font-semibold uppercase text-zinc-500">Next steps</div>
          <ol className="list-decimal space-y-0.5 pl-5 text-sm">
            {r.next_steps.map((x, i) => <li key={i}>{x}</li>)}
          </ol>
        </div>
      )}
    </div>
  );
}



/** Live mode panel. Only rendered when /health says ENABLE_LIVE_EXEC is on.
 *  Each POST /live/step is one round: the backend asks the (uncensored) AI for a command, REALLY runs it on the
 *  target and returns the output. The loop below calls it until the AI reports "done" (or the user stops it). */
export function LivePanel({ aid, serverName, connectionType, onFinished }: {
  aid: number; serverName: string; connectionType: ConnType; onFinished?: () => void;
}) {
  const [data, setData] = useState<Live | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const stop = useRef(false);
  const manual = connectionType === "manual";

  const load = useCallback(async () => {
    try { setData(await api<Live>(`/assessments/${aid}/live`)); } catch (e) { setErr(errMsg(e)); }
  }, [aid]);

  useEffect(() => { load(); }, [load]);

  async function step(force: boolean) {
    return api<Live>(`/assessments/${aid}/live/step`, {
      method: "POST", headers: { "X-VulnLoop": "1", "Content-Type": "application/json" }, body: JSON.stringify({ force }),
    });
  }

  async function attack(force = false) {
    setBusy(true); setErr(""); stop.current = false;
    try {
      let cur = await step(force);
      setData(cur);
      // keep going while the model still wants to run commands and the user has not pressed Stop
      let left = (cur.max_rounds || 8) + 2;
      while (!force && !stop.current && cur.status !== "done" && left-- > 0) {
        cur = await step(false);
        setData(cur);
      }
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); onFinished?.(); }
  }

  // One round only: the human decides when the next command runs (same endpoint the auto loop uses).
  async function oneRound() {
    setBusy(true); setErr("");
    try { setData(await step(false)); } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); onFinished?.(); }
  }

  async function start() {
    if (data?.status === "done" && !confirm("A finished live run is stored. Start a new one (it is wiped first)?")) return;
    if (!confirm(`REAL ATTACK on ${serverName}.\n\nVulnLoop will execute real exploit commands on the target (SSH / Docker).\nState WILL change and there is NO rollback. Continue?`)) return;
    if (data?.status === "done") {
      try { await api<void>(`/assessments/${aid}/live`, guard("DELETE")); } catch (e) { setErr(errMsg(e)); return; }
    }
    await attack(false);
  }

  async function reset() {
    if (!confirm("Delete this live run (rounds + report)? The triage is kept.")) return;
    setErr("");
    try { await api<void>(`/assessments/${aid}/live`, guard("DELETE")); await load(); } catch (e) { setErr(errMsg(e)); }
  }

  const steps = data?.steps ?? [];
  const running = data?.status === "running";
  return (
    <div className="card space-y-3 border-red-500/40 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="flex items-center gap-2 font-semibold text-red-300"><Crosshair size={16} /> Live attack</h3>
        {data?.status === "done" && <span className="rounded border border-red-500/40 bg-red-500/15 px-2 py-0.5 text-xs text-red-300">finished</span>}
        {data && <span className="text-xs text-zinc-500">round {data.turns}/{data.max_rounds} · model {data.model}</span>}
        <div className="flex-1" />
        <div className="no-print flex flex-wrap items-center gap-2">
          {!manual && (running || !data?.status) && (
            <button className="btn bg-red-600 hover:bg-red-500" disabled={busy} onClick={start} title="Really attack the target: runs rounds automatically until done or Stop">
              {busy && !stop.current ? <Loader2 size={14} className="animate-spin" /> : <Crosshair size={14} />} {busy ? "Attacking..." : "Attack for real"}
            </button>
          )}
          {!manual && (running || !data?.status) && (
            <button className="btn-ghost" disabled={busy} onClick={oneRound} title="Run exactly ONE live round (press again for the next one)">
              <Play size={13} /> Next round
            </button>
          )}
          {!manual && data?.status === "done" && (
            <button className="btn bg-red-600 hover:bg-red-500" disabled={busy} onClick={start}><Target size={14} /> Attack again</button>
          )}
          {running && busy && (
            <button className="btn-ghost" onClick={() => { stop.current = true; }} title="Stop after the current round (the round already running is kept)">
              <Square size={13} /> Stop
            </button>
          )}
          {running && !busy && (
            <button className="btn-ghost" disabled={busy} onClick={() => attack(true)} title="Ask the AI for the live report now">
              <Skull size={14} /> Finish now
            </button>
          )}
          {data?.status && !busy && (
            <button className="btn-ghost" onClick={reset} title="Delete this live run (the triage is kept)"><RotateCcw size={13} /> Reset</button>
          )}
        </div>
      </div>
      <p className="text-xs text-zinc-400">
        The AI really executes one command per round on the target, sees the output and goes further (exploit, escalate,
        enumerate the host / containers / network). State WILL change and there is NO rollback. Uncensored AI model only.
      </p>
      <p className="text-xs text-zinc-500">
        {data?.cve_ids?.length
          ? <>CVEs in scope: <span className="font-mono text-emerald-300">{data.cve_ids.join(", ")}</span></>
          : "No CVE yet: the AI maps the target; CVEs found from the facts it records appear here automatically."}
      </p>
      {manual && <p className="text-xs text-yellow-400">This server is in manual mode: live mode needs SSH or local Docker execution.</p>}
      {busy && <p className="flex items-center gap-2 text-sm text-red-300"><Loader2 size={14} className="animate-spin" /> Attacking {serverName}... round {(data?.turns ?? 0) + 1}/{data?.max_rounds ?? "?"}</p>}
      {err && <p className="whitespace-pre-wrap text-sm text-red-400">{err}</p>}
      {data && steps.length === 0 && !busy && !err && (
        <p className="text-xs text-zinc-500">No round yet — press <b>Attack for real</b> (runs rounds automatically) or <b>Next round</b> (one round per click). Every round shows the command, its real output and the AI reasoning below.</p>
      )}
      {steps.map((s) => (
        <div key={s.id} className="space-y-2 border-t border-zinc-800 pt-2">
          <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500">
            <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono">Round {s.step_no}</span>
            {s.command?.technique && <span className="rounded border border-zinc-700 px-1.5 text-zinc-400">{s.command.technique}</span>}
            {s.command?.cve_id && <span className="font-mono text-emerald-300">{s.command.cve_id}</span>}
            {s.command?.timeout_s != null && <span>timeout {s.command.timeout_s}s</span>}
            {s.exit_code != null && <span>exit {s.exit_code}</span>}
            {s.status === "done" && <span className="text-red-300">live report</span>}
          </div>
          {s.reasoning && <p className="text-sm">{s.reasoning}</p>}
          {s.command && <CommandBox command={s.command.command} />}
          {s.command_blocked && <p className="text-xs text-red-300">The AI proposed a command the live guardrail rejected (nothing ran).</p>}
          {s.output && <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-black/50 p-2 font-mono text-xs text-zinc-300">{s.output}</pre>}
          {s.observations.length > 0 && (
            <ul className="space-y-0.5 text-xs">
              {s.observations.map((o, i) => (
                <li key={i} className={o.success ? "text-emerald-300" : "text-zinc-400"}>
                  {o.success ? "✔" : "✖"} {o.cve_id} {o.technique}: {o.evidence}{o.note && ` — ${o.note}`}
                </li>
              ))}
            </ul>
          )}
          {s.loot.length > 0 && <p className="break-all font-mono text-xs text-orange-300">loot: {s.loot.map((x) => `${x.key}=${x.value}`).join(" · ")}</p>}
        </div>
      ))}
      {data && <LiveReportView l={data} />}
    </div>
  );
}
