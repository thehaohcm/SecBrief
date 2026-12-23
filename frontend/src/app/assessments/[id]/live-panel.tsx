"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { CheckCircle2, Crosshair, Download, Loader2, Play, PlusCircle, RotateCcw, Skull, Square, Target } from "lucide-react";
import { api, errMsg, exportUrl, guard, type ConnType, type Live, type LiveLoot, type LiveProgress, type LiveStep } from "@/lib/api";
import { CommandBox, PlainCommand } from "./parts";

const RISK: Record<string, string> = {
  Critical: "bg-red-500/15 text-red-300 border-red-500/40",
  High: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  Medium: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
  Low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
};

/** Step-by-step reproduction written by the AI for an exploited CVE / a finding (the human can replay them). */
function ReproSteps({ steps, title = "Steps to reproduce" }: { steps?: string[]; title?: string }) {
  if (!steps?.length) return null;
  return (
    <div className="w-full">
      <div className="mb-1 text-xs font-semibold uppercase text-zinc-500">{title}</div>
      <ol className="list-decimal space-y-0.5 pl-5 text-zinc-200">
        {steps.map((st, i) => <li key={i} className="whitespace-pre-wrap break-words">{st}</li>)}
      </ol>
    </div>
  );
}

/**
 * Attack steps of an exploited CVE / finding: the AI-written `steps`, or rebuilt from command + evidence so even an
 * older report (written before the `steps` field existed) still shows a readable how-to-attack guide.
 */
function attackSteps(x: { steps?: string[]; command?: string; evidence?: string; impact?: string }): string[] {
  if (x.steps?.length) return x.steps;
  return [
    x.command ? `Run: ${x.command}` : "",
    x.evidence ? `Check the output shows: ${x.evidence}` : "",
    x.impact ? `Impact: ${x.impact}` : "",
  ].filter(Boolean);
}

function LiveReportView({ l }: { l: Live }) {
  const r = l.report;
  if (!r) return null;
  // One consolidated how-to-attack guide for the human reader (exploited CVEs + extra findings).
  const guides = [
    ...r.exploited.map((x) => ({
      title: `${x.cve_id || x.technique || "exploit"}${x.technique ? ` — ${x.technique}` : ""}`,
      steps: attackSteps(x),
    })),
    ...r.extra_findings.map((f) => ({ title: f.title || "finding", steps: attackSteps(f) })),
  ].filter((g) => g.steps.length > 0);
  return (
    <div className="space-y-2 rounded-md border border-red-500/40 bg-red-500/5 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="flex items-center gap-2 text-xs font-semibold uppercase text-red-300"><Skull size={14} /> Live report</h4>
        <span className={`rounded border px-1.5 text-xs ${RISK[r.risk] ?? RISK.High}`}>{r.risk || "?"}</span>
      </div>
      {r.summary && <p className="break-words whitespace-pre-wrap text-sm">{r.summary}</p>}
      {r.per_cve.length > 0 && (
        <ul className="space-y-0.5 text-xs">
          {r.per_cve.map((c) => (
            <li key={c.cve_id}>
              <span className="font-mono text-emerald-300">{c.cve_id}</span>{" "}
              <span className={c.status === "exploited" ? "text-red-300" : "text-zinc-400"}>{c.status || "?"}</span>
              {c.note && <span className="break-words text-zinc-500"> — {c.note}</span>}
            </li>
          ))}
        </ul>
      )}
      {guides.length > 0 && (
        <div className="space-y-2 rounded-md border border-emerald-500/40 bg-emerald-500/10 p-2">
          <div className="text-xs font-semibold uppercase text-emerald-300">How to attack (step-by-step)</div>
          {guides.map((g, i) => (
            <div key={i} className="space-y-1">
              <div className="break-words text-xs font-semibold text-zinc-200">{g.title}</div>
              <ol className="list-decimal space-y-0.5 pl-5 text-xs text-zinc-200">
                {g.steps.map((s, j) => <li key={j} className="whitespace-pre-wrap break-words">{s}</li>)}
              </ol>
            </div>
          ))}
        </div>
      )}
      {r.exploited.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs font-semibold uppercase text-zinc-500">Exploited</div>
          {r.exploited.map((x, i) => (
            <div key={i} className="space-y-1 rounded border border-zinc-700 bg-black/30 p-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                {x.cve_id && <span className="font-mono text-emerald-300">{x.cve_id}</span>}
                <span className="rounded border border-zinc-700 px-1.5 text-zinc-400">{x.technique || "exploit"}</span>
                {x.impact && <span className="break-words text-red-300">{x.impact}</span>}
              </div>
              {x.evidence && <p className="break-words whitespace-pre-wrap text-zinc-400">evidence: {x.evidence}</p>}
              <ReproSteps steps={attackSteps(x)} title={`How to attack ${x.cve_id || x.technique || "the exploit"}`} />
              {x.command && <CommandBox command={x.command} />}
              {x.command_plain && <PlainCommand cmd={x.command_plain} />}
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
              <span className="break-words font-semibold">{f.title}</span>
              {f.detail && <p className="break-words whitespace-pre-wrap text-zinc-400">{f.detail}</p>}
              {f.evidence && <p className="break-words whitespace-pre-wrap font-mono text-zinc-500">evidence: {f.evidence}</p>}
              <ReproSteps steps={attackSteps(f)} title={`How to attack: ${f.title || "finding"}`} />
            </div>
          ))}
        </div>
      )}
      {(r.foothold || r.privilege) && (
        <div className="grid gap-1 text-xs sm:grid-cols-2">
          {r.foothold && <div className="break-words"><span className="text-zinc-500">Foothold: </span>{r.foothold}</div>}
          {r.privilege && <div className="break-words"><span className="text-zinc-500">Privilege: </span>{r.privilege}</div>}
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
            {r.next_steps.map((x, i) => <li key={i} className="break-words">{x}</li>)}
          </ol>
        </div>
      )}
    </div>
  );
}



/** Everything the attack has collected so far: evidence (observations), loot and target facts - the raw material the
 *  live report is built from. Shown while the attack runs so the user sees what is being gained. */
function CollectedSoFar({ steps }: { steps: LiveStep[] }) {
  const obs = steps.flatMap((s) => (s.observations ?? []).map((o) => ({ round: s.step_no, ...o })));
  const uniq = (xs: LiveLoot[]) => [...new Map(xs.map((x) => [`${x.key}=${x.value}`, x])).values()];
  const loot = uniq(steps.flatMap((s) => s.loot ?? []));
  const facts = uniq(steps.flatMap((s) => s.facts ?? []));
  if (!obs.length && !loot.length && !facts.length) return null;
  return (
    <div className="space-y-1 rounded-md border border-sky-500/40 bg-sky-500/5 p-2 text-xs">
      <div className="font-semibold uppercase text-sky-300">Collected so far (feeds the live report)</div>
      {obs.length > 0 && (
        <ul className="space-y-0.5">
          {obs.map((o, i) => (
            <li key={i} className={`break-words ${o.success ? "text-emerald-300" : "text-zinc-400"}`}>
              {o.success ? "✔" : "✖"} <span className="font-mono">{o.cve_id || "-"}</span> {o.technique} (round {o.round}): {o.evidence}
              {o.note && <span className="text-zinc-500"> — {o.note}</span>}
            </li>
          ))}
        </ul>
      )}
      {loot.length > 0 && (
        <div className="break-all font-mono text-orange-300">loot: {loot.map((x) => `${x.key}=${x.value}`).join(" · ")}</div>
      )}
      {facts.length > 0 && (
        <div className="break-all font-mono text-sky-300">facts: {facts.map((x) => `${x.key}=${x.value}`).join(" · ")}</div>
      )}
    </div>
  );
}

/** Live mode panel. Only rendered when /health says ENABLE_LIVE_EXEC is on.
 *  Each POST /live/step is one round: the backend asks the (uncensored) AI for a command, REALLY runs it on the
 *  target and returns the output. The loop below calls it until the AI reports "done" (or the user stops it). */
export function LivePanel({ aid, serverName, connectionType, onFinished, autoStart = false }: {
  aid: number; serverName: string; connectionType: ConnType; onFinished?: () => void; autoStart?: boolean;
}) {
  const [data, setData] = useState<Live | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const stop = useRef(false);
  const [stopping, setStopping] = useState(false);  // Stop pressed: show feedback + disable it while the round finishes
  const manual = connectionType === "manual";

  const load = useCallback(async () => {
    try { setData(await api<Live>(`/assessments/${aid}/live`)); setErr(""); } catch (e) { setErr(errMsg(e)); }
  }, [aid]);

  useEffect(() => { load(); }, [load]);

  // A backend restart (docker compose up -d --build) breaks the in-flight fetch and the panel would stay stuck on
  // "Cannot reach backend ...": keep polling until the backend answers again, then clear the error.
  const offline = err.startsWith("Cannot reach backend");
  useEffect(() => {
    if (busy || !offline) return;
    const t = setInterval(async () => {
      try {
        setData(await api<Live>(`/assessments/${aid}/live`));
        setErr("");
        onFinished?.();
      } catch { /* backend still down */ }
    }, 3000);
    return () => clearInterval(t);
  }, [busy, offline, aid, onFinished]);

  // POST /live/step blocks for the whole round (AI call + real command execution). Poll the backend while busy so
  // the user sees the LIVE LOG of the round in progress: AI thinking -> command being executed -> saving.
  const [prog, setProg] = useState<LiveProgress | null>(null);
  const [elapsed, setElapsed] = useState(0);
  const since = useRef(0);
  useEffect(() => {
    if (!busy) { setProg(null); setElapsed(0); return; }
    since.current = Date.now();
    let alive = true;
    const poll = () => api<LiveProgress>(`/assessments/${aid}/live/progress`)
      .then((p) => { if (alive) setProg(p); }).catch(() => {});
    const tick = () => setElapsed(Math.floor((Date.now() - since.current) / 1000));
    poll(); tick();
    const t = setInterval(() => { poll(); tick(); }, 1000);
    return () => { alive = false; clearInterval(t); };
  }, [busy, aid]);
  const phaseText = prog?.phase === "executing" ? `running the command on ${serverName}`
    : prog?.phase === "saving" ? "saving the round"
    : "AI is choosing the next command";

  // Auto-scroll: the panel behaves like a console and follows the attack. It only forces the scroll while the user is
  // at the bottom (so reading an earlier round is not interrupted); pressing Attack / Next round re-pins to the bottom.
  const endRef = useRef<HTMLDivElement>(null);
  const pinned = useRef(true);
  useEffect(() => {
    const onScroll = () => {
      pinned.current = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 140;
    };
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);
  useEffect(() => {
    if (pinned.current) endRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [data?.steps.length, busy, prog?.round, prog?.phase, prog?.command, data?.status]);

  async function step(force: boolean) {
    return api<Live>(`/assessments/${aid}/live/step`, {
      method: "POST", headers: { "X-VulnLoop": "1", "Content-Type": "application/json" }, body: JSON.stringify({ force }),
    });
  }

  async function attack(force = false) {
    setBusy(true); setErr(""); stop.current = false; setStopping(false); pinned.current = true;  // follow from the bottom
    try {
      let cur = await step(force);
      setData(cur); onFinished?.();  // parent reloads facts/cves after every round (auto-discovered CVEs show up)
      // keep going while the model still wants to run commands and the user has not pressed Stop
      let left = (cur.max_rounds || 8) + 2;
      while (!force && !stop.current && cur.status !== "done" && left-- > 0) {
        cur = await step(false);
        setData(cur); onFinished?.();
      }
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); setStopping(false); onFinished?.(); }
  }

  // Stop: tell the backend (the round in flight will skip the command the AI is choosing) and stop the loop after the
  // round that is already executing. Feedback is immediate: the button shows "Stopping..." + a banner explains.
  async function requestStop() {
    if (stopping) return;
    stop.current = true; setStopping(true);
    try {
      await api(`/assessments/${aid}/live/stop`, { method: "POST", headers: { "X-VulnLoop": "1" } });
    } catch { /* the loop still stops: stop.current is already true */ }
  }

  // One round only: the human decides when the next command runs (same endpoint the auto loop uses).
  // Continue after the round limit: raise THIS run's cap by 1 and run ONE more LIVE round (the backend tells the AI
  // to attack again, not to write the report). Each extra round calls the AI again -> it can cost more tokens/money.
  async function extendOne() {
    if (busy || !data) return;
    const next = data.max_rounds + 1;
    if (!confirm(`Round limit reached (${data.turns}/${data.max_rounds}).\n\nRun ONE more live round (limit -> ${next})?\n`
      + "Each extra round calls the AI again: it can cost more tokens / money.")) return;
    setBusy(true); setErr(""); stop.current = false; setStopping(false); pinned.current = true;
    try {
      setData(await api<Live>(`/assessments/${aid}/live/extend`, {
        method: "POST", headers: { "X-VulnLoop": "1", "Content-Type": "application/json" }, body: JSON.stringify({ rounds: 1 }),
      }));
      onFinished?.();
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); setStopping(false); onFinished?.(); }
  }

  async function oneRound() {
    setBusy(true); setErr(""); stop.current = false; setStopping(false); pinned.current = true;
    try { setData(await step(false)); } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); setStopping(false); onFinished?.(); }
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

  // Real Attack page: start the loop by itself as soon as the freshly created assessment is loaded (the user already
  // clicked "Start real attack", so no confirm dialog and no extra click).
  // Real Attack page: start - or RESUME, when a previous browser loop was interrupted - as soon as the state loads.
  const autoStarted = useRef(false);
  useEffect(() => {
    if (!autoStart || autoStarted.current || !data || busy || err) return;
    if (data.status === "done") { autoStarted.current = true; return; }
    autoStarted.current = true;
    void attack(false);
  }, [autoStart, data, busy, err]);

  const steps = data?.steps ?? [];
  const running = data?.status === "running";
  const atCap = !!data && data.status !== "done" && data.turns >= data.max_rounds;  // round limit reached: Continue (+1)
  return (
    <div className="card space-y-3 border-red-500/40 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="flex items-center gap-2 font-semibold text-red-300"><Crosshair size={16} /> Live attack</h3>
        {data?.attack_mode && (
          <span className={`rounded border px-2 py-0.5 text-xs ${data.attack_mode === "blackbox"
            ? "border-sky-500/40 bg-sky-500/10 text-sky-300" : "border-zinc-700 bg-zinc-800 text-zinc-300"}`}>
            {data.attack_mode === "blackbox" ? "black box" : "white box"}
          </span>
        )}
        {data?.status === "done" && <span className="rounded border border-red-500/40 bg-red-500/15 px-2 py-0.5 text-xs text-red-300">finished</span>}
        {data && <span className="text-xs text-zinc-500">round {data.turns}/{data.max_rounds}</span>}
        <div className="flex-1" />
        <div className="no-print flex flex-wrap items-center gap-2">
          {!manual && (running || !data?.status) && (!atCap || busy) && (
            <button className="btn bg-red-600 hover:bg-red-500" disabled={busy} onClick={start} title="Really attack the target: runs rounds automatically until done or Stop">
              {busy && !stop.current ? <Loader2 size={14} className="animate-spin" /> : <Crosshair size={14} />}{" "}
              {busy ? (stopping ? "Stopping..." : "Attacking...")
                : data?.status === "running" && (data.turns ?? 0) > 0 ? "Resume attack" : "Attack for real"}
            </button>
          )}
          {!manual && (running || !data?.status) && !atCap && (
            <button className="btn-ghost" disabled={busy} onClick={oneRound} title="Run exactly ONE live round (press again for the next one)">
              <Play size={13} /> Next round
            </button>
          )}
          {!manual && running && atCap && !busy && (
            <button className="btn bg-amber-600 hover:bg-amber-500" onClick={extendOne}
              title="Extend the limit by 1 and run ONE more live round. The AI is called again: may cost more tokens / money.">
              <PlusCircle size={14} /> Continue +1 round
            </button>
          )}
          {!manual && data?.status === "done" && (
            <button className="btn bg-red-600 hover:bg-red-500" disabled={busy} onClick={start}><Target size={14} /> Attack again</button>
          )}
          {busy && (
            <button className="btn-ghost" disabled={stopping} onClick={requestStop}
              title="Stop: the round in flight finishes (its command is kept if it already runs), then the attack pauses">
              {stopping ? <Loader2 size={13} className="animate-spin" /> : <Square size={13} />} {stopping ? "Stopping..." : "Stop"}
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
      {data?.status === "done" && (
        <div className="no-print flex flex-wrap items-center gap-2 rounded-md border border-emerald-500/50 bg-emerald-500/10 p-2 text-sm text-emerald-300">
          <CheckCircle2 size={15} /> <b>Attack finished</b> — the live report is ready.
          <a className="btn-ghost text-xs" href={exportUrl(aid, "docx")} download>Report .docx</a>
          <a className="btn-ghost text-xs" href={exportUrl(aid, "docx", "vi")} download>Report .docx (VI)</a>
          <a className="btn-ghost text-xs" href={exportUrl(aid, "md")} download>Report .md</a>
          <a className="btn-ghost text-xs" href={exportUrl(aid, "json")} download>Report .json</a>
        </div>
      )}
      {busy && stopping && (
        <div className="no-print rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-300">
          <b>Stop requested</b> — the round already running finishes (current command + output), then the attack pauses.
          If the AI is still choosing the command, it is <b>not</b> executed. Press <b>Resume attack</b> to continue.
        </div>
      )}
      {data?.status === "running" && !busy && atCap && (
        <div className="no-print rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-300">
          <b>Round limit reached ({data.turns}/{data.max_rounds}).</b> Press <b>Continue +1 round</b> to raise the limit by 1
          and run one more LIVE round — the AI is called again, so it can cost more tokens / money. Press <b>Finish now</b>
          to write the report from what was proven so far (or <b>Reset</b> to start over).
        </div>
      )}
      {data?.status === "running" && !busy && (data.turns ?? 0) > 0 && !atCap && (
        <div className="rounded-md border border-yellow-500/40 bg-yellow-500/10 p-2 text-xs text-yellow-300">
          Attack paused after round {data.turns}/{data.max_rounds} — the loop runs in this browser tab, so reloading /
          closing the page or pressing <b>Stop</b> pauses it. Press <b>Resume attack</b> to continue and get the final
          report (or <b>Finish now</b> to write the report from what was proven so far).
        </div>
      )}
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
      {err && (
        <div className="flex flex-wrap items-center gap-2 text-sm text-red-400">
          <span className="break-words whitespace-pre-wrap">{err}</span>
          {!busy && (
            <button className="btn-ghost" onClick={() => { void load(); }} title="Load the live state again">
              <RotateCcw size={13} /> Retry
            </button>
          )}
        </div>
      )}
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
          {s.reasoning && <p className="break-words text-sm">{s.reasoning}</p>}
          {s.command && <CommandBox command={s.command.command} />}
          {s.plain_command && <PlainCommand cmd={s.plain_command} />}
          {s.command_blocked && <p className="text-xs text-red-300">The AI proposed a command the live guardrail rejected (nothing ran).</p>}
          {s.output && <pre className="whitespace-pre-wrap break-all rounded bg-black/50 p-2 font-mono text-xs text-zinc-300">{s.output}</pre>}
          {s.observations.length > 0 && (
            <ul className="space-y-0.5 text-xs">
              {s.observations.map((o, i) => (
                <li key={i} className={`break-words ${o.success ? "text-emerald-300" : "text-zinc-400"}`}>
                  {o.success ? "✔" : "✖"} {o.cve_id} {o.technique}: {o.evidence}{o.note && ` — ${o.note}`}
                </li>
              ))}
            </ul>
          )}
          {s.facts?.length > 0 && <p className="break-all font-mono text-xs text-sky-300">facts: {s.facts.map((x) => `${x.key}=${x.value}`).join(" · ")}</p>}
          {s.loot.length > 0 && <p className="break-all font-mono text-xs text-orange-300">loot: {s.loot.map((x) => `${x.key}=${x.value}`).join(" · ")}</p>}
        </div>
      ))}
      {steps.length > 0 && data?.status !== "done" && <CollectedSoFar steps={steps} />}
      {busy && (
        <div className="space-y-2 border-t border-zinc-800 pt-2">
          <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500">
            <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono">
              Round {prog?.round ?? steps.length + 1}/{prog?.max_rounds ?? data?.max_rounds ?? "?"}
            </span>
            {prog?.technique && <span className="rounded border border-zinc-700 px-1.5 text-zinc-400">{prog.technique}</span>}
            {prog?.cve_id && <span className="font-mono text-emerald-300">{prog.cve_id}</span>}
            <span className="flex items-center gap-1 text-red-300"><Loader2 size={12} className="animate-spin" /> {phaseText}...</span>
            <span>{elapsed}s</span>
          </div>
          {prog?.reasoning && <p className="break-words text-sm text-zinc-400">{prog.reasoning}</p>}
          {prog?.purpose && <p className="break-words text-xs text-zinc-400">{prog.purpose}</p>}
          {prog?.command && <CommandBox command={prog.command} />}
        </div>
      )}
      {data && !data.report && (data.attack_so_far?.length ?? 0) > 0 && (
        <div className="space-y-2 rounded-md border border-emerald-500/40 bg-emerald-500/10 p-2 text-xs">
          <div className="font-semibold uppercase text-emerald-300">How to attack so far (final report not written yet)</div>
          {(data.attack_so_far ?? []).map((x, i) => (
            <div key={i} className="space-y-1">
              <div className="break-words">
                <span className="font-mono text-emerald-300">{x.cve_id || x.technique || "step"}</span>
                <span className="text-zinc-500"> · round {x.round}: </span>
                {x.evidence}
              </div>
              {x.command && (
                <pre className="whitespace-pre-wrap break-all rounded bg-black/40 p-2 font-mono text-[11px] text-zinc-300">{x.command}</pre>
              )}
              {x.plain && <PlainCommand cmd={x.plain} />}
            </div>
          ))}
        </div>
      )}
      {data && <LiveReportView l={data} />}
      {data?.status === "done" && (  // bottom of the page: download the finished report without scrolling back up
        <div className="no-print flex flex-wrap items-center gap-2 rounded-md border border-emerald-500/50 bg-emerald-500/10 p-2 text-sm text-emerald-300">
          <CheckCircle2 size={15} /> <b>Attack finished</b> — download the report:
          <a className="btn-ghost text-xs" href={exportUrl(aid, "docx")} download><Download size={13} /> Report .docx</a>
          <a className="btn-ghost text-xs" href={exportUrl(aid, "docx", "vi")} download><Download size={13} /> Report .docx (VI)</a>
          <a className="btn-ghost text-xs" href={exportUrl(aid, "md")} download><Download size={13} /> Report .md</a>
          <a className="btn-ghost text-xs" href={exportUrl(aid, "json")} download><Download size={13} /> Report .json</a>
        </div>
      )}
      <div ref={endRef} />
    </div>
  );
}
