"use client";
import { use, useCallback, useEffect, useRef, useState } from "react";
import { FileText, Flame, ImagePlus, Loader2, Send, X } from "lucide-react";
import { api, errMsg, guard, imgUrl, SEV, VERDICT, type Assessment, type Cve, type ExecResult, type Fact, type Finding, type LabRepro } from "@/lib/api";
import { ExportMenu } from "./export-menu";
import { LabModal } from "./lab-modal";
import { LabReproModal } from "./lab-repro-modal";
import { BlockedNotice, CommandBox, ReportView } from "./parts";

export default function Workspace({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const [a, setA] = useState<Assessment | null>(null);
  const [cves, setCves] = useState<Cve[]>([]);
  const [facts, setFacts] = useState<Fact[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [labEnabled, setLabEnabled] = useState(false);  // /health.active_pentest_enabled
  const [labIdx, setLabIdx] = useState<number | null>(null);  // report item awaiting typed confirmation
  const [labBusy, setLabBusy] = useState(false);
  const [labResult, setLabResult] = useState<{ idx: number; text: string } | null>(null);
  const [repro, setRepro] = useState<{ cve: string; data: LabRepro | null; busy: boolean; error: string | null } | null>(null);
  const [err, setErr] = useState("");
  const bottom = useRef<HTMLDivElement>(null);

  const refresh = useCallback(async (next?: Assessment) => {
    const cur = next ?? (await api<Assessment>(`/assessments/${id}`));
    setA(cur);
    setFacts(await api<Fact[]>(`/servers/${cur.server_id}/facts`));
    setFindings(await api<Finding[]>(`/servers/${cur.server_id}/findings`));
    return cur;
  }, [id]);

  useEffect(() => {
    refresh()
      .then((cur) => Promise.all(cur.cve_ids.map((c) => api<Cve>(`/cves/${c}`))))
      .then(setCves)
      .catch((e) => setErr(errMsg(e)));
  }, [refresh]);

  useEffect(() => { api<{ active_pentest_enabled?: boolean }>("/health").then((h) => setLabEnabled(!!h.active_pentest_enabled)).catch(() => {}); }, []);

  useEffect(() => { bottom.current?.scrollIntoView({ behavior: "smooth" }); }, [a?.steps.length]);

  async function run(path: string, init: RequestInit) {
    setBusy(true); setErr("");
    try {
      await refresh(await api<Assessment>(`/assessments/${id}${path}`, init));
      setText(""); setFile(null);
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }

  // Explicit click only. The backend runs the command stored for this step (guardrail re-checked); we never auto-submit.
  async function runCommand(stepId: number) {
    if (text.trim() && !confirm("The output box already has text. Replace it with the command output?")) return;
    setExecuting(true); setErr("");
    try {
      const r = await api<ExecResult>(`/assessments/${id}/steps/${stepId}/run`, guard("POST"));
      setText(r.output);  // human reviews/edits (mask secrets), then presses Submit
    } catch (e) { setErr(errMsg(e)); } finally { setExecuting(false); }
  }

  // Lab Repro Script: the backend asks the AI for TEXT (compose + bash). Nothing is executed anywhere.
  async function genRepro(cve: string, refresh = false) {
    setRepro({ cve, data: null, busy: true, error: null });
    try {
      const data = await api<LabRepro>(`/assessments/${id}/lab-repro`, {
        method: "POST", headers: { "X-VulnLoop": "1", "Content-Type": "application/json" }, body: JSON.stringify({ cve_id: cve || null, refresh }),
      });
      setRepro({ cve: data.cve_id, data, busy: false, error: null });
    } catch (e) { setRepro({ cve, data: null, busy: false, error: errMsg(e) }); }
  }

  // Option 2. The server re-checks flag, env == lab, exact name and guardrail; the command is read from the saved report.
  async function runLab(typedName: string) {
    if (labIdx == null) return;
    setLabBusy(true); setErr("");
    try {
      const r = await api<ExecResult>(`/assessments/${id}/active-verification/${labIdx}/run`, {
        method: "POST", headers: { "X-VulnLoop": "1", "Content-Type": "application/json" }, body: JSON.stringify({ confirm_server_name: typedName }),
      });
      setLabResult({ idx: labIdx, text: r.output }); setLabIdx(null);
    } catch (e) { setErr(errMsg(e)); setLabIdx(null); } finally { setLabBusy(false); }
  }

  function submit() {
    const fd = new FormData();
    if (text.trim()) fd.append("text", text);
    if (file) fd.append("image", file);
    run("/steps", { method: "POST", body: fd });
  }

  if (!a) return <p className={err ? "text-red-400" : "text-zinc-500"}>{err || "Loading..."}</p>;

  const last = a.steps[a.steps.length - 1];
  const running = a.status === "running";
  const canSend = !busy && (!!text.trim() || !!file || last?.command_blocked);

  return (
    <div className="grid gap-4 lg:grid-cols-[22rem_1fr]">
      <aside className="space-y-4 lg:sticky lg:top-16 lg:max-h-[calc(100vh-5rem)] lg:self-start lg:overflow-y-auto">
        <div className="card space-y-3 p-3">
          <h2 className="text-sm font-semibold">Assessment #{a.id} <span className="font-normal text-zinc-500">on</span> {a.server_name}</h2>
          {cves.map((c) => (
            <div key={c.id} className="space-y-1 border-t border-zinc-800 pt-2 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-mono text-sm text-emerald-300">{c.id}</span>
                <span className={`rounded border px-1.5 ${SEV[c.severity] ?? SEV.UNKNOWN}`}>{c.severity}{c.cvss_score != null && ` ${c.cvss_score}`}</span>
                {c.known_exploited && <span title="Known exploited"><Flame size={12} className="text-orange-400" /></span>}
              </div>
              <div className="text-zinc-500">{c.vendor} {c.product}</div>
              <p className="text-zinc-400">{c.description}</p>
              {findings.filter((f) => f.cve_id === c.id).map((f) => (
                <div key={f.id} className="rounded border border-zinc-700 bg-black/30 p-1.5 font-mono">
                  <div className="text-zinc-300">{f.pkg_name}</div>
                  <div className="text-zinc-500">
                    installed <span className="text-red-300">{f.installed_version || "?"}</span>{" "}
                    fixed <span className={f.fixed_version ? "text-emerald-300" : "text-yellow-400"}>{f.fixed_version || "no fix"}</span>
                  </div>
                  <div className="truncate text-zinc-600" title={f.target}>Trivy: {f.target}</div>
                </div>
              ))}
            </div>
          ))}
        </div>
        <div className="card p-3">
          <h3 className="mb-2 text-sm font-semibold">Server facts ({facts.length})</h3>
          <div className="space-y-1 text-xs">
            {facts.map((f) => (
              <div key={f.id} className="flex gap-2"><span className="w-2/5 break-all font-mono text-emerald-300">{f.key}</span><span className="flex-1 break-all">{f.value}</span></div>
            ))}
            {facts.length === 0 && <p className="text-zinc-500">None yet.</p>}
          </div>
        </div>
      </aside>

      <section className="space-y-4">
        <div className="flex items-center gap-3 text-sm text-zinc-400">
          <span>Round {a.turn_count}/{a.max_turns}</span>
          {a.verdict && <span className={`rounded border px-2 py-0.5 ${VERDICT[a.verdict]}`}>{a.verdict}</span>}
          <div className="flex-1" />
          <ExportMenu id={a.id} />
        </div>

        {a.steps.map((s, i) => (
          <div key={s.id} className="card space-y-2 p-3">
            <div className="flex items-center gap-2 text-xs text-zinc-500">
              <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono">Step {s.step_no}</span>
              {s.ai_status === "ready_for_report" ? "AI finished" : "AI needs more info"}
            </div>
            <p className="text-sm">{s.reasoning}</p>
            {s.command && (
              <>
                <p className="text-xs text-zinc-400">{s.command.purpose}</p>
                <CommandBox
                  command={s.command.command}
                  onRun={running && i === a.steps.length - 1 && a.connection_type !== "manual" ? () => runCommand(s.id) : undefined}
                  running={executing}
                  runLabel={`Run inside ${a.connection_type === "ssh" ? "the SSH server" : "the container"} (read-only, 30s, 32KB)`}
                />
              </>
            )}
            {s.command_blocked && <BlockedNotice />}
            {s.extracted_facts.length > 0 && (
              <p className="text-xs text-zinc-500">Saved facts: {s.extracted_facts.map((f) => f.key).join(", ")}</p>
            )}
            {(s.user_text || s.user_image_path) && (
              <div className="space-y-2 border-t border-zinc-800 pt-2">
                <div className="text-xs text-zinc-500">Your output</div>
                {s.user_text && <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded bg-black/40 p-2 font-mono text-xs">{s.user_text}</pre>}
                {s.user_image_path && (
                  // eslint-disable-next-line @next/next/no-img-element
                  <a href={imgUrl(s.user_image_path)} target="_blank" rel="noreferrer"><img src={imgUrl(s.user_image_path)} alt="screenshot" className="max-h-48 rounded border border-zinc-700" /></a>
                )}
              </div>
            )}

            {running && i === a.steps.length - 1 && (
              <div className="no-print space-y-2 border-t border-zinc-800 pt-3">
                <textarea className="inp font-mono text-xs" rows={5} value={text} onChange={(e) => setText(e.target.value)}
                  placeholder="Paste command output here (mask hostnames, IPs, secrets first)" disabled={busy} />
                <div className="flex flex-wrap items-center gap-2">
                  <label className="btn-ghost cursor-pointer">
                    <ImagePlus size={14} /> Screenshot
                    <input type="file" accept="image/png,image/jpeg,image/gif,image/webp" className="hidden" disabled={busy}
                      onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
                  </label>
                  {file && <span className="flex items-center gap-1 text-xs text-zinc-400">{file.name}<button onClick={() => setFile(null)}><X size={12} /></button></span>}
                  <div className="flex-1" />
                  <button className="btn-ghost" disabled={busy} onClick={() => confirm("Ask the AI for a final report now with the evidence so far?") && run("/force-report", { method: "POST" })}>
                    <FileText size={14} /> Force Report
                  </button>
                  <button className="btn" disabled={!canSend} onClick={submit}>
                    {busy ? <Loader2 size={14} className="animate-spin" /> : <Send size={14} />} {last?.command_blocked && !text.trim() && !file ? "Continue" : "Submit"}
                  </button>
                </div>
                {a.turn_count >= a.max_turns && <p className="text-xs text-yellow-400">Round limit reached: the next submit produces the final report.</p>}
              </div>
            )}
          </div>
        ))}

        {busy && <p className="flex items-center gap-2 text-sm text-zinc-400"><Loader2 size={14} className="animate-spin" /> AI is thinking...</p>}
        {err && <p className="whitespace-pre-wrap text-sm text-red-400">{err}</p>}
        {a.final_report && (
          <ReportView r={a.final_report} refs={a.references} onRepro={() => genRepro("")} lab={{ canLab: labEnabled && a.server_environment === "lab" && a.connection_type !== "manual", onRun: setLabIdx, result: labResult }} />
        )}
        {repro && (
          <LabReproModal cves={a.cve_ids} cveId={repro.cve || a.cve_ids[0]} onCve={(c) => genRepro(c)} data={repro.data} busy={repro.busy} error={repro.error}
            onRefresh={() => genRepro(repro.cve, true)} onClose={() => setRepro(null)} />
        )}
        {labIdx != null && a.final_report?.active_verification?.[labIdx] && (
          <LabModal serverName={a.server_name} command={a.final_report.active_verification[labIdx].command} busy={labBusy} onConfirm={runLab} onCancel={() => setLabIdx(null)} />
        )}
        <div ref={bottom} />
      </section>
    </div>
  );
}
