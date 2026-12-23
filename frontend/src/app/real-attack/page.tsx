"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Crosshair, ExternalLink, Loader2 } from "lucide-react";
import { api, errMsg, guard, type ConnType, type Server } from "@/lib/api";
import { ExportMenu } from "../assessments/[id]/export-menu";
import { LivePanel } from "../assessments/[id]/live-panel";

type Started = {
  assessment_id: number; server_id: number; server_name: string; connection_type: ConnType;
  url: string; probe_url: string; cve_ids: string[]; attack_mode: string; max_rounds: number;
};

/**
 * Real Attack: paste a URL -> the backend registers/finds the server (URL host = docker container or known server),
 * creates an assessment and the live loop below really attacks it round by round (recon -> CVE discovery -> exploit ->
 * live report). Nothing is mocked: commands run on the target and state WILL change.
 */
export default function RealAttackPage() {
  const [servers, setServers] = useState<Server[]>([]);
  const [url, setUrl] = useState("");
  const [serverId, setServerId] = useState("");
  const [cves, setCves] = useState("");
  const [mode, setMode] = useState<"blackbox" | "whitebox">("blackbox");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [run, setRun] = useState<Started | null>(null);
  const [liveOn, setLiveOn] = useState(true);

  useEffect(() => {
    api<Server[]>("/servers").then(setServers).catch((e) => setErr(errMsg(e)));
    api<{ live_exec_enabled?: boolean }>("/health").then((h) => setLiveOn(!!h.live_exec_enabled)).catch(() => {});
  }, []);

  const targets = servers.filter((s) => s.connection_type !== "manual");

  async function start() {
    if (!url.trim() || busy) return;
    setBusy(true); setErr("");
    try {
      const cveIds = cves.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
      const r = await api<Started>("/real-attack", {
        ...guard("POST"),
        body: JSON.stringify({ url: url.trim(), server_id: serverId ? Number(serverId) : null, cve_ids: cveIds, attack_mode: mode }),
      });
      setRun(r);
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }

  return (
    <div className="space-y-4">
      <div className="card space-y-3 p-4">
        <h1 className="flex items-center gap-2 text-lg font-semibold"><Crosshair size={18} className="text-red-400" /> Real attack</h1>
        <p className="text-sm text-zinc-400">
          Paste the target URL. VulnLoop creates an assessment for it and <b>really attacks</b> the server / container:
          recon, CVE discovery (NVD) and exploitation, round by round. State WILL change and there is NO rollback.
        </p>
        {!liveOn && (
          <p className="text-xs text-yellow-400">Live mode is disabled on the backend: set ENABLE_LIVE_EXEC=true in .env and restart.</p>
        )}
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="space-y-1 sm:col-span-2">
            <span className="text-xs text-zinc-400">Target URL</span>
            <input className="inp font-mono text-sm" value={url} onChange={(e) => setUrl(e.target.value)} disabled={busy || !!run}
              placeholder="http://val-nginx-113:80/, http://127.0.0.1:8080/ or http://my-nas.lan/" />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-zinc-400">Server / container (optional — URL alone is enough)</span>
            <select className="inp text-sm" value={serverId} onChange={(e) => setServerId(e.target.value)} disabled={busy || !!run}>
              <option value="">Auto — from the URL host (container name, published host port, or any host/IP)</option>
              {targets.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.connection_type}{s.container_name ? `: ${s.container_name}` : ""})
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-xs text-zinc-400">CVEs (optional — empty = auto-discover from NVD)</span>
            <input className="inp font-mono text-sm" value={cves} onChange={(e) => setCves(e.target.value)} disabled={busy || !!run}
              placeholder="CVE-2026-42945, CVE-2026-9256" />
          </label>
          <label className="space-y-1">
            <span className="text-xs text-zinc-400">Attack mode</span>
            <select className="inp text-sm" value={mode} onChange={(e) => setMode(e.target.value as "blackbox" | "whitebox")} disabled={busy || !!run}>
              <option value="blackbox">Black box — from outside: only the URL, host docker toolbox (curl/nmap/nuclei)</option>
              <option value="whitebox">White box — shell inside the target + facts + CVE list (needs a container / SSH server)</option>
            </select>
          </label>
          <p className="text-[11px] leading-snug text-zinc-500 sm:col-span-2">
            Just paste the URL: the target is resolved automatically — docker container name in the host (<span className="font-mono">http://val-nginx-113:80/</span>),
            a published host port (<span className="font-mono">http://127.0.0.1:8088/</span>), a registered server, or any LAN host/IP
            (<span className="font-mono">http://thehaohcm-nas-server/</span> → network-only target, black box from the host network, no shell inside).
            Pick a server only to force a specific target.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn bg-red-600 hover:bg-red-500" disabled={!url.trim() || busy || !!run || !liveOn} onClick={start}>
            {busy ? <Loader2 size={14} className="animate-spin" /> : <Crosshair size={14} />} {busy ? "Starting..." : "Start real attack"}
          </button>
          {run && (
            <>
              <span className="break-words text-xs text-zinc-400">
                target <span className="font-mono text-emerald-300">{run.url}</span> on <b>{run.server_name}</b>
                {run.probe_url && run.probe_url !== run.url && (
                  <> → probe <span className="font-mono text-emerald-300">{run.probe_url}</span></>
                )}{" "}
                · {run.attack_mode === "blackbox" ? "black box" : "white box"} · max {run.max_rounds} rounds
              </span>
              <Link href={`/assessments/${run.assessment_id}`} className="btn-ghost text-xs">
                <ExternalLink size={13} /> Open assessment #{run.assessment_id}
              </Link>
              <ExportMenu id={run.assessment_id} />
              <button className="btn-ghost text-xs" onClick={() => { setRun(null); setErr(""); }} title="Start another attack">
                New target
              </button>
            </>
          )}
        </div>
        {err && <p className="break-words whitespace-pre-wrap text-sm text-red-400">{err}</p>}
      </div>

      {run && (
        <LivePanel aid={run.assessment_id} serverName={run.server_name} connectionType={run.connection_type} autoStart />
      )}
    </div>
  );
}