"use client";
import { AlertTriangle, ExternalLink } from "lucide-react";
import { isHttpUrl, type CveRefs, type RefLink } from "@/lib/api";

const has = (l: RefLink, t: string) => l.tags.some((x) => x.toLowerCase() === t);

function Badges({ l }: { l: RefLink }) {
  const b = "rounded border px-1.5 text-[10px] font-semibold";
  return (
    <>
      {l.exploit && <span className={`${b} border-orange-500/50 bg-orange-500/10 text-orange-300`}>Exploit / PoC</span>}
      {has(l, "vendor advisory") && <span className={`${b} border-sky-500/50 bg-sky-500/10 text-sky-300`}>Vendor Advisory</span>}
      {has(l, "patch") && <span className={`${b} border-emerald-500/50 bg-emerald-500/10 text-emerald-300`}>Patch</span>}
      {has(l, "third party advisory") && <span className={`${b} border-zinc-600 text-zinc-400`}>Third Party Advisory</span>}
      {l.kind === "standard" && <span className={`${b} border-zinc-600 text-zinc-400`}>Official</span>}
    </>
  );
}

/** Reference-only links per CVE. Nothing is fetched or executed here: links open in a new tab for the user to read. */
export function ReferencesSection({ refs }: { refs: CveRefs[] }) {
  const shown = refs.map((r) => ({ ...r, links: r.links.filter((l) => isHttpUrl(l.url)) })).filter((r) => r.links.length);
  if (!shown.length) return null;
  const anyExploit = shown.some((r) => r.links.some((l) => l.exploit));
  return (
    <div className="space-y-2 rounded-md border border-sky-500/30 bg-sky-500/5 p-3">
      <h4 className="flex items-center gap-2 text-xs font-semibold uppercase text-sky-300"><ExternalLink size={14} /> References &amp; PoC Links (reference only)</h4>
      <p className="text-xs text-zinc-400">VulnLoop never downloads or runs anything from these links.</p>
      {anyExploit && (
        <p className="flex items-start gap-1.5 text-xs text-orange-300">
          <AlertTriangle size={13} className="mt-0.5 shrink-0" />
          Unverified external PoC — inspect source code manually before running in an isolated lab.
        </p>
      )}
      {shown.map((r) => (
        <div key={r.cve_id} className="space-y-1">
          {shown.length > 1 && <div className="font-mono text-xs text-emerald-300">{r.cve_id}</div>}
          <ul className="space-y-1">
            {r.links.map((l) => (
              <li key={l.url} className="flex flex-wrap items-center gap-1.5 text-xs">
                <Badges l={l} />
                <a href={l.url} target="_blank" rel="noopener noreferrer" className="break-all text-sky-300 underline-offset-2 hover:underline">
                  {l.label || l.url}
                </a>
                {l.kind === "nvd" && <span className="max-w-xs truncate text-zinc-600" title={l.url}>{l.url}</span>}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}
