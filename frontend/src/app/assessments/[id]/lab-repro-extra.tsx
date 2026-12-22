"use client";
import { AlertTriangle, ExternalLink } from "lucide-react";
import { isHttpUrl, type LabRepro } from "@/lib/api";

/** Safety notes + reference-only links shown under the generated lab text. Links open for reading; nothing is fetched or run. */
export function LabReproExtra({ data }: { data: LabRepro }) {
  const links = data.references.filter((l) => isHttpUrl(l.url));
  return (
    <>
      <div className="space-y-1">
        <h4 className="text-xs font-semibold uppercase text-zinc-400">Safety notes</h4>
        <ul className="list-disc space-y-1 pl-5 text-xs text-zinc-300">{data.safety_notes.map((n, i) => <li key={i}>{n}</li>)}</ul>
      </div>

      <div className="space-y-1 rounded-md border border-sky-500/30 bg-sky-500/5 p-2.5">
        <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase text-sky-300"><ExternalLink size={13} /> References &amp; PoC Links</h4>
        {links.some((l) => l.exploit) && (
          <p className="flex items-start gap-1.5 text-xs text-orange-300">
            <AlertTriangle size={13} className="mt-0.5 shrink-0" />
            Unverified external PoC — inspect source code manually before running in an isolated lab.
          </p>
        )}
        <ul className="space-y-1">
          {links.map((l) => (
            <li key={l.url} className="flex flex-wrap items-center gap-1.5 text-xs">
              {l.exploit && <span className="rounded border border-orange-500/50 bg-orange-500/10 px-1.5 text-[10px] font-semibold text-orange-300">Exploit / PoC</span>}
              {l.tags.map((t) => <span key={t} className="rounded border border-zinc-600 px-1.5 text-[10px] text-zinc-400">{t}</span>)}
              <a href={l.url} target="_blank" rel="noopener noreferrer" className="break-all text-sky-300 hover:underline">{l.label || l.url}</a>
            </li>
          ))}
          {links.length === 0 && <li className="text-xs text-zinc-500">None.</li>}
        </ul>
      </div>
    </>
  );
}
