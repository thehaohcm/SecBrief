"use client";
import { AlertTriangle, Flame, Loader2 } from "lucide-react";
import { SEV, type LookupResult } from "@/lib/api";

export type NvdState = { loading: boolean; error: string | null; retryIn: number | null; result: LookupResult | null };

/** NVD search results with the same select checkboxes as the KEV table (selection is shared with the page). */
export function NvdResults({ state, sel, toggle, severity = "" }: { state: NvdState; sel: Set<string>; toggle: (id: string) => void; severity?: string }) {
  const { loading, error, retryIn, result } = state;
  if (!loading && !error && !result) return null;
  const filtering = !!severity && severity.toUpperCase() !== "ALL";
  const all = result?.items ?? [];
  const items = filtering ? all.filter((i) => i.severity?.toUpperCase() === severity.toUpperCase()) : all;
  return (
    <div className="card space-y-2 overflow-hidden border-sky-500/30 p-0">
      <div className="flex flex-wrap items-center gap-2 border-b border-zinc-800 bg-sky-500/5 px-3 py-2 text-sm">
        <span className="rounded border border-sky-500/40 bg-sky-500/10 px-1.5 text-xs font-semibold text-sky-300">NVD</span>
        <span className="text-zinc-300">{result ? <>Results for <span className="font-mono">{result.query}</span></> : "NVD search"}</span>
        {loading && <span className="flex items-center gap-1 text-xs text-zinc-400"><Loader2 size={13} className="animate-spin" /> Searching NVD (rate-limited: can take 10-20 s)...</span>}
        {result?.cached && <span className="text-xs text-zinc-500">cached (valid 1 h)</span>}
        {result && filtering && <span className="rounded border border-zinc-700 px-1.5 text-xs text-zinc-300">Showing {items.length} of {all.length} ({severity.toUpperCase()})</span>}
      </div>

      {error && (
        <p className="flex items-start gap-2 px-3 pb-2 text-sm text-red-400"><AlertTriangle size={15} className="mt-0.5 shrink-0" />
          <span>{error}{retryIn ? ` (Retry-After: ${retryIn}s)` : ""}</span></p>
      )}
      {result && (
        <div className="space-y-1 px-3 text-xs">
          {result.note && <p className="text-zinc-400">{result.note}</p>}
          {result.truncated && <p className="text-yellow-400">NVD has more candidates ({result.total_found} reported) than were fetched: this list may be incomplete. Narrow the query.</p>}
          {result.unanalyzed > 0 && <p className="text-yellow-400">{result.unanalyzed} candidate CVE(s) are not analysed by NVD yet (no version data), so they could not be checked and are not listed.</p>}
        </div>
      )}

      {result && (
        <table className="w-full text-left text-sm">
          <thead className="bg-zinc-900 text-xs uppercase text-zinc-500">
            <tr><th className="w-8 p-2" /><th className="p-2">CVE</th><th className="p-2">Severity</th><th className="p-2">Why it matches</th><th className="p-2">Description</th><th className="p-2">Published</th></tr>
          </thead>
          <tbody>
            {items.map((c) => (
              <tr key={c.id} className="cursor-pointer border-t border-zinc-800 hover:bg-zinc-800/40" onClick={() => toggle(c.id)}>
                <td className="p-2"><input type="checkbox" checked={sel.has(c.id)} onChange={() => toggle(c.id)} onClick={(e) => e.stopPropagation()} /></td>
                <td className="whitespace-nowrap p-2 font-mono text-emerald-300">
                  {c.id}
                  <span className="ml-1.5 rounded border border-sky-500/40 px-1 text-[10px] font-sans text-sky-300">NVD</span>
                  {c.known_exploited && <span className="ml-1 rounded border border-orange-500/40 px-1 text-[10px] font-sans text-orange-300" title="Known exploited (CISA KEV)"><Flame size={10} className="mr-0.5 inline" />KEV</span>}
                </td>
                <td className="p-2"><span className={`rounded border px-1.5 py-0.5 text-xs ${SEV[c.severity] ?? SEV.UNKNOWN}`}>{c.severity}{c.cvss_score != null && ` ${c.cvss_score}`}</span></td>
                <td className="max-w-xs p-2 text-xs text-zinc-400">{c.match ?? "-"}</td>
                <td className="max-w-md truncate p-2 text-zinc-400" title={c.description}>{c.description}</td>
                <td className="whitespace-nowrap p-2 text-zinc-500">{c.published_at?.slice(0, 10)}</td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr><td colSpan={6} className="p-5 text-center text-zinc-500">
                {all.length > 0
                  ? `None of the ${all.length} NVD results have severity ${severity.toUpperCase()}. Choose "All severities" to see them.`
                  : `No matching CVEs found on NVD${result.unanalyzed ? ` (${result.unanalyzed} not analysed yet)` : ""}.`}
              </td></tr>
            )}
          </tbody>
        </table>
      )}
      {result && items.length > 0 && <p className="px-3 pb-2 text-xs text-zinc-500">{items.length} shown{filtering ? ` (filtered from ${all.length})` : ""}{result.total_found ? `; NVD reported ${result.total_found} candidates` : ""}. Selected NVD CVEs are saved locally when you press Start Assessment.</p>}
    </div>
  );
}
