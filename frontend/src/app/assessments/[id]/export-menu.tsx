"use client";
import { useEffect, useRef, useState } from "react";
import { ChevronDown, Download, FileJson, FileText, Printer } from "lucide-react";
import { exportUrl } from "@/lib/api";

/** Export / Download dropdown. Downloads are plain <a href> links: the backend replies with Content-Disposition: attachment. */
export function ExportMenu({ id }: { id: number }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", away);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", away); document.removeEventListener("keydown", esc); };
  }, [open]);

  const item = "flex w-full items-center gap-2 px-3 py-1.5 text-left text-sm text-zinc-300 hover:bg-zinc-800";
  return (
    <div ref={box} className="no-print relative">
      <button className="btn-ghost" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <Download size={14} /> Export / Download <ChevronDown size={13} />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 z-20 mt-1 w-60 overflow-hidden rounded-md border border-zinc-700 bg-zinc-900 shadow-lg">
          <a role="menuitem" className={item} href={exportUrl(id, "docx")} download onClick={() => setOpen(false)}><FileText size={14} /> Download Word (.docx)</a>
          <a role="menuitem" className={item} href={exportUrl(id, "md")} download onClick={() => setOpen(false)}><FileText size={14} /> Download Markdown (.md)</a>
          <a role="menuitem" className={item} href={exportUrl(id, "json")} download onClick={() => setOpen(false)}><FileJson size={14} /> Download JSON (.json)</a>
          <button role="menuitem" className={item} onClick={() => { setOpen(false); setTimeout(() => window.print(), 50); }}>
            <Printer size={14} /> Print / Save as PDF
          </button>
          <div className="border-t border-zinc-800 px-3 py-1 pt-1.5 text-[11px] font-semibold uppercase text-zinc-500">Tiếng Việt (báo cáo)</div>
          <a role="menuitem" className={item} href={exportUrl(id, "docx", "vi")} download onClick={() => setOpen(false)}><FileText size={14} /> Tải Word (.docx) - Tiếng Việt</a>
          <a role="menuitem" className={item} href={exportUrl(id, "md", "vi")} download onClick={() => setOpen(false)}><FileText size={14} /> Tải Markdown (.md) - Tiếng Việt</a>
        </div>
      )}
    </div>
  );
}
