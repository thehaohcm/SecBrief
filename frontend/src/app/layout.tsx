import type { Metadata } from "next";
import Link from "next/link";
import { ClipboardList, Crosshair, Server, ShieldAlert } from "lucide-react";
import "./globals.css";

export const metadata: Metadata = { title: "VulnLoop", description: "AI vulnerability triage & remediation assistant" };

const nav = [
  { href: "/cves", label: "Find CVEs", Icon: ShieldAlert },
  { href: "/servers", label: "Servers", Icon: Server },
  { href: "/assessments", label: "Assessments", Icon: ClipboardList },
  { href: "/real-attack", label: "Real Attack", Icon: Crosshair },
];

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen">
        <header className="no-print sticky top-0 z-10 border-b border-zinc-800 bg-zinc-950/90 backdrop-blur">
          <nav className="mx-auto flex max-w-7xl items-center gap-6 px-4 py-3">
            <Link href="/cves" className="font-mono text-base font-semibold text-emerald-400">VulnLoop</Link>
            {nav.map(({ href, label, Icon }) => (
              <Link key={href} href={href} className="flex items-center gap-1.5 text-sm text-zinc-400 hover:text-zinc-100">
                <Icon size={15} /> {label}
              </Link>
            ))}
          </nav>
        </header>
        <main className="mx-auto max-w-7xl px-4 py-6">{children}</main>
      </body>
    </html>
  );
}
