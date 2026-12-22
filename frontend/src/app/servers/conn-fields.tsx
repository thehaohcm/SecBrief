"use client";
import { KeyRound, Plug } from "lucide-react";
import type { ConnType, Server } from "@/lib/api";

export type Form = {
  id?: number; name: string; os: string; environment: Server["environment"]; tags: string; notes: string;
  connection_type: ConnType; container_name: string; ssh_host: string; ssh_port: string; ssh_user: string;
  ssh_auth_type: "password" | "private_key"; ssh_secret: string; has_secret?: boolean; fingerprint?: string | null;
};
export const EMPTY: Form = {
  name: "", os: "", environment: "dev", tags: "", notes: "", connection_type: "manual", container_name: "",
  ssh_host: "", ssh_port: "22", ssh_user: "", ssh_auth_type: "password", ssh_secret: "",
};
export const toForm = (s: Server): Form => ({
  ...EMPTY, ...s, tags: s.tags.join(", "), container_name: s.container_name ?? "", ssh_host: s.ssh_host ?? "", ssh_port: String(s.ssh_port),
  ssh_user: s.ssh_user ?? "", ssh_auth_type: s.ssh_auth_type ?? "password", ssh_secret: "", fingerprint: s.ssh_host_key_fingerprint,
});

export type Health = { docker_exec_enabled: boolean; crypto_configured: boolean };

/** Connection-type selector + the fields each type needs. Pure UI: the parent owns state and actions. */
export function ConnFields({ f, set, health, onResetKey }: {
  f: Form; set: (p: Partial<Form>) => void; health: Health | null; onResetKey: () => void;
}) {
  const ssh = f.connection_type === "ssh";
  return (
    <>
      <label className="flex items-center gap-2 text-xs text-zinc-400"><Plug size={13} /> Connection type</label>
      <select className="inp" value={f.connection_type} onChange={(e) => set({ connection_type: e.target.value as ConnType })}>
        <option value="manual">Manual (Copy/Paste)</option>
        <option value="local_docker">Local Docker Container</option>
        <option value="ssh">SSH Server</option>
      </select>
      {f.connection_type === "manual" && (
        <p className="text-xs text-zinc-500">You run each command yourself and paste the output. Nothing is ever executed by VulnLoop.</p>
      )}

      {f.connection_type === "local_docker" && (
        <>
          <input className="inp font-mono" placeholder="Container name *" value={f.container_name} onChange={(e) => set({ container_name: e.target.value })} />
          {health && !health.docker_exec_enabled && (
            <p className="text-xs text-yellow-400">
              Docker exec is OFF. Uncomment the docker.sock line in docker-compose.yml, set ENABLE_LOCAL_DOCKER_EXEC=true in .env, then run
              `docker compose up -d --build`. docker.sock = root-equivalent access to this host.
            </p>
          )}
        </>
      )}

      {ssh && (
        <>
          <div className="grid grid-cols-[1fr_6rem_1fr] gap-2">
            <input className="inp font-mono" placeholder="Host *" value={f.ssh_host} onChange={(e) => set({ ssh_host: e.target.value })} />
            <input className="inp font-mono" placeholder="Port" inputMode="numeric" value={f.ssh_port} onChange={(e) => set({ ssh_port: e.target.value.replace(/\D/g, "") })} />
            <input className="inp font-mono" placeholder="Username *" value={f.ssh_user} onChange={(e) => set({ ssh_user: e.target.value })} />
          </div>
          <select className="inp" value={f.ssh_auth_type} onChange={(e) => set({ ssh_auth_type: e.target.value as Form["ssh_auth_type"] })}>
            <option value="password">Password</option><option value="private_key">Private key (no passphrase)</option>
          </select>
          {f.ssh_auth_type === "password" ? (
            <input className="inp" type="password" autoComplete="new-password" value={f.ssh_secret} onChange={(e) => set({ ssh_secret: e.target.value })}
              placeholder={f.has_secret ? "Saved - leave blank to keep" : "Password *"} />
          ) : (
            <textarea className="inp font-mono text-xs" rows={4} spellCheck={false} value={f.ssh_secret} onChange={(e) => set({ ssh_secret: e.target.value })}
              placeholder={f.has_secret ? "Key saved - leave blank to keep, or paste a new one" : "-----BEGIN OPENSSH PRIVATE KEY----- ... (Ed25519/ECDSA/RSA, no passphrase)"} />
          )}
          <p className="flex items-center gap-1 text-xs text-zinc-500"><KeyRound size={12} /> Encrypted at rest; never sent back to the browser. Use a dedicated read-only account.</p>
          {health && !health.crypto_configured && <p className="text-xs text-yellow-400">APP_SECRET_KEY is not set in .env: saving a secret will fail.</p>}
          {f.fingerprint && (
            <div className="flex items-center gap-2 text-xs text-zinc-400">
              <span>Pinned host key: <span className="font-mono text-zinc-300">{f.fingerprint}</span></span>
              <button className="btn-ghost px-2 py-0.5 text-xs" onClick={onResetKey}>Reset host key</button>
            </div>
          )}
        </>
      )}
    </>
  );
}
