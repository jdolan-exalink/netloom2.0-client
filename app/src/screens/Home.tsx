import { ArrowDown, ArrowUp, ChevronDown, Copy, FileText, Loader2, MoreVertical, Network, Settings2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Button, LogoMark, PasswordInput, TextInput, cx } from "../components/ui";
import { useApp } from "../lib/app";
import { bytes, clock, errorCopy, hostOf, sessionExpiryNotice, stepLabel } from "../lib/format";
import type { ConnState, LinkMode, MeshInfo, NatType } from "../lib/types";

function useNow() {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(t);
  }, []);
  return now;
}

const isUp = (s: ConnState) => s.state === "connected" || s.state === "connecting" || s.state === "reconnecting" || s.state === "disconnecting";

/**
 * Pantalla principal, minimalista:
 * arriba el nodo, al centro la marca y el login (desconectado) o el interruptor
 * (conectado), y abajo por dónde salimos, la IP asignada y el tráfico en vivo.
 */
export function Home() {
  const { snap, state } = useApp();
  const active = snap.profiles.find((p) => p.id === snap.active_id) ?? null;

  return (
    <div className="flex h-full flex-col px-6 pb-5">
      <TopBar />
      <div className="flex flex-1 flex-col items-center justify-center">
        <div className="mb-8 flex items-center gap-3">
          <LogoMark size={40} />
          <span className="font-display text-[34px] font-extrabold tracking-tight text-slate-900 dark:text-white">NETLoom</span>
        </div>
        {!active ? <NoNode /> : isUp(state) ? <Online /> : <Login key={active.id} />}
      </div>
      <Footer />
    </div>
  );
}

function TopBar() {
  const { snap, state, go } = useApp();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const active = snap.profiles.find((p) => p.id === snap.active_id) ?? null;
  useEffect(() => {
    if (!open) return;
    const h = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    window.addEventListener("mousedown", h);
    return () => window.removeEventListener("mousedown", h);
  }, [open]);

  return (
    <div className="relative flex h-12 items-center justify-center">
      <button
        type="button"
        onClick={() => go({ name: "nodes" })}
        disabled={isUp(state)}
        title={isUp(state) ? "Desconectá para cambiar de nodo" : "Cambiar de nodo"}
        className="flex max-w-[240px] items-center gap-2 rounded-full px-3 py-1.5 text-sm font-semibold text-slate-700 transition-colors hover:bg-slate-900/5 disabled:hover:bg-transparent dark:text-slate-200 dark:hover:bg-white/5"
      >
        <Network size={16} className="shrink-0 text-cyan-600 dark:text-cyan-300" />
        <span className="truncate">{active?.name ?? "Sin nodo"}</span>
        {!isUp(state) && <ChevronDown size={15} className="shrink-0 text-slate-400" />}
      </button>
      <div ref={ref} className="absolute right-0 top-1/2 -translate-y-1/2">
        <button
          type="button"
          aria-label="Menú"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
          className="grid h-9 w-9 place-items-center rounded-full text-slate-500 hover:bg-slate-900/5 dark:text-slate-400 dark:hover:bg-white/5"
        >
          <MoreVertical size={18} />
        </button>
        {open && (
          <div className="absolute right-0 top-11 z-30 w-48 overflow-hidden rounded-2xl bg-white py-1 shadow-xl ring-1 ring-slate-900/5 animate-fade-up dark:bg-slate-800 dark:ring-white/10">
            {[
              { label: "Nodos", icon: Network, to: "nodes" as const },
              { label: "Ajustes", icon: Settings2, to: "settings" as const },
              { label: "Registros", icon: FileText, to: "logs" as const },
            ].map(({ label, icon: Icon, to }) => (
              <button
                key={to}
                type="button"
                onClick={() => go({ name: to })}
                className="flex w-full items-center gap-3 px-4 py-2.5 text-left text-sm font-medium text-slate-700 hover:bg-slate-50 dark:text-slate-200 dark:hover:bg-white/5"
              >
                <Icon size={16} className="text-slate-400" />
                {label}
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function NoNode() {
  const { go } = useApp();
  return (
    <div className="w-full text-center">
      <p className="text-sm text-slate-500 dark:text-slate-400">Todavía no hay ningún servidor configurado.</p>
      <Button className="mt-5 w-full" onClick={() => go({ name: "edit", id: null })}>
        Agregar servidor
      </Button>
    </div>
  );
}

/** Desconectado: usuario y contraseña de dominio, y el botón de conectar. */
function Login() {
  const { snap, state, run, toast } = useApp();
  const active = snap.profiles.find((p) => p.id === snap.active_id)!;
  const [user, setUser] = useState(active.username);
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);
  const failed = state.state === "failed" ? state : null;
  const err = failed ? errorCopy[failed.kind] : null;
  const canGo = user.trim().length > 0 && (pass.length > 0 || active.has_password);

  const connect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canGo || busy) return;
    setBusy(true);
    await run(async (b) => {
      if (user.trim() !== active.username || pass) {
        const { has_password: _, ...profile } = active;
        await b.saveProfile({ ...profile, username: user.trim() }, pass || null);
      }
      await b.connect();
    });
    setPass("");
    setBusy(false);
  };

  return (
    <form onSubmit={connect} className="w-full space-y-3">
      <label className="block">
        <span className="sr-only">Usuario</span>
        <TextInput value={user} onChange={(e) => setUser(e.target.value)} placeholder="Usuario (DOMINIO\usuario)" autoComplete="username" spellCheck={false} />
      </label>
      <label className="block">
        <span className="sr-only">Contraseña</span>
        <PasswordInput
          value={pass}
          onChange={(e) => setPass(e.target.value)}
          placeholder={active.has_password ? "Contraseña guardada" : "Contraseña"}
          autoComplete="current-password"
        />
      </label>
      {err && failed && (
        <div className="rounded-xl bg-red-500/[.07] px-3.5 py-2.5 text-[12px] leading-snug text-red-700 animate-fade-up dark:text-red-300">
          <p className="font-semibold">{err.title}</p>
          <p className="mt-0.5 text-red-700/80 dark:text-red-300/80">{failed.message}</p>
          {failed.client_public_key && (
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard?.writeText(failed.client_public_key!);
                toast("Clave pública copiada", "ok");
              }}
              className="mt-1.5 inline-flex items-center gap-1 font-semibold underline-offset-2 hover:underline"
            >
              <Copy size={12} /> Copiar la clave pública de este equipo
            </button>
          )}
        </div>
      )}
      <Button type="submit" className="w-full" disabled={!canGo || busy}>
        {busy && <Loader2 size={15} className="animate-spin" />}
        Conectar
      </Button>
      <p className="text-center text-[11px] text-slate-500 dark:text-slate-400">La contraseña se guarda cifrada en este equipo.</p>
    </form>
  );
}

/** Conectado o en camino: interruptor grande y el estado debajo. */
function Online() {
  const { state, run } = useApp();
  const now = useNow();
  const on = state.state === "connected";
  const busy = state.state === "connecting" || state.state === "reconnecting" || state.state === "disconnecting";
  const title = {
    connected: "Conectado",
    connecting: "Conectando",
    reconnecting: "Reconectando",
    disconnecting: "Desconectando",
  }[state.state as "connected"];
  const sub =
    state.state === "connected"
      ? clock(now - state.since_unix)
      : state.state === "connecting"
        ? `${stepLabel[state.step]}…`
        : state.state === "reconnecting"
          ? `Intento ${state.attempt}`
          : " ";

  return (
    <div className="flex flex-col items-center">
      <button
        type="button"
        role="switch"
        aria-checked={on}
        aria-label={on ? "Desconectar" : "Cancelar"}
        disabled={state.state === "disconnecting"}
        onClick={() => run((b) => b.disconnect())}
        className={cx(
          "relative h-[52px] w-[92px] rounded-full transition-colors duration-300 disabled:opacity-70",
          on ? "bg-cyan-600 shadow-[0_10px_30px_-8px_rgba(42,95,232,0.7)] dark:bg-cyan-500" : "bg-cyan-600/40 dark:bg-cyan-500/40",
        )}
      >
        <span
          className={cx(
            "absolute top-[5px] grid h-[42px] w-[42px] place-items-center rounded-full bg-white shadow transition-all duration-300",
            on ? "left-[45px]" : "left-[5px]",
          )}
        >
          {busy && <Loader2 size={18} className="animate-spin text-cyan-600" />}
        </span>
      </button>
      <p className={cx("mt-5 font-display text-lg font-bold", state.state === "reconnecting" ? "text-amber-600 dark:text-amber-400" : "text-slate-900 dark:text-white")}>
        {title}
      </p>
      <p className="mt-0.5 font-mono text-[13px] tabular-nums text-slate-500 dark:text-slate-400">{sub}</p>
      {state.state === "connected" && state.via_relay && (
        <p
          className="mt-2 rounded-full bg-amber-50 px-3 py-1 text-[11px] font-semibold text-amber-800 dark:bg-amber-400/10 dark:text-amber-200"
          title="La red no deja pasar UDP: el túnel va por una conexión TLS al servidor (más lenta). Vuelve a UDP solo cuando se pueda."
        >
          Conectado por relay
        </p>
      )}
      {state.state === "connected" && <Mesh mesh={state.mesh} viaRelay={state.via_relay} />}
    </div>
  );
}

const linkCopy: Record<LinkMode, { label: string; dot: string; text: string }> = {
  direct: { label: "Directo", dot: "bg-emerald-500", text: "text-emerald-700 dark:text-emerald-300" },
  trying: { label: "Probando", dot: "bg-amber-400 animate-pulse", text: "text-amber-700 dark:text-amber-300" },
  relayed: { label: "Por servidor", dot: "bg-slate-400", text: "text-slate-500 dark:text-slate-400" },
};

const natCopy: Record<NatType, { label: string; hint: string }> = {
  cone: { label: "NAT cono", hint: "Los enlaces directos pueden andar." },
  symmetric: { label: "NAT simétrico", hint: "Los enlaces directos solo andan con equipos que no tengan NAT simétrico." },
  blocked: { label: "UDP bloqueado", hint: "La red no deja pasar UDP: todo va por el servidor." },
  unknown: { label: "NAT sin determinar", hint: "No se pudo medir el tipo de NAT." },
};

/** Cómo llega el tráfico a un equipo: directo, por el servidor o por el relay del servidor. */
function linkLabel(mode: LinkMode, viaRelay: boolean) {
  if (mode === "relayed" && viaRelay) return { ...linkCopy.relayed, label: "Por relay" };
  return linkCopy[mode];
}

/** Enlaces directos del mesh (NetLoom 2.0). Solo aparece si el servidor tiene el mesh activo. */
function Mesh({ mesh, viaRelay }: { mesh: MeshInfo; viaRelay: boolean }) {
  if (mesh.disabled_locally || !mesh.server_enabled) return null;
  const direct = mesh.links.filter((l) => l.mode === "direct").length;
  const shown = mesh.links.slice(0, 4);
  const nat = viaRelay ? natCopy.blocked : mesh.nat_type ? natCopy[mesh.nat_type] : null;
  return (
    <div className="mt-6 w-full max-w-[300px] animate-fade-up">
      <p className="mb-1.5 flex items-center justify-between px-1 text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
        <span>Mesh</span>
        <span className="normal-case tracking-normal">
          {mesh.links.length === 0 ? "sin equipos en línea" : `${direct} de ${mesh.links.length} directos`}
        </span>
      </p>
      {(nat || mesh.firewall) && (
        <p className="mb-1.5 flex items-center justify-between px-1 text-[11px] text-slate-500 dark:text-slate-400">
          <span title={nat?.hint}>{nat ? `Este equipo: ${nat.label}` : ""}</span>
          {mesh.firewall && <span title="Lo que cada equipo puede abrir en este se controla con el firewall local.">Firewall local</span>}
        </p>
      )}
      {shown.length > 0 && (
        <ul className="rounded-2xl bg-white px-3 py-1 shadow-[0_1px_3px_rgba(15,27,51,0.08)] dark:bg-slate-900/70 dark:shadow-none dark:ring-1 dark:ring-white/[.06]">
          {shown.map((l) => {
            const c = linkLabel(l.mode, viaRelay);
            return (
              <li
                key={l.peer_id}
                className="flex items-center justify-between gap-3 border-b border-slate-100 py-2 last:border-0 dark:border-white/[.05]"
                title={`${l.tunnel_ip}${l.endpoint ? ` · ${l.endpoint}` : ""}`}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <span className={cx("h-2 w-2 shrink-0 rounded-full", c.dot)} />
                  <span className="truncate text-[13px] text-slate-800 dark:text-slate-100">{l.name}</span>
                </span>
                <span className={cx("shrink-0 text-[11px] font-semibold", c.text)}>{c.label}</span>
              </li>
            );
          })}
          {mesh.links.length > shown.length && (
            <li className="py-1.5 text-center text-[11px] text-slate-500">y {mesh.links.length - shown.length} más</li>
          )}
        </ul>
      )}
    </div>
  );
}

/** Pie: por dónde salimos, IP asignada y tráfico en vivo. */
function Footer() {
  const { snap, state } = useApp();
  const active = snap.profiles.find((p) => p.id === snap.active_id) ?? null;
  const c = state.state === "connected" ? state : null;
  const exit = c ? c.endpoint : active ? hostOf(active.base_url) : "—";
  const now = useNow();
  const expiry = sessionExpiryNotice(c?.session_expires_at, now);

  return (
    <div className="rounded-2xl bg-white px-4 py-1 shadow-[0_1px_3px_rgba(15,27,51,0.08)] dark:bg-slate-900/70 dark:shadow-none dark:ring-1 dark:ring-white/[.06]">
      <Line label="Salida" value={exit} title={c ? `${c.full_tunnel ? "Todo el tráfico" : `${c.routes.length} redes`} · MTU ${c.mtu}\n${c.routes.join("\n")}` : undefined} />
      <Line label="IP asignada" value={c?.tunnel_ip ?? "—"} />
      {c && c.dns.length > 0 && <Line label="DNS" value={c.dns.join(", ")} title={c.dns.join("\n")} />}
      {c?.server_version && <Line label="Servidor" value={`NetLoom ${c.server_version}`} />}
      {c?.update_required && (
        <div className="my-1 rounded-xl bg-amber-50 px-3 py-2 text-[12px] text-amber-800 dark:bg-amber-400/10 dark:text-amber-200">
          El servidor pide NetLoom {c.update_required} o más nuevo. Actualizá el cliente.
        </div>
      )}
      {expiry && <div className="my-1 rounded-xl bg-amber-50 px-3 py-2 text-[12px] text-amber-800 dark:bg-amber-400/10 dark:text-amber-200">{expiry}</div>}
      <div className="flex items-center justify-between py-2.5">
        <span className="text-[12px] text-slate-500 dark:text-slate-400">Tráfico</span>
        <span className="flex items-center gap-3 font-mono text-[13px] tabular-nums" title={c ? `Total: ↓ ${bytes(c.stats?.rx_bytes)}  ↑ ${bytes(c.stats?.tx_bytes)}` : undefined}>
          <span className="flex items-center gap-1 text-cyan-700 dark:text-cyan-300">
            <ArrowDown size={13} />
            {c ? `${bytes(c.rx_rate)}/s` : "—"}
          </span>
          <span className="flex items-center gap-1 text-slate-700 dark:text-slate-200">
            <ArrowUp size={13} />
            {c ? `${bytes(c.tx_rate)}/s` : "—"}
          </span>
        </span>
      </div>
    </div>
  );
}

function Line({ label, value, title }: { label: string; value: string; title?: string }) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-slate-100 py-2.5 dark:border-white/[.05]" title={title}>
      <span className="shrink-0 text-[12px] text-slate-500 dark:text-slate-400">{label}</span>
      <span className="truncate font-mono text-[13px] text-slate-800 dark:text-slate-100">{value}</span>
    </div>
  );
}
