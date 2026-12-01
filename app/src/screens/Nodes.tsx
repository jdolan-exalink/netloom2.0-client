import { ArrowLeft, AlertCircle, Check, KeyRound, Lock, MoreVertical, Pencil, Plus, ShieldAlert, Trash2, Globe2 } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, Dialog, IconButton, ScreenHeader, cx } from "../components/ui";
import { useApp } from "../lib/app";
import { hostOf, initials } from "../lib/format";
import type { ProfileView } from "../lib/types";

export function Nodes() {
  const { snap, state, run, go } = useApp();
  const [menu, setMenu] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<ProfileView | null>(null);
  const locked = !["disconnected", "failed"].includes(state.state);

  const pick = async (p: ProfileView) => {
    if (p.id === snap.active_id) return go({ name: "home" });
    const ok = await run(async (b) => {
      await b.setActive(p.id);
      return true;
    });
    if (ok) go({ name: "home" });
  };

  return (
    <div className="relative flex h-full flex-col" onClick={() => setMenu(null)}>
      <ScreenHeader
        title="Nodos"
        left={
          <IconButton label="Volver" onClick={() => go({ name: "home" })}>
            <ArrowLeft size={19} />
          </IconButton>
        }
        subtitle={`${snap.profiles.length} ${snap.profiles.length === 1 ? "servidor" : "servidores"} configurados`}
        right={
          <button
            type="button"
            onClick={() => go({ name: "edit", id: null })}
            className="flex items-center gap-1.5 rounded-full bg-cyan-600 px-4 py-2 text-[13px] font-semibold text-white shadow-lg shadow-cyan-600/25 dark:bg-cyan-500 transition-transform active:scale-95"
          >
            <Plus size={15} strokeWidth={3} /> Agregar
          </button>
        }
      />
      {locked && (
        <p className="mx-5 mb-3 flex items-center gap-2 rounded-2xl bg-amber-500/10 px-3 py-2 text-[11px] font-semibold text-amber-700 dark:text-amber-400">
          <Lock size={13} /> Desconectá la VPN para cambiar de nodo.
        </p>
      )}
      <div className="flex-1 space-y-2.5 overflow-y-auto px-5 pb-6">
        {snap.profiles.length === 0 && <Empty onAdd={() => go({ name: "edit", id: null })} />}
        {snap.profiles.map((p, i) => {
          const active = p.id === snap.active_id;
          return (
            <div key={p.id} className={cx("relative animate-fade-up", menu === p.id && "z-30")} style={{ animationDelay: `${i * 40}ms` }}>
              <Card
                className={cx(
                  "flex cursor-pointer items-center gap-3 p-3.5 transition-all",
                  active ? "!border-cyan-600 ring-1 ring-cyan-600 dark:!border-cyan-400 dark:ring-cyan-400" : "hover:border-slate-300 dark:hover:border-white/[.12]",
                  locked && !active && "cursor-not-allowed opacity-60",
                )}
              >
                <button type="button" disabled={locked && !active} onClick={() => pick(p)} className="flex min-w-0 flex-1 items-center gap-3 text-left">
                  <span
                    className={cx(
                      "grid h-12 w-12 shrink-0 place-items-center rounded-full text-sm font-bold",
                      active ? "bg-cyan-600 text-white shadow-lg shadow-cyan-600/25 dark:bg-cyan-500" : "bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-300",
                    )}
                  >
                    {initials(p.name)}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-1.5">
                      <span className="truncate text-sm font-bold text-slate-900 dark:text-white">{p.name}</span>
                      {active && <Check size={14} strokeWidth={3} className="shrink-0 text-cyan-500" />}
                    </span>
                    <span className="block truncate font-mono text-[11px] text-slate-500">{hostOf(p.base_url)}</span>
                    <span className="mt-1.5 flex flex-wrap gap-1">
                      {p.tls.mode === "pinned" && (
                        <Badge tone="cyan">
                          <KeyRound size={9} /> Huella fijada
                        </Badge>
                      )}
                      {p.tls.mode === "insecure" && (
                        <Badge tone="red">
                          <ShieldAlert size={9} /> TLS sin verificar
                        </Badge>
                      )}
                      {p.routing.full_tunnel && (
                        <Badge tone="slate">
                          <Globe2 size={9} /> Túnel completo
                        </Badge>
                      )}
                      {!p.has_password && (
                        <Badge tone="amber">
                          <AlertCircle size={9} /> Sin contraseña
                        </Badge>
                      )}
                    </span>
                  </span>
                </button>
                <IconButton
                  label="Opciones"
                  onClick={(e) => {
                    e.stopPropagation();
                    setMenu(menu === p.id ? null : p.id);
                  }}
                  className={menu === p.id ? "!text-cyan-500" : ""}
                >
                  <MoreVertical size={18} />
                </IconButton>
              </Card>
              {menu === p.id && (
                <div className="absolute right-3 top-14 z-20 w-44 overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xl animate-fade-up dark:border-white/[.08] dark:bg-slate-800">
                  <button type="button" onClick={() => go({ name: "edit", id: p.id })} className="flex w-full items-center gap-2.5 px-4 py-3 text-xs font-bold text-slate-700 hover:bg-slate-50 dark:text-slate-200 dark:hover:bg-white/5">
                    <Pencil size={14} className="text-cyan-500" /> Editar nodo
                  </button>
                  <button type="button" onClick={() => setConfirm(p)} className="flex w-full items-center gap-2.5 px-4 py-3 text-xs font-bold text-red-500 hover:bg-red-500/10">
                    <Trash2 size={14} /> Eliminar
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </div>
      <Dialog
        open={!!confirm}
        icon={<AlertCircle size={28} />}
        title={`¿Eliminar "${confirm?.name}"?`}
        body="Se borran la configuración del nodo y su contraseña guardada en este equipo."
      >
        <Button
          variant="danger"
          onClick={async () => {
            const id = confirm!.id;
            setConfirm(null);
            await run((b) => b.deleteProfile(id), "Nodo eliminado");
          }}
        >
          Sí, eliminar
        </Button>
        <Button variant="ghost" onClick={() => setConfirm(null)}>
          Cancelar
        </Button>
      </Dialog>
    </div>
  );
}

function Empty({ onAdd }: { onAdd(): void }) {
  return (
    <Card className="flex flex-col items-center px-6 py-10 text-center">
      <span className="grid h-14 w-14 place-items-center rounded-2xl bg-cyan-500/10 text-cyan-500">
        <Globe2 size={26} />
      </span>
      <p className="mt-4 text-sm font-bold text-slate-900 dark:text-white">Todavía no hay nodos</p>
      <p className="mt-1 text-xs text-slate-500">Pedile a tu administrador la URL del servidor y tus credenciales.</p>
      <Button className="mt-5" onClick={onAdd}>
        <Plus size={15} /> Agregar nodo
      </Button>
    </Card>
  );
}
