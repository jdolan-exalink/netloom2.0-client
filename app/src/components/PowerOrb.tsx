import { Power } from "lucide-react";
import type { ConnState } from "../lib/types";
import { cx } from "./ui";

type Look = "off" | "busy" | "on" | "warn" | "error";

export function lookOf(s: ConnState): Look {
  switch (s.state) {
    case "connected":
      return "on";
    case "connecting":
    case "disconnecting":
      return "busy";
    case "reconnecting":
      return "warn";
    case "failed":
      return "error";
    default:
      return "off";
  }
}

/**
 * Botón principal (estética «Nórdico»): dos halos concéntricos y un disco.
 * Apagado: disco blanco con el ícono en cobalto. Conectado: disco cobalto
 * lleno con ícono blanco y halos que respiran. Conectando: arco que gira.
 */
export function PowerOrb({ state, onClick, disabled }: { state: ConnState; onClick(): void; disabled?: boolean }) {
  const look = lookOf(state);
  const halo = {
    off: "bg-transparent",
    busy: "bg-cyan-500/[.06]",
    on: "bg-cyan-500/[.08] dark:bg-cyan-400/[.10]",
    warn: "bg-amber-500/[.07]",
    error: "bg-red-500/[.06]",
  }[look];
  const halo2 = {
    off: "bg-slate-100 dark:bg-white/[.04]",
    busy: "bg-cyan-500/[.10]",
    on: "bg-cyan-500/[.14] dark:bg-cyan-400/[.16]",
    warn: "bg-amber-500/[.12]",
    error: "bg-red-500/[.10]",
  }[look];
  const disc = {
    off: "bg-white text-cyan-600 shadow-[0_8px_24px_-8px_rgba(15,27,51,0.25)] dark:bg-slate-800 dark:text-cyan-300 dark:shadow-black/40",
    busy: "bg-white text-cyan-600 shadow-[0_8px_24px_-8px_rgba(15,27,51,0.25)] dark:bg-slate-800 dark:text-cyan-300",
    on: "bg-gradient-to-br from-cyan-500 via-cyan-600 to-cyan-700 text-white shadow-[0_18px_40px_-10px_rgba(42,95,232,0.6)]",
    warn: "bg-white text-amber-600 shadow-[0_8px_24px_-8px_rgba(15,27,51,0.25)] dark:bg-slate-800 dark:text-amber-400",
    error: "bg-white text-red-600 shadow-[0_8px_24px_-8px_rgba(15,27,51,0.25)] dark:bg-slate-800 dark:text-red-400",
  }[look];

  return (
    <div className={cx("relative grid h-[232px] w-[232px] place-items-center rounded-full transition-colors duration-700", halo)}>
      {look === "on" && <span className="absolute inset-[20px] rounded-full bg-cyan-500/20 animate-ripple" />}
      <div className={cx("relative grid h-[192px] w-[192px] place-items-center rounded-full transition-colors duration-700", halo2)}>
        {(look === "busy" || look === "warn") && (
          <span
            className="absolute inset-0 rounded-full animate-orbit"
            style={{
              background: `conic-gradient(from 0deg, transparent 0 62%, ${look === "warn" ? "#d97706" : "#2A5FE8"} 90%, transparent 100%)`,
              WebkitMask: "radial-gradient(farthest-side, transparent calc(100% - 3px), #000 calc(100% - 2px))",
              mask: "radial-gradient(farthest-side, transparent calc(100% - 3px), #000 calc(100% - 2px))",
            }}
          />
        )}
        <button
          type="button"
          onClick={onClick}
          disabled={disabled}
          aria-label={look === "on" ? "Desconectar" : look === "busy" || look === "warn" ? "Cancelar" : "Conectar"}
          className={cx(
            "relative grid h-[150px] w-[150px] place-items-center rounded-full transition-all duration-500 hover:scale-[1.02] active:scale-[.97] disabled:opacity-60",
            disc,
          )}
        >
          <Power size={48} strokeWidth={2.2} />
        </button>
      </div>
    </div>
  );
}
