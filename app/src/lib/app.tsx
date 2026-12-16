import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { asUiError, backend, type Backend } from "./backend";
import type { ConnState, Snapshot, UiError } from "./types";

export type Screen = { name: "home" } | { name: "nodes" } | { name: "edit"; id: string | null } | { name: "settings" } | { name: "logs" };

interface Toast {
  id: number;
  tone: "ok" | "error" | "info";
  text: string;
}

interface Ctx {
  be: Backend;
  snap: Snapshot;
  state: ConnState;
  screen: Screen;
  go(s: Screen): void;
  refresh(): Promise<void>;
  /** Ejecuta una acción del backend y muestra el error, si lo hay, como aviso. */
  run<T>(fn: (be: Backend) => Promise<T>, ok?: string): Promise<T | undefined>;
  toast(text: string, tone?: Toast["tone"]): void;
  toasts: Toast[];
}

const AppCtx = createContext<Ctx | null>(null);

export function useApp(): Ctx {
  const c = useContext(AppCtx);
  if (!c) throw new Error("useApp fuera del proveedor");
  return c;
}

function applyTheme(theme: Snapshot["settings"]["theme"]) {
  // En la vista previa web, el visor puede forzar el tema con data-theme.
  const forced = document.documentElement.dataset.theme;
  if (theme === "system" && (forced === "dark" || forced === "light")) theme = forced;
  const dark = theme === "dark" || (theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
  document.documentElement.style.colorScheme = dark ? "dark" : "light";
}

export function AppProvider({ children }: { children: ReactNode }) {
  const [be, setBe] = useState<Backend | null>(null);
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [state, setState] = useState<ConnState>({ state: "disconnected" });
  const [screen, setScreen] = useState<Screen>({ name: "home" });
  const [toasts, setToasts] = useState<Toast[]>([]);
  const seq = useRef(0);

  useEffect(() => {
    let off: (() => void) | undefined;
    backend().then(async (b) => {
      setBe(b);
      const s = await b.snapshot();
      setSnap(s);
      setState(s.state);
      off = b.onState(setState);
    });
    return () => off?.();
  }, []);

  useEffect(() => {
    if (!snap) return;
    applyTheme(snap.settings.theme);
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const h = () => applyTheme(snap.settings.theme);
    mq.addEventListener("change", h);
    return () => mq.removeEventListener("change", h);
  }, [snap?.settings.theme]);

  const toast = useCallback((text: string, tone: Toast["tone"] = "info") => {
    const id = ++seq.current;
    setToasts((t) => [...t.slice(-2), { id, tone, text }]);
    window.setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3800);
  }, []);

  const refresh = useCallback(async () => {
    if (!be) return;
    const s = await be.snapshot();
    setSnap(s);
    setState(s.state);
  }, [be]);

  // Sesión vencida: el núcleo borró la contraseña guardada; el login tiene que pedirla.
  const expired = state.state === "failed" && state.kind === "session_expired";
  useEffect(() => {
    if (expired) void refresh();
  }, [expired, refresh]);

  const run = useCallback(
    async <T,>(fn: (b: Backend) => Promise<T>, ok?: string) => {
      if (!be) return undefined;
      try {
        const r = await fn(be);
        await refresh();
        if (ok) toast(ok, "ok");
        return r;
      } catch (e) {
        const err: UiError = asUiError(e);
        toast(err.message, "error");
        return undefined;
      }
    },
    [be, refresh, toast],
  );

  const value = useMemo<Ctx | null>(
    () => (be && snap ? { be, snap, state, screen, go: setScreen, refresh, run, toast, toasts } : null),
    [be, snap, state, screen, refresh, run, toast, toasts],
  );

  if (!value) return <div className="h-full bg-slate-50 dark:bg-ink" />;
  return <AppCtx.Provider value={value}>{children}</AppCtx.Provider>;
}
