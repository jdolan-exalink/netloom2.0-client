// Puente con el núcleo en Rust. Dentro de Tauri usa `invoke`; en un navegador
// (vista previa del diseño) usa un simulador con el mismo contrato.

import type { ConnState, Profile, ProfileView, Settings, Snapshot, UiError } from "./types";

export interface Backend {
  snapshot(): Promise<Snapshot>;
  saveProfile(profile: Profile, password: string | null): Promise<ProfileView>;
  deleteProfile(id: string): Promise<void>;
  setActive(id: string): Promise<void>;
  connect(): Promise<void>;
  disconnect(): Promise<void>;
  saveSettings(s: Settings): Promise<Settings>;
  probeFingerprint(url: string): Promise<string>;
  readLogs(maxLines?: number): Promise<string[]>;
  onState(cb: (s: ConnState) => void): () => void;
  window: { minimize(): void; hide(): void; startDrag(): void };
  quit(): Promise<void>;
}

export const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export function asUiError(e: unknown): UiError {
  if (e && typeof e === "object" && "message" in e) return e as UiError;
  return { kind: "server", message: String(e) };
}

async function tauriBackend(): Promise<Backend> {
  const { invoke } = await import("@tauri-apps/api/core");
  const { listen } = await import("@tauri-apps/api/event");
  const { getCurrentWindow } = await import("@tauri-apps/api/window");
  const win = getCurrentWindow();
  return {
    snapshot: () => invoke("get_snapshot"),
    saveProfile: (profile, password) => invoke("save_profile", { input: { profile, password } }),
    deleteProfile: (id) => invoke("delete_profile", { id }),
    setActive: (id) => invoke("set_active", { id }),
    connect: () => invoke("connect"),
    disconnect: () => invoke("disconnect"),
    saveSettings: (settings) => invoke("save_settings", { settings }),
    probeFingerprint: (url) => invoke("probe_fingerprint", { url }),
    readLogs: (maxLines) => invoke("read_logs", { maxLines }),
    onState(cb) {
      let un: (() => void) | undefined;
      let dead = false;
      listen<ConnState>("conn-state", (e) => cb(e.payload)).then((u) => (dead ? u() : (un = u)));
      return () => {
        dead = true;
        un?.();
      };
    },
    window: {
      minimize: () => void win.minimize(),
      hide: () => void win.hide(),
      startDrag: () => void win.startDragging(),
    },
    quit: () => invoke("quit"),
  };
}

let instance: Promise<Backend> | null = null;
export function backend(): Promise<Backend> {
  if (!instance) instance = isTauri ? tauriBackend() : import("./mock").then((m) => m.mockBackend());
  return instance;
}
