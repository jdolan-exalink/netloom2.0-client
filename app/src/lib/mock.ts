// Simulador del núcleo para la vista previa en navegador. Reproduce la misma
// máquina de estados (autenticación → config → túnel → handshake) con tiempos reales.

import type { Backend } from "./backend";
import type { ConnState, MeshLinkView, Profile, ProfileView, Settings, Snapshot } from "./types";

const uuid = () =>
  "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
  });

const baseRouting = { full_tunnel: false, allowed_ips_override: [], lan_exclude: [], auto_lan_exclude: true };
const v2 = { auth_method: "auto" as const, mesh: true, mesh_listen_port: 51821 };

function seed(): ProfileView[] {
  return [
    {
      id: uuid(), name: "Oficina Central", base_url: "https://vpn.netloom.io:7772", username: "ana",
      device_name: "NB-ANA", tls: { mode: "verify" }, allow_plain_http: false, routing: { ...baseRouting },
      wg_port_override: null, mtu_override: null, has_password: true, ...v2,
    },
    {
      id: uuid(), name: "Planta Rosario", base_url: "https://rosario.netloom.io:7772", username: "ana",
      device_name: "NB-ANA", tls: { mode: "pinned", sha256: "d57ab58e36aa023c805d12726836c7141ca1d7076b2a1f0e9c3d4b5a69788796" },
      allow_plain_http: false, routing: { ...baseRouting }, wg_port_override: null, mtu_override: null, has_password: true, ...v2,
    },
    {
      id: uuid(), name: "Laboratorio (sin clave)", base_url: "https://lab.netloom.io:7772", username: "ana",
      device_name: "NB-ANA", tls: { mode: "verify" }, allow_plain_http: false, routing: { ...baseRouting, full_tunnel: true },
      wg_port_override: null, mtu_override: null, has_password: false, ...v2,
    },
  ];
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const ts = () => new Date().toISOString().replace("T", " ").slice(0, 19);

export function mockBackend(): Backend {
  let profiles = seed();
  let activeId: string | null = profiles[0].id;
  let settings: Settings = { auto_connect: false, start_on_boot: true, theme: "system", auto_reconnect: true };
  let state: ConnState = { state: "disconnected" };
  let run = 0;
  let statsTimer: number | undefined;
  const listeners = new Set<(s: ConnState) => void>();
  const logs: string[] = [`${ts()}  INFO [app] NETLoom 2.1.1 (vista previa en navegador)`];

  const log = (lvl: string, msg: string) => logs.push(`${ts()}  ${lvl} ${msg}`);
  const set = (s: ConnState) => {
    state = s;
    listeners.forEach((l) => l(s));
  };
  const active = () => profiles.find((p) => p.id === activeId) ?? profiles[0];

  async function connectFlow() {
    const my = ++run;
    const p = active();
    if (!p) return;
    const step = (s: "authenticating" | "fetching_config" | "starting_tunnel" | "waiting_handshake") =>
      set({ state: "connecting", profile_id: p.id, step: s, attempt: null });
    log("INFO", `[connect] nodo '${p.name}' (${p.base_url})`);
    step("authenticating");
    await sleep(700);
    if (my !== run) return;
    if (!p.has_password) {
      log("WARN", "[connect] Profile: Falta la contraseña del nodo.");
      return set({ state: "failed", kind: "profile", message: "Falta la contraseña del nodo.", client_public_key: null });
    }
    step("fetching_config");
    await sleep(600);
    if (my !== run) return;
    step("starting_tunnel");
    await sleep(700);
    if (my !== run) return;
    step("waiting_handshake");
    await sleep(900);
    if (my !== run) return;
    const routes = p.routing.full_tunnel ? ["0.0.0.0/0", "::/0"] : ["100.79.0.0/16", "172.17.0.0/24"];
    const since = Math.floor(Date.now() / 1000);
    log("INFO", `[connect] conectado: ${routes.length} rutas, endpoint vpn.netloom.io:51820`);
    const notes = p.routing.full_tunnel ? [] : ["192.168.70.0/24 contiene una IP local: se excluye para no cortar la LAN."];
    let rx = 18_000, tx = 6_000;
    let rxRate = 0, txRate = 0;
    const links: MeshLinkView[] = [
      { peer_id: 11, name: "ana@empresa.local", tunnel_ip: "100.79.0.11", mode: "trying", endpoint: "190.2.10.4:51821" },
      { peer_id: 12, name: "deposito@empresa.local", tunnel_ip: "100.79.0.12", mode: "trying", endpoint: "181.30.5.9:40112" },
      { peer_id: 13, name: "juan@empresa.local", tunnel_ip: "100.79.0.13", mode: "trying", endpoint: "192.168.70.31:51821" },
    ];
    let ticks = 0;
    const tick = () => {
      ticks++;
      if (ticks === 3) links[0].mode = "direct";
      if (ticks === 4) links[2].mode = "direct";
      if (ticks === 6) Object.assign(links[1], { mode: "relayed", endpoint: null });
      rxRate = Math.round(40_000 + Math.random() * 380_000);
      txRate = Math.round(9_000 + Math.random() * 60_000);
      rx += rxRate;
      tx += txRate;
      set({
        state: "connected", profile_id: p.id, profile_name: p.name, tunnel_ip: "100.79.0.6",
        endpoint: "vpn.netloom.io:51820", since_unix: since, routes, full_tunnel: p.routing.full_tunnel, mtu: p.mtu_override ?? 1380, notes, rx_rate: rxRate, tx_rate: txRate, server_version: "2.1.0", update_required: null,
        session_expires_at: new Date((since + 20 * 3600) * 1000).toISOString(),
        dns: ["100.79.0.1", "empresa.local"], revision: 5,
        via_relay: false,
        mesh: { server_enabled: true, disabled_locally: !p.mesh, listen_port: p.mesh ? p.mesh_listen_port : null, links: links.map((l) => ({ ...l })), nat_type: "cone", firewall: true },
        stats: { rx_bytes: Math.round(rx), tx_bytes: Math.round(tx), last_handshake_secs: Math.floor((Date.now() / 1000 - since) % 120) },
      });
    };
    tick();
    statsTimer = window.setInterval(tick, 1000);
  }

  async function teardown() {
    run++;
    window.clearInterval(statsTimer);
    if (state.state === "disconnected") return;
    set({ state: "disconnecting" });
    await sleep(500);
    log("INFO", "[disconnect] túnel abajo");
    set({ state: "disconnected" });
  }

  const snapshot = (): Snapshot => ({
    profiles: structuredClone(profiles), active_id: activeId, settings: { ...settings }, state,
    version: "2.1.1", platform: "windows", demo: true,
  });

  const busy = () => !["disconnected", "failed"].includes(state.state);

  return {
    snapshot: async () => snapshot(),
    async saveProfile(profile: Profile, password) {
      if (!profile.name.trim()) throw { kind: "profile", message: "El nombre del nodo es obligatorio." };
      if (!profile.username.trim()) throw { kind: "profile", message: "El usuario es obligatorio." };
      let url = profile.base_url.trim();
      if (!url.includes("://")) url = `https://${url}`;
      if (url.startsWith("http://") && !profile.allow_plain_http)
        throw { kind: "profile", message: "La URL usa http://: la contraseña viajaría sin cifrar. Usá https:// o activá 'Permitir HTTP sin cifrar'." };
      const prev = profiles.find((p) => p.id === profile.id);
      const saved: ProfileView = {
        ...profile, base_url: url.replace(/\/+$/, ""), name: profile.name.trim(),
        has_password: (password?.length ?? 0) > 0 || (prev?.has_password ?? false),
      };
      profiles = prev ? profiles.map((p) => (p.id === saved.id ? saved : p)) : [...profiles, saved];
      if (!activeId) activeId = saved.id;
      log("INFO", `[nodos] guardado '${saved.name}'`);
      return saved;
    },
    async deleteProfile(id) {
      if (id === activeId && busy()) throw { kind: "profile", message: "Desconectá la VPN antes de borrar el nodo en uso." };
      profiles = profiles.filter((p) => p.id !== id);
      if (activeId === id) activeId = profiles[0]?.id ?? null;
    },
    async setActive(id) {
      if (busy()) throw { kind: "profile", message: "Desconectá la VPN antes de cambiar el nodo activo." };
      activeId = id;
    },
    async connect() {
      if (!busy()) void connectFlow();
    },
    disconnect: teardown,
    async saveSettings(s) {
      settings = { ...s };
      return settings;
    },
    async probeFingerprint() {
      await sleep(600);
      return "D5:7A:B5:8E:36:AA:02:3C:80:5D:12:72:68:36:C7:14:1C:A1:D7:07:6B:2A:1F:0E:9C:3D:4B:5A:69:78:87:96";
    },
    readLogs: async (n = 400) => logs.slice(-n),
    onState(cb) {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    window: { minimize() {}, hide() {}, startDrag() {} },
    async quit() {},
  };
}
