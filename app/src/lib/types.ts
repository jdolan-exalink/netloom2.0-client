// Espejo de los tipos serializados por netloom-core / src-tauri.

export type ErrorKind =
  | "auth" | "tls" | "network" | "server" | "invalid_config" | "profile"
  | "tunnel" | "permission" | "no_handshake" | "storage" | "session_active" | "session_expired" | "cancelled" | "unsupported";

export type AuthMethod = "auto" | "ad" | "local";

export type TlsMode = { mode: "verify" } | { mode: "pinned"; sha256: string } | { mode: "insecure" };

export interface RoutingPolicy {
  full_tunnel: boolean;
  allowed_ips_override: string[];
  lan_exclude: string[];
  auto_lan_exclude: boolean;
}

export interface Profile {
  id: string;
  name: string;
  base_url: string;
  username: string;
  device_name: string;
  tls: TlsMode;
  allow_plain_http: boolean;
  routing: RoutingPolicy;
  wg_port_override: number | null;
  mtu_override: number | null;
  auth_method: AuthMethod;
  mesh: boolean;
  mesh_listen_port: number;
}

export interface ProfileView extends Profile {
  has_password: boolean;
}

export type Theme = "system" | "dark" | "light";

export interface Settings {
  auto_connect: boolean;
  start_on_boot: boolean;
  theme: Theme;
  auto_reconnect: boolean;
}

export interface TunnelStats {
  rx_bytes: number;
  tx_bytes: number;
  last_handshake_secs: number | null;
}

export type ConnectStep = "authenticating" | "fetching_config" | "starting_tunnel" | "waiting_handshake";

export interface ConnectedInfo {
  profile_id: string;
  profile_name: string;
  tunnel_ip: string | null;
  endpoint: string;
  since_unix: number;
  stats: TunnelStats | null;
  rx_rate: number;
  tx_rate: number;
  routes: string[];
  full_tunnel: boolean;
  mtu: number;
  notes: string[];
  dns: string[];
  revision: number;
  mesh: MeshInfo;
  /** Versión del servidor (2.1 o más nuevo). */
  server_version: string | null;
  /** Versión mínima que pide el servidor, solo si este cliente quedó viejo. */
  update_required: string | null;
  /** Cuándo vence la sesión de este equipo en el servidor (ISO 8601); null si no vence. */
  session_expires_at: string | null;
  /** El túnel con el servidor va por el relay TLS (la red bloquea UDP). */
  via_relay: boolean;
}

export type LinkMode = "trying" | "direct" | "relayed";

export interface MeshLinkView {
  peer_id: number;
  name: string;
  tunnel_ip: string;
  mode: LinkMode;
  endpoint: string | null;
}

export interface MeshInfo {
  server_enabled: boolean | null;
  disabled_locally: boolean;
  listen_port: number | null;
  links: MeshLinkView[];
  /** Tipo de NAT de este equipo (STUN); null si el servidor no tiene STUN. */
  nat_type: NatType | null;
  /** Las reglas del mesh se aplican con el firewall del equipo. */
  firewall: boolean;
}

export type NatType = "cone" | "symmetric" | "blocked" | "unknown";

export type ConnState =
  | { state: "disconnected" }
  | { state: "connecting"; profile_id: string; step: ConnectStep; attempt: number | null }
  | ({ state: "connected" } & ConnectedInfo)
  | { state: "reconnecting"; profile_id: string; attempt: number; retry_in_secs: number; reason: string }
  | { state: "disconnecting" }
  | { state: "failed"; kind: ErrorKind; message: string; client_public_key: string | null };

export interface Snapshot {
  profiles: ProfileView[];
  active_id: string | null;
  settings: Settings;
  state: ConnState;
  version: string;
  platform: string;
  demo: boolean;
}

export interface UiError {
  kind: ErrorKind;
  message: string;
}
