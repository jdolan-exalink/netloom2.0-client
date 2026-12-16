import type { ConnectStep, ErrorKind } from "./types";

export function bytes(n: number | undefined | null): string {
  if (n == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1000 && i < u.length - 1) {
    v /= 1000;
    i++;
  }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${u[i]}`;
}

export function clock(totalSecs: number): string {
  const s = Math.max(0, Math.floor(totalSecs));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const pad = (x: number) => String(x).padStart(2, "0");
  return `${pad(h)}:${pad(m)}:${pad(s % 60)}`;
}

export function ago(secs: number | null | undefined): string {
  if (secs == null) return "esperando";
  if (secs < 5) return "ahora";
  if (secs < 60) return `hace ${secs} s`;
  return `hace ${Math.floor(secs / 60)} min`;
}

export const stepLabel: Record<ConnectStep, string> = {
  authenticating: "Autenticando",
  fetching_config: "Descargando configuración",
  starting_tunnel: "Levantando el túnel",
  waiting_handshake: "Esperando respuesta del servidor",
};

export const stepOrder: ConnectStep[] = ["authenticating", "fetching_config", "starting_tunnel", "waiting_handshake"];

/** Título y sugerencia accionable por tipo de error. */
export const errorCopy: Record<ErrorKind, { title: string; hint: string }> = {
  auth: { title: "Credenciales incorrectas", hint: "Revisá el usuario y la contraseña del nodo." },
  tls: { title: "Certificado no válido", hint: "Si el servidor usa un certificado propio, fijá su huella en el nodo." },
  network: { title: "Servidor inalcanzable", hint: "Comprobá tu conexión a internet y la URL del nodo." },
  server: { title: "Error del servidor", hint: "Probá de nuevo en unos minutos o avisá a tu administrador." },
  invalid_config: { title: "Configuración rechazada", hint: "El servidor envió datos que no son válidos. Avisá a tu administrador." },
  profile: { title: "Nodo incompleto", hint: "Editá el nodo y completá los datos que faltan." },
  tunnel: { title: "No se pudo levantar el túnel", hint: "Verificá que WireGuard esté instalado." },
  permission: { title: "Faltan permisos", hint: "Abrí NETLoom como administrador." },
  no_handshake: { title: "El servidor no responde", hint: "Tu equipo no está dado de alta o el puerto UDP está bloqueado." },
  storage: { title: "Error de almacenamiento", hint: "No se pudo leer o guardar la configuración local." },
  session_active: { title: "Sesión abierta en otro equipo", hint: "Desconectá la VPN en el otro equipo y probá de nuevo." },
  session_expired: { title: "Sesión vencida", hint: "Escribí tu contraseña y conectá de nuevo." },
  cancelled: { title: "Conexión cancelada", hint: "" },
  unsupported: { title: "No disponible todavía", hint: "Esta función llega en una próxima versión." },
};

/** Aviso cuando a la sesión del equipo le queda menos de un día (`session_expires_at`). */
export function sessionExpiryNotice(expiresAt: string | null | undefined, nowSecs: number): string | null {
  if (!expiresAt) return null;
  const at = Date.parse(expiresAt) / 1000;
  if (Number.isNaN(at)) return null;
  const left = at - nowSecs;
  if (left <= 0 || left >= 86_400) return null;
  const when = left < 3_600 ? `${Math.max(1, Math.round(left / 60))} min` : `${Math.round(left / 3_600)} h`;
  return `Tu sesión vence en ${when}. Después vas a tener que volver a iniciar sesión.`;
}

export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

export function initials(name: string): string {
  const parts = name.replace(/[()]/g, "").trim().split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "") + (parts[1]?.[0] ?? parts[0]?.[1] ?? "")).toUpperCase() || "··";
}
