# NETLoom 2.0: cliente de escritorio

Cliente para servidores **NetLoom 2.0** (también funciona con 1.x). Parte del cliente
Rust/Tauri `netloom-rs/` (misma UI «Nórdico» minimalista y mismo núcleo) y suma lo nuevo
del servidor 2.0: API solo por HTTPS 7772, login con Active Directory, revisiones
confirmadas, DNS y **mesh** (enlaces WireGuard directos entre equipos).

```
netloom2-client/
├── crates/netloom-core/   Núcleo sin UI (toda la lógica, con tests)
│   ├── api.rs             Login (auth_method), config, delta, latido, mesh, huella TLS
│   ├── mesh.rs            Máquina de estados del mesh (lógica pura, con tests)
│   ├── wgconf.rs          JSON del servidor → config WireGuard validada (DNS, ListenPort)
│   ├── routing.rs         Túnel completo/parcial, override y exclusión de LAN
│   ├── controller.rs      Actor único: conexión, latido cada 10 s, sync, mesh
│   ├── profile.rs/store.rs  Nodos y ajustes (JSON atómico, sin secretos)
│   ├── secrets.rs         Contraseña y token en el almacén seguro del sistema
│   └── tunnel/            Backends: windows.rs, unix.rs, mock.rs (+ `wg set` para el mesh)
└── app/                   Aplicación de escritorio (Tauri 2 + React)
```

## Qué cambia para NetLoom 2.0

| Servidor 2.0 | Cliente |
| --- | --- |
| API de clientes solo en `https://servidor:7772` con certificado autofirmado | Si el nodo no indica puerto se usa 7772. Huella SHA-256 fijada (botón para leerla). Nunca baja a HTTP solo |
| Login con AD (`DOMINIO\usuario`) y `auth_method` | Selector «Automático / Dominio (AD) / Local» en el nodo |
| Detecta el SO por el User-Agent | `NETLoom/2.1.0 (Windows NT 10.0)`, `(X11; Linux)`, `(Macintosh; Mac OS X)` |
| 409 si hubo un latido hace menos de 30 s | Reintenta el login 3 veces cada 15 s; si sigue, avisa «sesión abierta en otro equipo» |
| Revisiones por equipo: `config/delta?client_revision=N` y `applied_revision` en `/status` | Guarda la revisión solo después de aplicar (túnel + rutas + handshake) y la confirma en cada latido |
| `dns` (IPs y dominios) por equipo o global | `DNS = ip, ip, dominio` en el túnel; también acepta `dns_domains` / `vpn_domain` si el servidor los manda. Se muestra en el pie |
| Mesh: `/mesh/candidates`, `GET /mesh`, `/mesh/status` | Puerto UDP fijo (51821, configurable). Cada 10 s: candidatos → pares autorizados → prueba directa → reporte. Ver abajo |
| `GET /settings` informa `server_version` y `min_client_version` (servidor 2.1) | Muestra la versión del servidor en el pie y avisa «Actualizá el cliente» si este quedó por debajo del mínimo. Conecta igual |

### Cómo funciona el mesh en el cliente

1. El túnel usa un `ListenPort` fijo. El hub ve ese puerto detrás del NAT y se lo pasa a
   los otros equipos como primer candidato (hace de STUN). El cliente suma sus IPs de LAN.
2. Por cada par autorizado agrega un peer WireGuard **sin AllowedIPs** apuntando al primer
   endpoint. El tráfico sigue por el hub mientras el keepalive intenta el handshake.
3. Con handshake, le asigna `ip_del_par/32`: WireGuard prefiere la ruta más específica y el
   tráfico con ese equipo pasa a ir directo.
4. Sin handshake en 20 s prueba el siguiente endpoint. Si ninguno responde, quita el peer
   (vuelve el hub) y reintenta en 60 s. Si un enlace directo se cae, vuelve al hub mientras prueba de nuevo.
5. Los peers se manejan con `wg set` sobre la interfaz ya levantada (Windows: `wg.exe` de
   WireGuard para Windows; Linux: `wg`). Contra un servidor 1.x (404) el mesh queda apagado.

La UI muestra debajo del interruptor cada equipo como **Directo**, **Probando** o **Por servidor**.

## Seguridad (heredado del cliente Rust)

- Claves y contraseñas son tipos `Secret`/`WgKey`, que nunca se imprimen (hay tests).
- No descarga nada al ejecutarse: el instalador trae el MSI oficial de WireGuard verificado.
- Nunca pasa de HTTPS a HTTP por su cuenta. `http://` exige activar una opción explícita.
- Todo lo que manda el servidor se valida por tipo antes de llegar al `.conf` o a `wg set`
  (los hooks `PostUp` se ignoran; endpoints del mesh como `SocketAddr`, claves como base64 de 32 bytes).

## Probarlo

Requisitos: Rust 1.80+, Node 20+, y en Windows [WebView2](https://developer.microsoft.com/microsoft-edge/webview2/)
(viene con Windows 11) y [WireGuard para Windows](https://www.wireguard.com/install/).

```powershell
cd netloom2-client/app
npm install

# Modo demo: servidor y túnel simulados, sin admin ni servidor real.
# Contraseña de los nodos de ejemplo: "demo".
$env:NETLOOM_DEMO=1; npm run tauri dev

# Modo real (pide UAC en el build de release)
npm run tauri build      # instalador NSIS/MSI en src-tauri/target/release/bundle
```

Tests del núcleo (no necesitan Windows ni admin):

```bash
cargo test -p netloom-core
```

Solo la UI, en el navegador, con el núcleo simulado en TypeScript: `npm run dev` y abrir `http://localhost:1420`.

## Decisiones de diseño

- **Tauri y no Electron:** el binario pesa ~10 MB y usa WebView2. La lógica crítica
  (red, claves, túnel) vive en Rust. La UI solo muestra estado y manda comandos.
- **Máquina de estados explícita:** `Disconnected → Connecting(auth → config → túnel →
  handshake) → Connected → Reconnecting/Failed`. Cualquier paso se puede cancelar.
- **Política de rutas local:** sin «Túnel completo», las rutas por defecto que mande el
  servidor se descartan. Así un cambio en el servidor no puede desviar todo el tráfico
  del usuario sin que lo note.
- **Sin descargas en tiempo de ejecución:** el instalador incluye WireGuard (`scripts/fetch-wireguard.ps1` lo baja y verifica la firma; `app/src-tauri/windows/hooks.nsh` lo instala si falta).
  El siguiente paso es embeber `wireguard-nt` y dejar de depender de `wireguard.exe`.

## Etapa 2 (Linux y macOS)

1. Backend `unix.rs`: ya existe con `wg-quick`. Falta probarlo y mover la parte
   privilegiada a un servicio pequeño (systemd / launchd) para que la UI corra sin root.
2. Inicio con el sistema: `tauri-plugin-autostart` (los `.desktop` y LaunchAgents no
   necesitan elevación si el túnel lo maneja el servicio).
3. Instaladores: `.deb`/AppImage y `.dmg` firmado. Ya están en `tauri.conf.json`.
4. Kill switch opcional en túnel completo (WFP en Windows, nftables en Linux, pf en macOS).

## Pendientes del lado del servidor (NetLoom 2.0)

- `/disconnect` limpia `last_config_downloaded_at` en vez de `last_seen_at`: reconectar
  antes de 30 s da 409. El cliente lo absorbe reintentando, pero conviene arreglarlo.
- El login devuelve `refresh_token` pero no hay endpoint de refresh para clientes: el
  cliente vuelve a hacer login con la contraseña guardada cuando vence el token (1 h).
- `vpn_domain` no se manda en `/config`: sin eso no hay DNS split por dominio.
- `CLIENT_API.md` está desactualizado (`device_id` → `peer_id`, falta `applied_revision`,
  mesh y `auth_method`) y tiene una contraseña real en los ejemplos.
- Cada latido escribe una fila de auditoría (`client.status_report`): con latidos cada 10 s
  son ~8.600 filas por equipo y por día.

## Por probar en equipos reales

- `wg.exe set` sobre el túnel de WireGuard para Windows para agregar/quitar peers del mesh.
- Mesh entre dos equipos detrás de NAT distintos y en la misma LAN.
- Login AD contra el servidor de Juan.

## Estética «Nórdico»

Claro primero, con modo oscuro de los mismos tonos. Las escalas `slate`, `cyan` e `indigo`
de Tailwind están redefinidas en `app/tailwind.config.js`, así que toda la UI toma la paleta
desde un solo lugar.

| Rol | Claro | Oscuro |
| --- | --- | --- |
| Fondo | `#F7F8FA` | `#0A1226` |
| Texto | `#0F1B33` | `#EEF1F6` |
| Acento (cobalto) | `#2A5FE8` | `#3D72FF` |
| Conectado | `#047857` | `#34D399` |

Tipografía: Manrope para títulos, Inter para el texto y JetBrains Mono para IPs y claves.
