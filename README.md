# NetLoom: cliente de escritorio

Cliente de escritorio de [NetLoom](https://github.com/jdolan-exalink/netloom2.0), versión **2.1.0**.
Se conecta al servidor NetLoom, baja la configuración de WireGuard de tu equipo, levanta el túnel
y lo mantiene al día. También arma enlaces directos con otros equipos (mesh) cuando se puede.

Está hecho en Rust (todo el núcleo, con tests) y Tauri 2 + React (la ventana). Hoy se usa en
Windows y en Linux (paquete `.deb`, ver [Linux](#linux)); macOS está en camino (ver [Próximos pasos](#próximos-pasos)).

- Android: en desarrollo (ver plan)

Historial de cambios: [CHANGELOG.md](CHANGELOG.md). API del servidor:
[docs/CLIENT_API.md](https://github.com/jdolan-exalink/netloom2.0/blob/main/docs/CLIENT_API.md).

## Versiones y compatibilidad

Servidor y clientes comparten una sola versión de producto: **MAYOR.MENOR iguales** (un cliente
2.1.x va con un servidor 2.1.x) y el último número (patch) es libre en cada repo. Cada release
lleva el mismo tag en los dos repos.

| Servidor | Con este cliente 2.1 |
| --- | --- |
| 2.1.x | Completo. El cliente muestra la versión del servidor y avisa si quedó por debajo de la mínima |
| 2.0.x | Funciona: HTTPS 7772, login AD, revisiones, DNS y mesh. Sin aviso de versión (ese servidor no la informa) |
| 1.x | Legacy: API HTTP 7771, sin mesh. Hay que activar a mano «Permitir HTTP sin cifrar» en el nodo |

Al conectar, el cliente pide `GET /settings`. Si el servidor dice que la versión mínima es más
nueva que este cliente, muestra «Actualizá el cliente» y **conecta igual**. Cada pedido lleva
`User-Agent: NETLoom/2.1.0 (Windows NT 10.0)`; con eso el servidor detecta el sistema y, en cada
latido, guarda qué versión usa cada equipo.

## Qué funciona hoy

- **Login local o con Active Directory** (`DOMINIO\usuario`), con selector «Automático / Dominio (AD) / Local» en el nodo.
- **HTTPS en 7772 con la huella del certificado fijada.** Si el nodo no indica puerto se usa 7772.
  Hay un botón para leer la huella SHA-256 del servidor. Nunca baja a HTTP por su cuenta.
- **Revisiones confirmadas:** guarda la revisión solo después de aplicarla (túnel, rutas y
  handshake) y la confirma en cada latido. Si el servidor responde 409 (sesión abierta), reintenta.
- **DNS:** IPs y dominios de búsqueda que manda el servidor, validados. Se muestran en el pie.
- **Mesh:** enlaces WireGuard directos entre equipos; si no hay camino directo, el tráfico sigue por el hub.
- **Aviso de versión:** versión del servidor en el pie y aviso si hay que actualizar.
- **Vencimiento de sesión:** si el servidor da por vencida la sesión del equipo, la app baja el
  túnel, borra la sesión y la contraseña guardadas del nodo y muestra «Tu sesión venció, volvé a
  iniciar sesión» en la pantalla de login. Avisa en el pie cuando falta menos de un día.
- **Postura ampliada en el latido:** redes locales del equipo (`local_networks`) y los procesos
  que pide el servidor (`processes`, en Windows y Linux).

## Qué falta frente al servidor 2.1

El servidor 2.1 trae cosas que este cliente todavía no usa:

- **Refresh tokens** (`POST /refresh`): cuando vence el token (1 h) el cliente vuelve a hacer
  login con la contraseña guardada en vez de renovar la sesión. Ese login cuenta como un inicio
  de sesión nuevo para el **vencimiento de sesión**, así que con la app abierta la sesión se
  renueva sola cada hora: en la práctica el vencimiento solo corta cuando el administrador lo
  fuerza («pedir un nuevo inicio de sesión»). Para que venza por tiempo hace falta pasar a
  `/refresh` y no guardar la contraseña.
- **Canal de eventos** (`GET /events`, WebSocket): la app no lo abre. Se entera de
  `session_revoked` / `session_expired` y de una lista de procesos nueva
  (`config_changed` con `posture_processes`) por el latido, cada 10 s, y por el sync de cada 60 s.
- **Procesos en macOS:** falta leer la lista de procesos (queda «sin dato»). Android y iOS no
  los mandan (el servidor no se los pide a los teléfonos).
- **Claves de alta** (`POST /enroll`): para equipos sin persona. Hoy eso lo hace el agente que viene con el servidor.
- **Claves generadas en el equipo y rotación** (`public_key` en el login, `POST /rotate-key`):
  hoy la clave privada la genera el servidor.
- **STUN y relay TCP 7773 del lado del cliente:** no informa su tipo de NAT ni puede salir por el
  relay cuando la red bloquea UDP. Tampoco aplica las reglas `inbound` del mesh con un firewall
  local, así que con el firewall del hub prendido solo se arman enlaces entre equipos con acceso total entre sí.
- **Varias redes (overlays):** un nodo es una red; no maneja varias redes del mismo servidor a la vez.

## Cómo está armado

```
netloom2.0-client/
├── Cargo.toml             Workspace (la versión del producto sale de acá)
├── crates/netloom-core/   Núcleo sin interfaz (toda la lógica, con tests)
│   └── src/
│       ├── api.rs         Login (auth_method), config, delta, latido, mesh, /settings, huella TLS
│       ├── controller.rs  Actor único: conexión, latido cada 10 s, sync, mesh, aviso de versión
│       ├── mesh.rs        Máquina de estados del mesh (lógica pura, con tests)
│       ├── wgconf.rs      JSON del servidor → config WireGuard validada (DNS, ListenPort)
│       ├── routing.rs     Túnel completo/parcial, override y exclusión de la LAN
│       ├── version.rs     Versión del cliente y comparación con la mínima del servidor
│       ├── profile.rs, store.rs   Nodos y ajustes (JSON atómico, sin secretos)
│       ├── secret.rs, secrets.rs  Tipos que no se imprimen y almacén seguro del sistema
│       └── tunnel/        Backends: windows.rs, unix.rs, mock.rs (+ `wg set` para el mesh)
├── app/                   Aplicación de escritorio (Tauri 2 + React)
└── scripts/fetch-wireguard.ps1   Baja el MSI oficial de WireGuard y verifica la firma
```

Android (prueba de concepto): ver [docs/ANDROID.md](docs/ANDROID.md).

## Servidor y cliente, punto por punto

| Servidor | Cliente |
| --- | --- |
| API de clientes solo en `https://servidor:7772` con certificado autofirmado | Si el nodo no indica puerto se usa 7772. Huella SHA-256 fijada (botón para leerla). Nunca baja a HTTP solo |
| Login con AD (`DOMINIO\usuario`) y `auth_method` | Selector «Automático / Dominio (AD) / Local» en el nodo |
| Detecta el SO y la versión por el User-Agent | `NETLoom/2.1.0 (Windows NT 10.0)`, `(X11; Linux)`, `(Macintosh; Mac OS X)` |
| 409 si hubo un latido hace menos de 30 s | Reintenta el login 3 veces cada 15 s; si sigue, avisa «sesión abierta en otro equipo». Al desconectar llama a `/disconnect`, que en 2.1 libera la sesión al toque |
| Revisiones por equipo: `config/delta?client_revision=N` y `applied_revision` en `/status` | Guarda la revisión solo después de aplicar (túnel + rutas + handshake) y la confirma en cada latido |
| `dns` (IPs y dominio) por equipo o global | `DNS = ip, ip, dominio` en el túnel; también acepta `dns_domains` / `vpn_domain` si vienen. Se muestra en el pie |
| Mesh: `/mesh/candidates`, `GET /mesh`, `/mesh/status` | Puerto UDP fijo (51821, configurable). Cada 10 s: candidatos → pares autorizados → prueba directa → reporte. Ver abajo |
| `GET /settings` informa `server_version` y `min_client_version` (2.1) | Muestra la versión del servidor en el pie y avisa «Actualizá el cliente» si quedó por debajo. Conecta igual |
| Vencimiento de sesión: `session_expired` en config, delta y latido; `session_expires_at` en login y config | Baja el túnel, borra sesión y contraseña del nodo y vuelve al login con «Tu sesión venció, volvé a iniciar sesión». No entra solo. Aviso en el pie con menos de 24 h |
| Postura: `local_networks` y `processes` (lista en `posture.processes` de la config y de cada latido) | Redes de las interfaces (sin túnel, loopback ni link-local; como red, máx. 32) y `{proceso: corre}` para exactamente lo pedido (máx. 64). Windows y Linux; macOS sin dato |
| `/refresh`, `/enroll`, `/rotate-key`, `/events`, STUN, relay 7773 (2.1) | Todavía no (ver [Qué falta](#qué-falta-frente-al-servidor-21)) |

### Cómo funciona el mesh en el cliente

1. El túnel usa un `ListenPort` fijo. El hub ve ese puerto detrás del NAT y se lo pasa a
   los otros equipos como primer candidato. El cliente suma sus IPs de LAN.
2. Por cada par autorizado agrega un peer WireGuard **sin AllowedIPs** apuntando al primer
   endpoint. El tráfico sigue por el hub mientras el keepalive intenta el handshake.
3. Con handshake, le asigna `ip_del_par/32`: WireGuard prefiere la ruta más específica y el
   tráfico con ese equipo pasa a ir directo.
4. Sin handshake en 20 s prueba el siguiente endpoint. Si ninguno responde, quita el peer
   (vuelve el hub) y reintenta en 60 s. Si un enlace directo se cae, vuelve al hub mientras prueba de nuevo.
5. Los peers se manejan con `wg set` sobre la interfaz ya levantada (Windows: `wg.exe` de
   WireGuard para Windows; Linux: `wg`). Contra un servidor 1.x (404) el mesh queda apagado.

La interfaz muestra debajo del interruptor cada equipo como **Directo**, **Probando** o **Por servidor**.

## Seguridad

- Claves y contraseñas son tipos `Secret`/`WgKey`, que nunca se imprimen (hay tests).
- La contraseña y el token van al almacén seguro del sistema, no a los archivos de ajustes.
- No baja nada al ejecutarse: el instalador trae el MSI oficial de WireGuard verificado.
- Nunca pasa de HTTPS a HTTP por su cuenta. `http://` exige activar una opción explícita.
- Todo lo que manda el servidor se valida por tipo antes de llegar al `.conf` o a `wg set`
  (los hooks `PostUp` se ignoran; endpoints del mesh como `SocketAddr`, claves como base64 de 32 bytes).

## Cómo compilarlo

Requisitos: Rust estable (1.80 o más nuevo), Node 20 o más nuevo, y en Windows
[WebView2](https://developer.microsoft.com/microsoft-edge/webview2/) (viene con Windows 11) y
[WireGuard para Windows](https://www.wireguard.com/install/).

Tests y lint del núcleo (no necesitan Windows ni permisos de administrador):

```bash
cargo test -p netloom-core
cargo clippy -p netloom-core --all-targets -- -D warnings
```

Interfaz:

```bash
cd app
npm ci
npm run build        # chequeo de TypeScript + build de la interfaz
npm run dev          # solo la interfaz en el navegador (núcleo simulado): http://localhost:1420
```

Modo demo, con servidor y túnel simulados (sin admin ni servidor real; la contraseña de los nodos
de ejemplo es `demo`):

```powershell
cd app
$env:NETLOOM_DEMO=1; npm run tauri dev
```

Instalador de Windows (en Windows, desde la raíz del repo):

```powershell
./scripts/fetch-wireguard.ps1          # baja el MSI de WireGuard y verifica la firma
cd app
npm ci
npx tauri build --bundles nsis         # el .exe queda en target/release/bundle/nsis/ (raíz del repo)
```

El instalador pide permisos de administrador (UAC) e instala WireGuard si falta
(`app/src-tauri/windows/hooks.nsh`).

## Linux

El paquete `.deb` (Ubuntu 22.04+, Debian 12+) instala la app y **`netloom-helper`**, un
servicio chico de systemd que corre como root y es lo único que toca WireGuard (con
`wg-quick`). La app corre como tu usuario y le habla por `/run/netloom/helper.sock` (0660,
grupo `netloom`).

```bash
sudo apt install ./NETLoom_2.1.1_amd64.deb   # depende de wireguard-tools
```

- Quien instala queda en el grupo `netloom`. Hay que cerrar sesión y volver a entrar una vez.
  Para otras personas: `sudo usermod -aG netloom <usuario>`.
- **El servicio vuelve a validar todo lo que recibe** (claves, redes, DNS, endpoint) con las
  mismas reglas que la config del servidor. Así nadie del grupo puede meter una línea
  (`PostUp`…) en el `.conf` que `wg-quick` ejecuta como root.
- **Una sola persona maneja el túnel a la vez.** Mientras está levantado, solo quien lo levantó
  (o root) puede bajarlo, cambiarlo, tocar el mesh o leer su estado. El mesh nunca puede tocar
  el enlace con el hub, y el puerto local tiene que ser 1024 o más.
- **El servicio aguanta clientes lentos o en masa:** atiende hasta 32 conexiones, corta a quien
  no manda nada en 10 s y limita el tamaño de cada lista.
- **DNS:** si el sistema no tiene `resolvconf` (Ubuntu y Debian con systemd-resolved), el
  servicio configura el DNS del túnel con `resolvectl`. Todas las consultas van por el túnel,
  como hace `wg-quick`.
- **Al parar o desinstalar el servicio**, baja el túnel. Diagnóstico:
  `systemctl status netloom-helper` y `journalctl -u netloom-helper`.
- **El mesh funciona igual que en Windows:** `wg set` sobre la misma interfaz, `netloom0`.
- Si la app corre como root (desarrollo), usa `wg-quick` directamente, sin el servicio.

Compilar: `cargo build --release -p netloom-helper` y después, en `app/`,
`npx tauri build --bundles deb`. Hacen falta las dependencias de Tauri para Linux
(`libwebkit2gtk-4.1-dev` y compañía).

## CI

`.github/workflows/ci.yml` corre en cada PR y en cada push a `main`:

1. **Núcleo:** `cargo test` y `cargo clippy -D warnings` de `netloom-core` (Linux).
2. **Interfaz:** `npm ci` y `npm run build` (Linux).
3. **Instalador Windows:** si los dos anteriores pasan, baja WireGuard, arma el instalador NSIS
   y lo deja como artefacto (`NetLoom-Windows-instalador`).
4. **Paquete Linux:** arma el `.deb` (artefacto `NetLoom-Linux-deb`) y lo instala en el runner.
   Después:
   - comprueba el servicio y el grupo;
   - como usuario normal, levanta un túnel WireGuard real a través del servicio, con mesh, y
     lo baja (`tests/helper_live.rs`);
   - comprueba que una config falsificada no ejecuta nada;
   - desinstala el paquete.

## Cómo se versiona

- La versión vive en tres lugares y tienen que coincidir: `Cargo.toml` (workspace),
  `app/package.json` y `app/src-tauri/tauri.conf.json`.
- MAYOR.MENOR siguen al servidor: si el servidor pasa a 2.2, el cliente también. El patch se
  sube acá cuando hay arreglos solo del cliente.
- Cada release lleva el mismo tag en los dos repos (por ejemplo `v2.1.0`) y una entrada en el
  [CHANGELOG](CHANGELOG.md).

## Decisiones de diseño

- **Tauri y no Electron:** el binario pesa ~10 MB y usa WebView2. La lógica crítica
  (red, claves, túnel) vive en Rust. La interfaz solo muestra estado y manda comandos.
- **Máquina de estados explícita:** `Disconnected → Connecting(auth → config → túnel →
  handshake) → Connected → Reconnecting/Failed`. Cualquier paso se puede cancelar.
- **Política de rutas local:** sin «Túnel completo», las rutas por defecto que mande el
  servidor se descartan. Así un cambio en el servidor no puede desviar todo el tráfico
  del usuario sin que lo note.
- **Sin descargas en tiempo de ejecución:** el instalador incluye WireGuard. El siguiente paso
  es embeber `wireguard-nt` y dejar de depender de `wireguard.exe`.

## Próximos pasos

Linux y macOS:

1. macOS: el mismo servicio con launchd (Linux ya lo tiene: `netloom-helper`).
2. Inicio con el sistema: `tauri-plugin-autostart`.
3. Instaladores: `.dmg` firmado; AppImage o Flatpak para Linux (no pueden instalar el servicio).
4. Kill switch opcional en túnel completo (WFP en Windows, nftables en Linux, pf en macOS).

Del lado del servidor 2.1: usar `/refresh`, claves de alta, rotación de claves, STUN y relay
TCP 7773 (ver [Qué falta](#qué-falta-frente-al-servidor-21)).

Un detalle del servidor para revisar: cada latido escribe una fila de auditoría
(`client.status_report`); con latidos cada 10 s son unas 8.600 filas por equipo y por día.

### Por probar en equipos reales

- `wg.exe set` sobre el túnel de WireGuard para Windows para agregar y quitar peers del mesh.
- Mesh entre dos equipos detrás de NAT distintos y en la misma LAN.
- Login AD contra un dominio real.

## Estética «Nórdico»

Claro primero, con modo oscuro de los mismos tonos. Las escalas `slate`, `cyan` e `indigo`
de Tailwind están redefinidas en `app/tailwind.config.js`, así que toda la interfaz toma la paleta
desde un solo lugar.

| Rol | Claro | Oscuro |
| --- | --- | --- |
| Fondo | `#F7F8FA` | `#0A1226` |
| Texto | `#0F1B33` | `#EEF1F6` |
| Acento (cobalto) | `#2A5FE8` | `#3D72FF` |
| Conectado | `#047857` | `#34D399` |

Tipografía: Manrope para títulos, Inter para el texto y JetBrains Mono para IPs y claves.
