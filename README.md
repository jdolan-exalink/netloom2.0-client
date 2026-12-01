# NETLoom VPN: cliente en Rust (ejemplo, etapa 1)

Reescritura del cliente NETLoom con el núcleo en Rust y una interfaz nueva en
[Tauri 2](https://tauri.app) + React. La etapa 1 apunta a **Windows**. El núcleo ya
compila en Linux y macOS, y la etapa 2 suma el backend de túnel y el instalador para
esos sistemas.

```
netloom-rs/
├── crates/netloom-core/   Núcleo sin UI (toda la lógica, con tests)
│   ├── api.rs             Cliente del servidor: login, config, delta, estado, huella TLS
│   ├── wgconf.rs          JSON del servidor → config WireGuard validada
│   ├── routing.rs         Túnel completo/parcial, override y exclusión de LAN
│   ├── controller.rs      Máquina de estados (un solo actor, sin carreras)
│   ├── profile.rs/store.rs  Nodos y ajustes (JSON atómico, sin secretos)
│   ├── secrets.rs         Contraseña y token en el almacén seguro del sistema
│   └── tunnel/            Backends: windows.rs, unix.rs (etapa 2), mock.rs
└── app/                   Aplicación de escritorio
    ├── src-tauri/         Comandos, bandeja del sistema, logs, inicio con Windows
    └── src/               UI React + Tailwind (estética «Nórdico»: claro con cobalto, y modo oscuro)
```

## Qué corrige respecto del cliente Python

| Problema en el cliente actual | Cómo lo resuelve este cliente |
| --- | --- |
| La clave privada se escribía en `netloom.log` | Las claves y contraseñas son tipos `Secret`/`WgKey`, que se imprimen como `***` (hay test) |
| El MSI de WireGuard se bajaba sin verificar TLS y se ejecutaba como SYSTEM | No descarga nada al ejecutarse: el instalador trae el MSI oficial de WireGuard, con la firma verificada al empaquetar, y lo instala en silencio si falta |
| Si fallaba HTTPS, el login pasaba a HTTP solo | Nunca baja de HTTPS por su cuenta. `http://` exige activar una opción explícita |
| «Ignorar SSL» para certificados propios | Huella SHA-256 fijada por nodo, con botón para leerla del servidor |
| `PostUp`/`PreUp` del servidor y saltos de línea iban al `.conf` | Cada campo se valida por tipo. Los hooks se ignoran con aviso (hay tests) |
| Contraseña en base64 fuera de Windows. Token y config en SQLite plano | Credential Manager, Keychain o keyutils vía `keyring` |
| `.conf` legible por cualquier usuario local | Carpeta del túnel solo para Administradores y SYSTEM (ACL). En Unix, 0700/0600 |
| Login completo cada 60 s | Reutiliza el token hasta que vence. Solo hace login ante un 401 (hay test) |
| Widgets de Qt tocados desde hilos secundarios, estado sin locks | Un único actor dueño del estado. La UI solo manda comandos y escucha eventos |
| «Reconnecting...» que no reconectaba | Watchdog de handshake con reconexión real y backoff (hay test) |
| Errores detectados buscando texto («401», «Acceso denegado») | `ErrorKind` tipado → mensajes accionables en la UI |
| Datos junto al .exe | `%APPDATA%`/`%LOCALAPPDATA%`. El túnel en `ProgramData\NETLoom\tunnel` |

## Probarlo

Requisitos: Rust 1.80+, Node 20+, y en Windows [WebView2](https://developer.microsoft.com/microsoft-edge/webview2/)
(viene con Windows 11) y [WireGuard para Windows](https://www.wireguard.com/install/).

```powershell
cd netloom-rs/app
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

## Preguntas abiertas para el servidor

- ¿Existe un endpoint para renovar con `refresh_token`? Hoy el cliente reutiliza el
  `access_token` hasta `expires_in` y después vuelve a hacer login.
- El campo de estado: la documentación dice `status` y el cliente Python mandaba
  `tunnel_status`. Por compatibilidad se envían los dos.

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
