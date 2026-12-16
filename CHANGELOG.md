# Changelog

Cliente de escritorio NetLoom. Servidor y clientes comparten una sola versión de producto:
MAYOR.MENOR iguales y el patch libre en cada repo; cada release lleva el mismo tag en los dos
repos ([changelog del servidor](https://github.com/jdolan-exalink/netloom2.0/blob/main/CHANGELOG.md)).
Lo más nuevo, primero.

## Sin publicar

### Agregado
- **Vencimiento de sesión** (necesita servidor con la función; ver `docs/CLIENT_API.md`
  «Session expiry» del servidor):
  - Lee `session_expired` en `GET /config`, en el delta y en la respuesta del latido, y el 401
    «Device session expired». Con la sesión vencida la app baja el túnel, borra la sesión **y la
    contraseña guardada** del nodo y muestra «Tu sesión venció, volvé a iniciar sesión» en la
    pantalla de login (error nuevo `session_expired`).
  - No vuelve a entrar sola con la contraseña guardada ni reintenta: espera a que la persona la
    escriba. Así no hay un bucle de logins y el pedido del administrador se cumple.
  - Guarda `session_expires_at` (login y config) y avisa en el pie cuando falta menos de un día.
- **Postura: redes locales** (`local_networks` en el latido): la dirección y el prefijo de cada
  interfaz, llevados a red (`192.168.1.23/24` → `192.168.1.0/24`), sin la interfaz ni las
  direcciones del túnel, loopback, link-local ni multicast; sin repetidos, ordenadas y como
  máximo 32. Windows, Linux, macOS y Android (todas leen las interfaces igual).
- **Postura: procesos** (`processes` en el latido): la app guarda la lista que pide el servidor
  (`posture.processes` de `GET /config` y de cada respuesta del latido; la más nueva gana) y
  contesta `{texto pedido: corre}` para exactamente esos textos, como máximo 64. Un texto con
  `\` o `/` es una ruta completa; si no, un nombre. En Windows sin distinguir mayúsculas, con o
  sin `.exe` (Toolhelp32 y `QueryFullProcessImageNameW`); en Linux exacto (`/proc`). macOS
  todavía no los lee y no los manda (sin dato).

- **STUN** (servidor 2.1 con `stun_port` en `/settings`): tipo de NAT (`cone`, `symmetric`,
  `blocked`, `unknown`) en `POST /mesh/candidates` (`nat_type`), medido al conectar desde el
  puerto de WireGuard (antes de levantar el túnel) y después cada 5 min y al cambiar de red
  desde un puerto efímero. La dirección pública del puerto de WireGuard va como candidato más.
  Codificación STUN propia (`stun.rs`) con tests: XOR-MAPPED-ADDRESS IPv4/IPv6, transacción,
  vector del RFC 5769.
- **Relay TLS** (`relay_port`, TCP 7773): sin handshake por UDP en 10 s, el túnel con el hub va
  por el relay (proxy UDP en `127.0.0.1`, TLS con la huella fijada del nodo, saludo
  `NLRELAY1 <token> [<peer_id>]`, frames de 2 bytes de largo). Cada 5 min (con backoff hasta 1 h)
  prueba si UDP volvió y vuelve. La interfaz muestra «Conectado por relay».
- **Firewall local del mesh:** aplica las reglas `inbound` de `GET /mesh` (nftables en Linux,
  por `netloom-helper`; Firewall de Windows) y lo informa con `firewall: true`. Así el servidor
  arma enlaces directos también entre equipos con acceso parcial. Sin firewall (macOS, sin nft,
  helper viejo o firewall de Windows apagado) los pares con acceso parcial siguen por el hub.
- Interfaz: cada equipo del mesh como Directo, Probando, Por servidor o Por relay; tipo de NAT
  de este equipo y si el firewall local está activo.
- **Refresh tokens** (`POST /refresh`): la sesión guarda el `refresh_token` de login, `/refresh`
  y `/enroll` (rota en cada uso). Con el token vencido la app renueva por `/refresh`; un 401 ahí
  es «Tu sesión venció, volvé a iniciar sesión» y **nunca** se prueba con la contraseña guardada.

### Corregido
- El login silencioso de cada hora anulaba el vencimiento de sesión: ahora renueva con
  `/refresh` (la contraseña solo con un servidor 2.0 sin `/refresh`).
- nftables: el filtro del mesh cuelga de `prerouting` (prioridad -150, antes del DNAT) y no de
  `input`, así filtra también lo reenviado y lo publicado con DNAT.
- Relay: el nombre del hub se resuelve antes de levantar el túnel y el proxy se conecta a esas
  IPs (son las que salen de los AllowedIPs); el proxy solo acepta y le contesta al puerto del
  túnel. En Windows con túnel completo no se usa el relay (apagaría el kill switch de WireGuard).
- Firewall del mesh: se verifica en cada vuelta que las reglas sigan; si faltan se reponen y,
  si no se puede, se quitan los enlaces directos. Al desconectar se quitan después de bajar la
  interfaz y, si falla, se reintenta en el próximo `down`.
- Windows: PowerShell con `-EncodedCommand` (sin archivo `.ps1` en disco, en varias llamadas si
  hay muchas reglas) y rutas de sistema por carpetas conocidas, no por variables de entorno.

### Compatibilidad
- Un servidor que no manda estos campos funciona igual: la sesión no vence, no se mandan
  procesos y las redes locales van igual (el servidor viejo las ignora). Las sesiones guardadas
  por versiones anteriores se siguen leyendo.
- Sin `stun_port` ni `relay_port` (servidor 2.0 o con STUN/relay apagados) no hay STUN ni relay
  y la conexión se comporta como antes. `firewall` y `nat_type` en `/mesh/candidates` los ignora
  un servidor 2.0. Un `netloom-helper` viejo rechaza las reglas y la app sigue sin firewall local.

## 2.1.1 (2026-12-15)

### Agregado
- **Linux** (paquete `.deb`). La app corre como el usuario y el túnel lo maneja `netloom-helper`,
  un servicio de systemd que corre como root. Se hablan por un socket Unix
  (`/run/netloom/helper.sock`, grupo `netloom`).
  - El servicio vuelve a validar la config y las acciones del mesh, así que un usuario local no
    puede inyectar comandos en el `.conf` de `wg-quick`.
  - Al parar el servicio, el túnel baja.
  - El mesh funciona igual que en Windows.
  - Lo prueba la CI: instala el paquete y levanta un túnel real a través del servicio.
- **Protección post-cuántica** (necesita servidor NetLoom con la función; ver `docs/POST-QUANTUM.md`
  del servidor):
  - El TLS de la app usa aws-lc-rs y ofrece primero el intercambio híbrido `X25519MLKEM768`
    (ML-KEM-768 + X25519), en los tres modos: verificación normal, certificado fijado y sin
    verificar. Probado contra un servidor que solo acepta ML-KEM (`tests/pq_tls.rs`).
  - El latido declara `"capabilities": ["psk"]` (solo por HTTPS): el servidor entrega una clave
    precompartida de WireGuard para el túnel con el hub (`server.preshared_key`, que la app ya
    aplicaba).
  - Enlaces directos (mesh): la clave de cada par se aplica con `wg set … preshared-key
    <archivo>`. El archivo es privado (0600), tiene nombre propio, se borra siempre (también si
    `wg` falla) y la clave nunca va en la línea de comandos. Si la clave del par cambia o se
    quita, se aplica en el enlace; el próximo rekey de WireGuard (≤ 2 min) ya la usa.
- **Postura del equipo en el latido** (requisitos de seguridad y MDM/EDR del servidor; ver
  `docs/CLIENT_API.md` «Device posture» y `docs/MDM-EDR.md` del servidor): sistema y versión,
  nombre y número de serie del equipo. En Windows también BitLocker en la unidad del sistema,
  antivirus (Security Center: prendido y firmas al día) y firewall de los perfiles de red en
  uso. Se lee con PowerShell sin ventana cada 10 minutos, fuera del controlador; lo que no se
  puede leer va como «sin dato». En Linux: kernel, nombre y serie (esta última, con permisos de
  administrador).

## 2.1.0 (2026-12-14)

### Agregado
- **Versión única de producto:** workspace de Cargo, `app/package.json` y `tauri.conf.json` en
  2.1.0, con MAYOR.MENOR compartidos con el servidor (#2).
- **Versión del servidor y aviso de actualización:** al conectar se pide `GET /settings`; la
  versión del servidor se muestra en el pie y, si este cliente quedó por debajo de
  `min_client_version`, la interfaz avisa «Actualizá el cliente» (conecta igual). Nuevo
  `version.rs` para comparar versiones (#2).
- **CI** en GitHub Actions: tests y clippy del núcleo, build de la interfaz e instalador NSIS de
  Windows como artefacto (#1).

### Arreglado
- Advertencias de clippy: `ConnState::Connected` guarda `Box<ConnectedInfo>`
  (`large_enum_variant`) y un test del mesh usa `assert!` (#1).

### Documentación
- README reescrito para el repo propio y la versión 2.1.0; este CHANGELOG.

## 2.0.0 (2026-12-01)

Primer cliente para servidores NetLoom 2.0, armado a partir del cliente Rust/Tauri 1.x
(`netloom-rs`), con la misma interfaz «Nórdico» y el mismo núcleo.

### Agregado
- **API 2.0:** HTTPS en 7772 por defecto si el nodo no indica puerto, huella SHA-256 del
  certificado fijada, User-Agent con el sistema operativo (el servidor detecta el SO solo por ahí).
- **Login con Active Directory:** `auth_method` automático / AD / local, selector en el nodo.
- **Revisiones confirmadas:** delta con `client_revision`, `applied_revision` y bytes en
  `/status`, latido cada 10 s; reintento del login ante 409 (sesión activa).
- **DNS:** IPs y dominios de búsqueda (`dns`, `dns_domains`, `vpn_domain`) validados; se
  muestran en el pie.
- **Mesh:** enlaces WireGuard directos entre equipos (`mesh.rs`: prueba directa, `/32` con
  handshake, vuelta al hub sin handshake, reintentos), `ListenPort` fijo, candidatos de LAN,
  peers con `wg set` en Windows y Linux. Lista de enlaces bajo el interruptor.
- Repo propio del cliente (`releases/` ignorado).
