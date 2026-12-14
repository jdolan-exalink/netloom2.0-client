# Changelog

Cliente de escritorio NetLoom. Servidor y clientes comparten una sola versión de producto:
MAYOR.MENOR iguales y el patch libre en cada repo; cada release lleva el mismo tag en los dos
repos ([changelog del servidor](https://github.com/jdolan-exalink/netloom2.0/blob/main/CHANGELOG.md)).
Lo más nuevo, primero.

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
