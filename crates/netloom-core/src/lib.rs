//! Núcleo del cliente NETLoom.
//!
//! Todo lo que no es interfaz vive acá, sin dependencias de UI, para que se pueda
//! testear y reutilizar en Windows, Linux y macOS:
//!
//! - [`api`]: cliente HTTP del plano de control (login, config, delta, estado).
//! - [`wgconf`]: traducción *estricta* del JSON del servidor a una config WireGuard.
//! - [`routing`]: AllowedIPs, full/split tunnel y exclusión de la LAN local.
//! - [`profile`] y [`store`]: nodos y ajustes persistidos (sin secretos).
//! - [`secrets`]: contraseñas y tokens en el almacén seguro del sistema.
//! - [`tunnel`]: backends que levantan el túnel en cada sistema operativo.
//! - [`mesh`]: enlaces directos entre equipos (NetLoom 2.0) con el hub como respaldo.
//! - [`stun`], [`relay`], [`nat`]: tipo de NAT y relay TLS cuando la red bloquea UDP.
//! - [`firewall`]: reglas `inbound` del mesh aplicadas en el equipo.
//! - [`controller`]: máquina de estados única que coordina todo en un solo hilo lógico.

pub mod api;
pub mod controller;
pub mod error;
pub mod firewall;
pub mod mesh;
pub mod nat;
pub mod posture;
pub mod paths;
pub mod profile;
pub mod relay;
pub mod routing;
pub mod secret;
pub mod secrets;
pub mod store;
pub mod stun;
pub mod tunnel;
pub mod version;
pub mod wgconf;

pub use error::{Error, ErrorKind};
