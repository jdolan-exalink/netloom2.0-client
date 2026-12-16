//! Errores del núcleo, con una categoría estable que la UI usa para mostrar
//! mensajes accionables (en vez de buscar texto dentro de la excepción).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// Usuario o contraseña inválidos (HTTP 401).
    Auth,
    /// No se pudo validar el certificado TLS del servidor.
    Tls,
    /// El servidor no responde o la red no está disponible.
    Network,
    /// El servidor respondió con un error inesperado.
    Server,
    /// La configuración enviada por el servidor no es válida.
    InvalidConfig,
    /// El nodo guardado está incompleto o mal configurado.
    Profile,
    /// No se pudo levantar o bajar el túnel en este equipo.
    Tunnel,
    /// Faltan permisos de administrador.
    Permission,
    /// El túnel se levantó pero el servidor nunca respondió el handshake.
    NoHandshake,
    /// Error de almacenamiento local o del almacén de secretos.
    Storage,
    /// El servidor todavía ve una sesión activa de este usuario (HTTP 409 en el login).
    SessionActive,
    /// El servidor dio por vencida la sesión de este equipo («vencimiento de sesión»): hay
    /// que volver a iniciar sesión a mano. La app no reintenta sola.
    SessionExpired,
    /// Operación cancelada por el usuario.
    Cancelled,
    /// Funcionalidad todavía no disponible en esta plataforma.
    Unsupported,
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}

impl Error {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        let kind = if e.kind() == std::io::ErrorKind::PermissionDenied {
            ErrorKind::Permission
        } else {
            ErrorKind::Storage
        };
        Error::new(kind, e.to_string())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
