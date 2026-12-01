//! Contraseñas y tokens en el almacén seguro del sistema operativo:
//! Credential Manager (Windows), Keychain (macOS) o keyutils (Linux).

use crate::error::{Error, ErrorKind, Result};
use crate::secret::Secret;
use std::collections::HashMap;
use std::sync::Mutex;
use uuid::Uuid;

const SERVICE: &str = "io.netloom.client";

/// Qué secreto de un nodo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKind {
    Password,
    /// Token de sesión + vencimiento, serializado como JSON.
    Session,
}

impl SecretKind {
    fn suffix(self) -> &'static str {
        match self {
            SecretKind::Password => "password",
            SecretKind::Session => "session",
        }
    }
}

pub trait SecretStore: Send + Sync {
    fn get(&self, profile: Uuid, kind: SecretKind) -> Result<Option<Secret>>;
    fn set(&self, profile: Uuid, kind: SecretKind, value: &Secret) -> Result<()>;
    fn delete(&self, profile: Uuid, kind: SecretKind) -> Result<()>;

    fn delete_all(&self, profile: Uuid) -> Result<()> {
        self.delete(profile, SecretKind::Password)?;
        self.delete(profile, SecretKind::Session)
    }
}

/// Implementación real sobre el crate `keyring`.
#[derive(Debug, Default)]
pub struct KeyringStore;

impl KeyringStore {
    fn entry(profile: Uuid, kind: SecretKind) -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, &format!("{profile}:{}", kind.suffix()))
            .map_err(|e| Error::new(ErrorKind::Storage, format!("Almacén de credenciales: {e}")))
    }
}

impl SecretStore for KeyringStore {
    fn get(&self, profile: Uuid, kind: SecretKind) -> Result<Option<Secret>> {
        match Self::entry(profile, kind)?.get_password() {
            Ok(v) => Ok(Some(Secret::new(v))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(Error::new(ErrorKind::Storage, format!("No se pudo leer la credencial: {e}"))),
        }
    }

    fn set(&self, profile: Uuid, kind: SecretKind, value: &Secret) -> Result<()> {
        Self::entry(profile, kind)?
            .set_password(value.expose())
            .map_err(|e| Error::new(ErrorKind::Storage, format!("No se pudo guardar la credencial: {e}")))
    }

    fn delete(&self, profile: Uuid, kind: SecretKind) -> Result<()> {
        match Self::entry(profile, kind)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(Error::new(ErrorKind::Storage, format!("No se pudo borrar la credencial: {e}"))),
        }
    }
}

/// En memoria: tests y vista previa.
#[derive(Debug, Default)]
pub struct MemoryStore(Mutex<HashMap<(Uuid, SecretKind), Secret>>);

impl SecretStore for MemoryStore {
    fn get(&self, profile: Uuid, kind: SecretKind) -> Result<Option<Secret>> {
        Ok(self.0.lock().unwrap().get(&(profile, kind)).cloned())
    }
    fn set(&self, profile: Uuid, kind: SecretKind, value: &Secret) -> Result<()> {
        self.0.lock().unwrap().insert((profile, kind), value.clone());
        Ok(())
    }
    fn delete(&self, profile: Uuid, kind: SecretKind) -> Result<()> {
        self.0.lock().unwrap().remove(&(profile, kind));
        Ok(())
    }
}
