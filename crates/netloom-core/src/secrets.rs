//! Contraseñas y tokens en el almacén seguro del sistema operativo:
//! Credential Manager (Windows), Keychain (macOS) o keyutils (Linux).
//! En Android, por ahora, un archivo privado de la app ([`FileStore`], provisorio).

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
#[cfg(not(target_os = "android"))]
#[derive(Debug, Default)]
pub struct KeyringStore;

#[cfg(not(target_os = "android"))]
impl KeyringStore {
    fn entry(profile: Uuid, kind: SecretKind) -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, &format!("{profile}:{}", kind.suffix()))
            .map_err(|e| Error::new(ErrorKind::Storage, format!("Almacén de credenciales: {e}")))
    }
}

#[cfg(not(target_os = "android"))]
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

/// **PROVISORIO (prueba de concepto de Android).** El crate `keyring` no tiene backend
/// para Android, así que los secretos van a un JSON en la carpeta privada de la app
/// (`/data/data/<app>/files`, que solo puede leer esta app, archivo 0600).
///
/// No está cifrado: un equipo rooteado o un backup sin cifrar lo exponen. El reemplazo
/// es Android Keystore (próximo PR); no usar esto en escritorio.
#[cfg(any(target_os = "android", test))]
#[derive(Debug)]
pub struct FileStore {
    path: std::path::PathBuf,
    lock: Mutex<()>,
}

#[cfg(any(target_os = "android", test))]
impl FileStore {
    pub fn new(dir: impl AsRef<std::path::Path>) -> Self {
        Self { path: dir.as_ref().join("secrets.json"), lock: Mutex::new(()) }
    }

    fn key(profile: Uuid, kind: SecretKind) -> String {
        format!("{profile}:{}", kind.suffix())
    }

    fn load(&self) -> Result<HashMap<String, String>> {
        match std::fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| Error::new(ErrorKind::Storage, format!("Archivo de credenciales dañado: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
            Err(e) => Err(Error::new(ErrorKind::Storage, format!("No se pudo leer la credencial: {e}"))),
        }
    }

    /// Escritura atómica (archivo temporal + rename) con permisos 0600.
    fn save(&self, map: &HashMap<String, String>) -> Result<()> {
        use std::io::Write;
        let err = |e: std::io::Error| Error::new(ErrorKind::Storage, format!("No se pudo guardar la credencial: {e}"));
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let body = zeroize::Zeroizing::new(serde_json::to_vec(map).map_err(|e| Error::new(ErrorKind::Storage, e.to_string()))?);
        let mut f = opts.open(&tmp).map_err(err)?;
        f.write_all(&body).map_err(err)?;
        f.sync_all().map_err(err)?;
        std::fs::rename(&tmp, &self.path).map_err(err)
    }
}

#[cfg(any(target_os = "android", test))]
impl SecretStore for FileStore {
    fn get(&self, profile: Uuid, kind: SecretKind) -> Result<Option<Secret>> {
        let _g = self.lock.lock().unwrap();
        Ok(self.load()?.remove(&Self::key(profile, kind)).map(Secret::new))
    }

    fn set(&self, profile: Uuid, kind: SecretKind, value: &Secret) -> Result<()> {
        let _g = self.lock.lock().unwrap();
        let mut map = self.load()?;
        map.insert(Self::key(profile, kind), value.expose().to_owned());
        self.save(&map)
    }

    fn delete(&self, profile: Uuid, kind: SecretKind) -> Result<()> {
        let _g = self.lock.lock().unwrap();
        let mut map = self.load()?;
        if map.remove(&Self::key(profile, kind)).is_some() {
            self.save(&map)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_store_roundtrip_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let store = FileStore::new(dir.path());
        assert!(store.get(id, SecretKind::Password).unwrap().is_none());
        store.set(id, SecretKind::Password, &Secret::new("clave")).unwrap();
        store.set(id, SecretKind::Session, &Secret::new("token")).unwrap();

        // Otra instancia (como después de reiniciar la app) lee lo mismo.
        let again = FileStore::new(dir.path());
        assert_eq!(again.get(id, SecretKind::Password).unwrap().unwrap().expose(), "clave");
        again.delete(id, SecretKind::Session).unwrap();
        assert!(store.get(id, SecretKind::Session).unwrap().is_none());
        store.delete_all(id).unwrap();
        assert!(store.get(id, SecretKind::Password).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn file_store_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        FileStore::new(dir.path()).set(Uuid::new_v4(), SecretKind::Password, &Secret::new("x")).unwrap();
        let mode = std::fs::metadata(dir.path().join("secrets.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
