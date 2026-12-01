//! Persistencia de nodos y ajustes en un JSON con escritura atómica.
//! Versionado con `schema_version` para migraciones explícitas.

use crate::error::{Error, ErrorKind, Result};
use crate::profile::{Profile, Settings};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreData {
    pub schema_version: u32,
    pub active_profile: Option<Uuid>,
    pub profiles: Vec<Profile>,
    pub settings: Settings,
    /// Revisión de config conocida por nodo (para el delta sync).
    #[serde(default)]
    pub revisions: std::collections::HashMap<Uuid, i64>,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            active_profile: None,
            profiles: Vec::new(),
            settings: Settings::default(),
            revisions: Default::default(),
        }
    }
}

#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    data: StoreData,
}

impl Store {
    pub fn open(config_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(config_dir)?;
        let path = config_dir.join("netloom.json");
        let data = match std::fs::read(&path) {
            Ok(bytes) => {
                let d: StoreData = serde_json::from_slice(&bytes).map_err(|e| {
                    Error::new(ErrorKind::Storage, format!("netloom.json está dañado: {e}"))
                })?;
                if d.schema_version > SCHEMA_VERSION {
                    return Err(Error::new(
                        ErrorKind::Storage,
                        "La configuración es de una versión más nueva de NETLoom.",
                    ));
                }
                d
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StoreData::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self { path, data })
    }

    pub fn data(&self) -> &StoreData {
        &self.data
    }

    pub fn profiles(&self) -> &[Profile] {
        &self.data.profiles
    }

    pub fn profile(&self, id: Uuid) -> Option<&Profile> {
        self.data.profiles.iter().find(|p| p.id == id)
    }

    pub fn active(&self) -> Option<&Profile> {
        self.data
            .active_profile
            .and_then(|id| self.profile(id))
            .or_else(|| self.data.profiles.first())
    }

    /// Inserta o actualiza (validando). Si es el primero, queda activo.
    pub fn upsert(&mut self, profile: Profile) -> Result<Profile> {
        let profile = profile.validated()?;
        match self.data.profiles.iter_mut().find(|p| p.id == profile.id) {
            Some(existing) => {
                if existing.base_url != profile.base_url || existing.username != profile.username {
                    self.data.revisions.remove(&profile.id);
                }
                *existing = profile.clone();
            }
            None => self.data.profiles.push(profile.clone()),
        }
        if self.data.active_profile.is_none() {
            self.data.active_profile = Some(profile.id);
        }
        self.save()?;
        Ok(profile)
    }

    pub fn delete(&mut self, id: Uuid) -> Result<()> {
        self.data.profiles.retain(|p| p.id != id);
        self.data.revisions.remove(&id);
        if self.data.active_profile == Some(id) {
            self.data.active_profile = self.data.profiles.first().map(|p| p.id);
        }
        self.save()
    }

    pub fn set_active(&mut self, id: Uuid) -> Result<()> {
        if self.profile(id).is_none() {
            return Err(Error::new(ErrorKind::Profile, "El nodo no existe."));
        }
        self.data.active_profile = Some(id);
        self.save()
    }

    pub fn settings(&self) -> &Settings {
        &self.data.settings
    }

    pub fn set_settings(&mut self, s: Settings) -> Result<()> {
        self.data.settings = s;
        self.save()
    }

    pub fn revision(&self, id: Uuid) -> i64 {
        self.data.revisions.get(&id).copied().unwrap_or(0)
    }

    pub fn set_revision(&mut self, id: Uuid, rev: i64) -> Result<()> {
        if self.revision(id) == rev {
            return Ok(());
        }
        self.data.revisions.insert(id, rev);
        self.save()
    }

    /// Escritura atómica: archivo temporal + rename.
    fn save(&self) -> Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(&self.data)
            .map_err(|e| Error::new(ErrorKind::Storage, e.to_string()))?;
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_active_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        let a = s.upsert(Profile::new("A", "a.example.com", "u")).unwrap();
        let b = s.upsert(Profile::new("B", "b.example.com", "u")).unwrap();
        assert_eq!(s.active().unwrap().id, a.id);
        s.set_active(b.id).unwrap();
        s.set_revision(b.id, 9).unwrap();

        let s2 = Store::open(dir.path()).unwrap();
        assert_eq!(s2.active().unwrap().id, b.id);
        assert_eq!(s2.revision(b.id), 9);

        let mut s2 = s2;
        s2.delete(b.id).unwrap();
        assert_eq!(s2.active().unwrap().id, a.id);
    }

    #[test]
    fn invalid_profile_is_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        assert!(s.upsert(Profile::new("", "x", "u")).is_err());
        assert!(s.profiles().is_empty());
    }
}
