//! Secretos de GH0ST: claves de API de servicios de terceros.
//!
//! - Se guardan en el llavero del sistema operativo (Credential Manager en Windows, Secret
//!   Service en Linux, Keychain en macOS), nunca en la base de datos ni en archivos de GH0ST.
//! - La interfaz nunca recibe un secreto: solo si está configurado. Escribir y borrar sí se
//!   hacen desde la interfaz.
//! - Los mensajes de error no incluyen el valor.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

/// Servicio con el que se guardan los secretos en el llavero (identificador interno de la app).
pub const SERVICE: &str = "app.ghostosint.desktop";

/// Secretos que GH0ST sabe usar. La lista es cerrada: la interfaz no puede escribir entradas
/// arbitrarias en el llavero (las de fuentes personalizadas solo existen para fuentes dadas de
/// alta, lo comprueba el motor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKey {
    /// Clave de la API v3 de Have I Been Pwned.
    HibpApiKey,
    /// Clave de la API v3 de VirusTotal (cuenta gratuita o de pago).
    VirusTotalApiKey,
    /// Clave de la API v2 de AbuseIPDB.
    AbuseIpdbApiKey,
    /// Auth-Key de abuse.ch (URLhaus, ThreatFox y MalwareBazaar comparten la misma).
    AbuseChAuthKey,
    /// Clave de una fuente personalizada (por su identificador).
    CustomSource(u32),
}

impl SecretKey {
    /// Claves de los servicios integrados.
    pub const ALL: [Self; 4] = [
        Self::HibpApiKey,
        Self::VirusTotalApiKey,
        Self::AbuseIpdbApiKey,
        Self::AbuseChAuthKey,
    ];

    /// Nombre de la entrada en el llavero (y código estable para la interfaz).
    pub fn code(self) -> Cow<'static, str> {
        match self {
            Self::HibpApiKey => "hibp_api_key".into(),
            Self::VirusTotalApiKey => "virustotal_api_key".into(),
            Self::AbuseIpdbApiKey => "abuseipdb_api_key".into(),
            Self::AbuseChAuthKey => "abusech_auth_key".into(),
            Self::CustomSource(id) => format!("custom_source_{id}").into(),
        }
    }

    /// Solo las claves de los servicios integrados.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == value)
    }

    /// Longitud máxima aceptada (evita guardar textos pegados por error).
    const fn max_len(self) -> usize {
        match self {
            Self::HibpApiKey
            | Self::VirusTotalApiKey
            | Self::AbuseIpdbApiKey
            | Self::AbuseChAuthKey => 128,
            // Tokens largos (JWT, por ejemplo).
            Self::CustomSource(_) => 2048,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    #[error("el llavero del sistema no está disponible: {0}")]
    Unavailable(String),
    #[error("valor no válido: {0}")]
    Invalid(&'static str),
    #[error("error del llavero del sistema: {0}")]
    Store(String),
}

/// Almacén de secretos.
pub trait SecretStore: Send + Sync + fmt::Debug {
    fn get(&self, key: SecretKey) -> Result<Option<String>, SecretError>;
    fn set(&self, key: SecretKey, value: &str) -> Result<(), SecretError>;
    /// Borra el secreto. No es un error que no existiera.
    fn delete(&self, key: SecretKey) -> Result<(), SecretError>;

    fn is_set(&self, key: SecretKey) -> Result<bool, SecretError> {
        Ok(self.get(key)?.is_some())
    }
}

/// Valida y limpia un secreto antes de guardarlo.
pub fn normalize(key: SecretKey, value: &str) -> Result<String, SecretError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(SecretError::Invalid("vacío"));
    }
    if value.len() > key.max_len() {
        return Err(SecretError::Invalid("demasiado largo"));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SecretError::Invalid(
            "contiene espacios o caracteres de control",
        ));
    }
    Ok(value.to_owned())
}

/// Llavero del sistema operativo.
#[derive(Debug, Default, Clone, Copy)]
pub struct KeyringStore;

impl KeyringStore {
    fn entry(key: SecretKey) -> Result<keyring::Entry, SecretError> {
        keyring::Entry::new(SERVICE, &key.code())
            .map_err(|e| SecretError::Unavailable(e.to_string()))
    }
}

impl SecretStore for KeyringStore {
    fn get(&self, key: SecretKey) -> Result<Option<String>, SecretError> {
        match Self::entry(key)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(SecretError::Store(error.to_string())),
        }
    }

    fn set(&self, key: SecretKey, value: &str) -> Result<(), SecretError> {
        let value = normalize(key, value)?;
        Self::entry(key)?
            .set_password(&value)
            .map_err(|e| SecretError::Store(e.to_string()))?;
        tracing::info!(key = %key.code(), "secreto guardado en el llavero");
        Ok(())
    }

    fn delete(&self, key: SecretKey) -> Result<(), SecretError> {
        match Self::entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {
                tracing::info!(key = %key.code(), "secreto borrado del llavero");
                Ok(())
            }
            Err(error) => Err(SecretError::Store(error.to_string())),
        }
    }
}

/// Almacén en memoria (pruebas, o si el llavero no está disponible y se acepta no persistir).
#[derive(Default)]
pub struct MemoryStore {
    values: Mutex<HashMap<SecretKey, String>>,
}

impl fmt::Debug for MemoryStore {
    /// Nunca muestra los valores.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStore").finish_non_exhaustive()
    }
}

impl SecretStore for MemoryStore {
    fn get(&self, key: SecretKey) -> Result<Option<String>, SecretError> {
        Ok(self
            .values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned())
    }

    fn set(&self, key: SecretKey, value: &str) -> Result<(), SecretError> {
        let value = normalize(key, value)?;
        self.values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, value);
        Ok(())
    }

    fn delete(&self, key: SecretKey) -> Result<(), SecretError> {
        self.values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_round_trip_without_leaking_values() {
        let store = MemoryStore::default();
        assert!(!store.is_set(SecretKey::HibpApiKey).unwrap());
        store.set(SecretKey::HibpApiKey, "  abc123  ").unwrap();
        assert_eq!(
            store.get(SecretKey::HibpApiKey).unwrap().as_deref(),
            Some("abc123")
        );
        assert!(!format!("{store:?}").contains("abc123"));
        store.delete(SecretKey::HibpApiKey).unwrap();
        store.delete(SecretKey::HibpApiKey).unwrap();
        assert!(!store.is_set(SecretKey::HibpApiKey).unwrap());
    }

    #[test]
    fn invalid_values_are_rejected() {
        let store = MemoryStore::default();
        for bad in ["", "   ", "a b", "x\ny", &"k".repeat(129)] {
            assert!(matches!(
                store.set(SecretKey::HibpApiKey, bad),
                Err(SecretError::Invalid(_))
            ));
        }
    }

    #[test]
    fn keys_have_stable_codes() {
        assert_eq!(
            SecretKey::parse("hibp_api_key"),
            Some(SecretKey::HibpApiKey)
        );
        assert_eq!(SecretKey::parse("otra"), None);
        assert_eq!(SecretKey::CustomSource(7).code(), "custom_source_7");
        assert_eq!(SecretKey::parse("custom_source_7"), None);
    }
}
