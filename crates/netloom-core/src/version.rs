//! Versión única de producto: servidor y clientes comparten MAYOR.MENOR. El servidor
//! informa en `GET /settings` su versión y la mínima de cliente que acepta.

/// Versión de este cliente (la del workspace de Cargo).
pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Números de una versión `x.y.z` (ignora sufijos como `-beta.1`). `None` si no se entiende.
fn parse(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut it = core.split('.').map(|n| n.parse::<u64>().ok());
    let t = (it.next()??, it.next().flatten().unwrap_or(0), it.next().flatten().unwrap_or(0));
    Some(t)
}

/// `true` si `version` es anterior a `minimum`. Si alguna no se entiende, no se avisa.
pub fn is_older(version: &str, minimum: &str) -> bool {
    matches!((parse(version), parse(minimum)), (Some(a), Some(b)) if a < b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_numerically() {
        assert!(is_older("2.0.0", "2.1.0"));
        assert!(is_older("2.9.9", "2.10.0"));
        assert!(!is_older("2.1.0", "2.1.0"));
        assert!(!is_older("3.0.0-beta.1", "2.1.0"));
        assert!(!is_older("2.1.0", "basura"));
        assert!(is_older("v1.4", "2.0.0"));
    }

    #[test]
    fn client_version_is_semver() {
        assert!(parse(CLIENT_VERSION).is_some());
    }
}
