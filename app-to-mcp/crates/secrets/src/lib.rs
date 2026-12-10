//! Secret storage (#71): the credential lives in the OS keychain, never in the
//! spec. The spec holds a `secret_ref` such as `keychain://app-to-mcp/acme-crm`;
//! this crate turns that reference into a keychain entry and back.
//!
//! The keychain service is always `app-to-mcp/<app-id>`, so every app's
//! credential is namespaced and a lint that sees `keychain://app-to-mcp/<id>`
//! knows exactly where the value is. The value itself is read only at runtime,
//! by the component making the call; it is never returned into a spec or a log.
//!
//! Backends: macOS Keychain, Windows Credential Manager, the Linux Secret
//! Service -- all behind the `keyring` crate, selected by target at build time.

use thiserror::Error;

/// The reference scheme the spec uses. One place, so the compiler, the lint and
/// the runtime agree.
pub const KEYCHAIN_SCHEME: &str = "keychain";
/// The keychain service prefix every app shares.
pub const SERVICE_PREFIX: &str = "app-to-mcp";

#[derive(Debug, Error)]
pub enum Error {
    #[error("secret_ref `{0}` is not a keychain:// reference")]
    NotAKeychainRef(String),
    #[error("keychain refused the entry: {0}")]
    Keyring(#[from] keyring::Error),
    #[error("no secret stored for `{0}`")]
    NotFound(String),
}

/// A parsed `keychain://app-to-mcp/<app-id>` reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRef {
    /// The app id, e.g. `acme-crm`.
    pub app_id: String,
}

impl SecretRef {
    /// Build the reference string the spec stores: `keychain://app-to-mcp/<id>`.
    pub fn to_ref_string(&self) -> String {
        format!("{KEYCHAIN_SCHEME}://{SERVICE_PREFIX}/{}", self.app_id)
    }

    /// Parse a `secret_ref` string. Accepts only this crate's own scheme and
    /// service prefix, so a stray reference to another store is rejected.
    pub fn parse(reference: &str) -> Result<Self, Error> {
        let rest = reference
            .strip_prefix(&format!("{KEYCHAIN_SCHEME}://"))
            .ok_or_else(|| Error::NotAKeychainRef(reference.to_string()))?;
        let app_id = rest
            .strip_prefix(&format!("{SERVICE_PREFIX}/"))
            .filter(|id| !id.is_empty() && !id.contains('/'))
            .ok_or_else(|| Error::NotAKeychainRef(reference.to_string()))?;
        Ok(Self {
            app_id: app_id.to_string(),
        })
    }

    /// The keychain service name for this app: `app-to-mcp/<app-id>`.
    pub fn service(&self) -> String {
        format!("{SERVICE_PREFIX}/{}", self.app_id)
    }
}

/// The keychain-backed store. One entry per app, keyed by `app-to-mcp/<app-id>`.
pub struct SecretStore;

impl SecretStore {
    /// The account name under the service. One credential per app for now;
    /// a later change can namespace by credential kind without a format change.
    const ACCOUNT: &'static str = "credential";

    fn entry(secret_ref: &SecretRef) -> Result<keyring::Entry, Error> {
        Ok(keyring::Entry::new(&secret_ref.service(), Self::ACCOUNT)?)
    }

    /// Store a credential for an app. The value never touches the spec.
    pub fn store(secret_ref: &SecretRef, value: &str) -> Result<(), Error> {
        Self::entry(secret_ref)?.set_password(value)?;
        Ok(())
    }

    /// Read the credential back at runtime. Returns `NotFound` when nothing is
    /// stored, so the caller can trigger the re-login path instead of erroring.
    pub fn load(secret_ref: &SecretRef) -> Result<String, Error> {
        match Self::entry(secret_ref)?.get_password() {
            Ok(value) => Ok(value),
            Err(keyring::Error::NoEntry) => Err(Error::NotFound(secret_ref.to_ref_string())),
            Err(other) => Err(Error::Keyring(other)),
        }
    }

    /// Delete the stored credential (sign-out, or before a re-auth).
    pub fn delete(secret_ref: &SecretRef) -> Result<(), Error> {
        match Self::entry(secret_ref)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(other) => Err(Error::Keyring(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ref_round_trips() {
        let r = SecretRef {
            app_id: "acme-crm".to_string(),
        };
        let s = r.to_ref_string();
        assert_eq!(s, "keychain://app-to-mcp/acme-crm");
        assert_eq!(SecretRef::parse(&s).unwrap(), r);
    }

    #[test]
    fn service_is_namespaced() {
        let r = SecretRef {
            app_id: "acme-crm".to_string(),
        };
        assert_eq!(r.service(), "app-to-mcp/acme-crm");
    }

    #[test]
    fn rejects_foreign_scheme() {
        assert!(SecretRef::parse("vault://app-to-mcp/x").is_err());
        assert!(SecretRef::parse("keychain://other/x").is_err());
        assert!(SecretRef::parse("keychain://app-to-mcp/").is_err());
        // No nested path: one app id, no slashes.
        assert!(SecretRef::parse("keychain://app-to-mcp/a/b").is_err());
    }
}
