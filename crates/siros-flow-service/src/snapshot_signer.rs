//! The status-assertion signer that rides one consistent hot-signing
//! snapshot per assertion (issue #17's re-pin review): the upstream
//! `CredentialSignerProxy` snapshots per *method* — `public_jwk()`
//! and `sign_es256()` can straddle a SIGHUP swap, embedding the old
//! public key under the new private key's signature. This signer
//! takes ONE snapshot at the start of each assertion (the first
//! `public_jwk()` call) and serves both halves from it; the next
//! assertion takes the next generation.
//!
//! The upstream contract (issuer-core's `SirosStatusClient::
//! client_assertion`) builds an assertion as: `public_jwk()` (twice —
//! the kid, then the embedded JWK) followed by `sign_es256()`. The
//! window is short and single-threaded per client; the held
//! snapshot covers exactly it.

use std::sync::{Arc, Mutex};

/// A `Signer` over the hot set that pins one snapshot per assertion
/// window: the first `public_jwk()` of an assertion captures the
/// generation and serves the signing call from it; the next
/// assertion's `public_jwk()` refreshes to the live generation.
pub struct AssertionSnapshotSigner {
    hot: Arc<siros_issuer_service::credentials::HotSigning>,
    held: Mutex<Option<Arc<siros_issuer_service::credentials::SigningSet>>>,
}

impl AssertionSnapshotSigner {
    /// Wrap the hot set: one snapshot per assertion window.
    pub fn new(hot: Arc<siros_issuer_service::credentials::HotSigning>) -> Self {
        Self {
            hot,
            held: Mutex::new(None),
        }
    }
}

impl siros_issuer_core::signer::Signer for AssertionSnapshotSigner {
    fn sign_es256(
        &self,
        header: &jose_rs::JoseHeader,
        payload: &[u8],
    ) -> siros_issuer_core::Result<String> {
        // The signing half of the pair: use the HELD generation
        // (the one whose public JWK was embedded), then clear it —
        // the next assertion starts fresh from the live set.
        let mut guard = self.held.lock().expect("the assertion snapshot lock");
        let snapshot = guard.take().unwrap_or_else(|| self.hot.snapshot());
        drop(guard);
        let signed = snapshot.credential.sign_es256(header, payload);
        // Clear after use (done by the take above).
        signed
    }

    fn sign_es256_raw(&self, tbs: &[u8]) -> siros_issuer_core::Result<Vec<u8>> {
        let mut guard = self.held.lock().expect("the assertion snapshot lock");
        let snapshot = guard.take().unwrap_or_else(|| self.hot.snapshot());
        drop(guard);
        snapshot.credential.sign_es256_raw(tbs)
    }

    fn public_jwk(&self) -> siros_issuer_core::Result<jose_rs::jwk::Jwk> {
        // The first half of the pair: capture and HOLD the
        // generation the assertion will be built from.
        let mut guard = self.held.lock().expect("the assertion snapshot lock");
        if guard.is_none() {
            *guard = Some(self.hot.snapshot());
        }
        guard.as_ref().expect("just held").credential.public_jwk()
    }
}
