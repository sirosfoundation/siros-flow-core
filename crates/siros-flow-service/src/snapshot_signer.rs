//! The status-assertion signer that rides one consistent hot-signing
//! snapshot per assertion (issue #17's re-pin review): the upstream
//! `CredentialSignerProxy` snapshots per *method* — `public_jwk()`
//! and the signing call can straddle a SIGHUP swap, embedding the old
//! public key under the new private key's signature. This signer takes
//! ONE snapshot at the start of each assertion (the first
//! `public_jwk()` call) and serves every half of it from that
//! generation; the next assertion takes the next generation.
//!
//! v0.12.0 (issue #78 closed): the trait is algorithm-generic —
//! `alg()`/`sign()`/`sign_raw()` — and the signer answers with the
//! SNAPSHOT's algorithm, so the assertion header the client builds
//! from `alg()` and the key that signs it are always the same
//! generation's.

use std::sync::{Arc, Mutex};

/// A `Signer` over the hot set that pins one snapshot per assertion
/// window: the first `public_jwk()` of an assertion captures the
/// generation and serves the signing call from it; the next assertion's
/// `public_jwk()` refreshes to the live generation.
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

    /// The generation this assertion is being built from: the HELD one
    /// once the window opened, the live one otherwise.
    fn assertion_set(&self) -> Arc<siros_issuer_service::credentials::SigningSet> {
        let guard = self.held.lock().expect("the assertion snapshot lock");
        match guard.as_ref() {
            Some(held) => held.clone(),
            None => self.hot.snapshot(),
        }
    }
}

impl siros_issuer_core::signer::Signer for AssertionSnapshotSigner {
    fn alg(&self) -> &'static str {
        // The held generation's algorithm when a window is open — the
        // header the client builds from this and the key that signs
        // are one generation's.
        self.assertion_set().credential.alg()
    }

    fn sign(
        &self,
        header: &jose_rs::JoseHeader,
        payload: &[u8],
    ) -> siros_issuer_core::Result<String> {
        // The signing half of the pair: use the HELD generation (the
        // one whose public JWK was embedded) — then clear it, so the
        // next assertion starts fresh from the live set.
        let mut guard = self.held.lock().expect("the assertion snapshot lock");
        let snapshot = guard.take().unwrap_or_else(|| self.hot.snapshot());
        drop(guard);
        snapshot.credential.sign(header, payload)
    }

    fn sign_raw(&self, tbs: &[u8]) -> siros_issuer_core::Result<Vec<u8>> {
        let mut guard = self.held.lock().expect("the assertion snapshot lock");
        let snapshot = guard.take().unwrap_or_else(|| self.hot.snapshot());
        drop(guard);
        snapshot.credential.sign_raw(tbs)
    }

    fn public_jwk(&self) -> siros_issuer_core::Result<jose_rs::jwk::Jwk> {
        // The first half of the pair: capture and HOLD the generation
        // the assertion will be built from.
        let mut guard = self.held.lock().expect("the assertion snapshot lock");
        if guard.is_none() {
            *guard = Some(self.hot.snapshot());
        }
        guard.as_ref().expect("just held").credential.public_jwk()
    }
}
