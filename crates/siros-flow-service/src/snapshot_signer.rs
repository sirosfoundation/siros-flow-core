//! The status-assertion signer that rides one consistent hot-signing
//! snapshot per assertion (issue #17's re-pin review): the upstream
//! `CredentialSignerProxy` snapshots per *method* — `public_jwk()`
//! and the signing call can straddle a SIGHUP swap, embedding the old
//! public key under the new private key's signature. This signer takes
//! ONE snapshot at the start of each assertion and serves every read
//! and signature in that assertion from the same generation.
//!
//! v0.12.0 (issue #78 closed): the trait is algorithm-generic —
//! `alg()`/`sign()`/`sign_raw()` — and the signer answers with the
//! SNAPSHOT's algorithm, so the assertion header the client builds
//! from `alg()` and the key that signs it are always the same
//! generation's.
//!
//! # The window contract (the 2026-12-13 audit's clarification)
//!
//! The FIRST `public_jwk()` captures the generation and HOLDS it
//! through every subsequent read and signing call in the window. The
//! status client's `client_assertion()` reads `public_jwk()` twice —
//! once for the kid, once for the embedded JWK — before signing, so
//! both reads answer from the same generation even across a reload.
//! Repeated `sign()`/`sign_raw()` calls in that window use the same
//! generation too. The first `public_jwk()` AFTER a signing call opens
//! the next assertion and captures the then-live generation.

use std::sync::{Arc, Mutex};

/// One open assertion window. `signed` distinguishes further reads in
/// the current assertion from the first read of the next assertion.
struct AssertionWindow {
    set: Arc<siros_issuer_service::credentials::SigningSet>,
    signed: bool,
}

/// A `Signer` over the hot set that pins one snapshot per assertion
/// window: reads and repeated signing calls share one generation until
/// the next `public_jwk()` after a signature opens the next window.
pub struct AssertionSnapshotSigner {
    hot: Arc<siros_issuer_service::credentials::HotSigning>,
    held: Mutex<Option<AssertionWindow>>,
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
            Some(window) => window.set.clone(),
            None => self.hot.snapshot(),
        }
    }

    /// Sign with the window's generation and mark it complete ONLY for
    /// the purpose of the next public-key read. Keep the generation:
    /// another signing call in this same window must not see a reload.
    fn signing_set(&self) -> Arc<siros_issuer_service::credentials::SigningSet> {
        let mut guard = self.held.lock().expect("the assertion snapshot lock");
        match guard.as_mut() {
            Some(window) => {
                window.signed = true;
                window.set.clone()
            }
            None => self.hot.snapshot(),
        }
    }
}

/// Serialize the upstream status allocator's whole operations. Its
/// `client_assertion()` performs several synchronous signer calls; the
/// assertion window above is therefore a sequence invariant, not just a
/// per-method lock. Without this boundary, another task could open the
/// next window between a concurrent assertion's key reads and signature.
pub struct SerializedStatusAllocator {
    inner: Arc<dyn siros_issuer_service::status::StatusAllocator>,
    operation: tokio::sync::Mutex<()>,
}

impl SerializedStatusAllocator {
    /// Wrap the deployed status client (or another allocator) so one
    /// assertion window is in flight at a time.
    pub fn new(inner: Arc<dyn siros_issuer_service::status::StatusAllocator>) -> Self {
        Self {
            inner,
            operation: tokio::sync::Mutex::new(()),
        }
    }

    /// Bound queue admission independently of the upstream 5s HTTP
    /// timeout: a stalled status service must not leave callers waiting
    /// for the assertion-window mutex indefinitely.
    async fn admission(&self) -> siros_issuer_core::Result<tokio::sync::MutexGuard<'_, ()>> {
        tokio::time::timeout(std::time::Duration::from_secs(10), self.operation.lock())
            .await
            .map_err(|_| {
                siros_issuer_core::Error::transport(
                    "the status assertion-window queue exceeded 10s",
                )
            })
    }
}

#[async_trait::async_trait]
impl siros_issuer_service::status::StatusAllocator for SerializedStatusAllocator {
    async fn allocate(
        &self,
        exp: Option<String>,
    ) -> siros_issuer_core::Result<siros_issuer_core::status_client::StatusRef> {
        let _operation = self.admission().await?;
        self.inner.allocate(exp).await
    }

    async fn update(
        &self,
        list_url: &url::Url,
        index: u64,
        status: siros_issuer_core::status_client::Status,
    ) -> siros_issuer_core::Result<()> {
        let _operation = self.admission().await?;
        self.inner.update(list_url, index, status).await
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
        let snapshot = self.signing_set();
        snapshot.credential.sign(header, payload)
    }

    fn sign_raw(&self, tbs: &[u8]) -> siros_issuer_core::Result<Vec<u8>> {
        let snapshot = self.signing_set();
        snapshot.credential.sign_raw(tbs)
    }

    fn public_jwk(&self) -> siros_issuer_core::Result<jose_rs::jwk::Jwk> {
        // Repeated reads before signing belong to the same assertion.
        // The first read after signing opens the next assertion and
        // refreshes to the live generation.
        let mut guard = self.held.lock().expect("the assertion snapshot lock");
        let next_assertion = guard.as_ref().is_none_or(|window| window.signed);
        if next_assertion {
            *guard = Some(AssertionWindow {
                set: self.hot.snapshot(),
                signed: false,
            });
        }
        guard
            .as_ref()
            .expect("the window was just opened")
            .set
            .credential
            .public_jwk()
    }
}
