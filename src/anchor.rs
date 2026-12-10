use zeroize::Zeroizing;

use crate::{
    AnchorConfig, Error,
    protocol::{EndorsementRequest, EndorsementResponse},
};

/// Stateless VOLE-IHAT Anchor.
///
/// The caller authenticates clients and enforces issuance rate limits before
/// calling [`Anchor::issue`].
pub struct Anchor {
    seed: Zeroizing<[u8; vole_mole::ihat::SECRET_KEY_BYTES]>,
    key: vole_mole::ihat::SecretKey,
    config: AnchorConfig,
}

impl core::fmt::Debug for Anchor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Anchor")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Anchor {
    pub fn generate(epoch: Vec<u8>) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; vole_mole::ihat::SECRET_KEY_BYTES]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
        Self::from_secret(&seed, epoch)
    }

    /// Restores an Anchor from the key seed returned by `to_secret_bytes`.
    pub fn from_secret(
        seed: &[u8; vole_mole::ihat::SECRET_KEY_BYTES],
        epoch: Vec<u8>,
    ) -> Result<Self, Error> {
        let key = vole_mole::ihat::SecretKey::new(seed);
        let config = AnchorConfig::new(key.public_key().as_bytes(), epoch)?;
        Ok(Self {
            seed: Zeroizing::new(*seed),
            key,
            config,
        })
    }

    pub fn configuration(&self) -> &AnchorConfig {
        &self.config
    }

    /// Secret key seed export for host-managed secure storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; vole_mole::ihat::SECRET_KEY_BYTES]> {
        self.seed.clone()
    }

    /// Processes a 1-RTT VOLE-IHAT endorsement issuance request.
    ///
    /// Errors: `Malformed` for wrong request length, `Endorsement` if the
    /// request proof fails verification or signing fails.
    pub fn issue(&self, request: &EndorsementRequest) -> Result<EndorsementResponse, Error> {
        if request.body.len() != vole_mole::ihat::ISSUE_REQUEST_BYTES {
            return Err(Error::Malformed);
        }
        let response =
            vole_mole::ihat::issue_response(&self.key, &request.body, &self.config.ihat_context())
                .ok_or_else(|| Error::Endorsement("invalid issue request".into()))?;
        Ok(EndorsementResponse {
            body: response.to_vec(),
        })
    }
}
