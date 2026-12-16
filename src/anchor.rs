use zeroize::Zeroizing;

use crate::{
    AnchorConfig, Error,
    protocol::{EndorsementRequest, EndorsementResponse, Reader, VOLE_IHAT},
};

/// Stateless VOLE-IHAT Anchor.
///
/// The caller authenticates clients and enforces issuance rate limits before
/// calling [`Anchor::issue`].
pub struct Anchor {
    seed: Zeroizing<[u8; vole_mole::ihat::ISSUE_KEY_BYTES]>,
    key: vole_mole::ihat::IssueKey,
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
    pub fn generate(issuance_context: vole_mole::ihat::Context) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; vole_mole::ihat::ISSUE_KEY_BYTES]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
        Ok(Self::from_secret(&seed, issuance_context))
    }

    /// Restores an Anchor from the key seed returned by `to_secret_bytes`.
    pub fn from_secret(
        seed: &[u8; vole_mole::ihat::ISSUE_KEY_BYTES],
        issuance_context: vole_mole::ihat::Context,
    ) -> Self {
        let key = vole_mole::ihat::IssueKey::new(seed);
        let config = AnchorConfig::new(key.verify_key().as_bytes(), issuance_context);
        Self {
            seed: Zeroizing::new(*seed),
            key,
            config,
        }
    }

    pub fn configuration(&self) -> &AnchorConfig {
        &self.config
    }

    /// Secret key seed export for host-managed secure storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; vole_mole::ihat::ISSUE_KEY_BYTES]> {
        self.seed.clone()
    }

    /// Processes a 1-RTT VOLE-IHAT Privacy Pass `TokenRequest`.
    ///
    /// Errors: `Malformed` for wrong length or reserved type, `Unsupported` for
    /// another token type, `Mismatch` for another `truncated_token_key_id`,
    /// `Endorsement` if proof verification or signing fails.
    pub fn issue(&self, request: &EndorsementRequest) -> Result<EndorsementResponse, Error> {
        let mut reader = Reader::new(&request.body)?;
        reader.protocol(&[VOLE_IHAT])?;
        let truncated_key_id = reader.take(1)?[0];
        let blinded_request = reader.rest();
        if blinded_request.len() != vole_mole::ihat::ISSUE_REQUEST_BYTES {
            return Err(Error::Malformed);
        }
        if truncated_key_id != self.config.truncated_key_id() {
            return Err(Error::Mismatch);
        }
        let response = vole_mole::ihat::issue_response(
            &self.key,
            blinded_request,
            &self.config.issuance_context,
        )?;
        Ok(EndorsementResponse {
            body: response.to_vec(),
        })
    }
}
