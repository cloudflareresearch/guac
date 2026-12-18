use std::{collections::BTreeMap, fmt, sync::Arc};

use zeroize::Zeroizing;

use crate::{
    AnchorConfig, EndorsementPolicy, Error, ModeratorConfig,
    protocol::{
        CredentialChallenge, CredentialNullifier, CredentialPresentation, CredentialRequest,
        CredentialResponse, CredentialUpdate, EndorsementRequest, EndorsementResponse,
        NO_ENDORSEMENT, Reader, RecoveryHandle, SeedRng, VECTOR_PREFIX, VOLE_ACT, VOLE_IHAT,
        derive_issuance_challenge_digest, digest, parse_unverified_spend_request, put_vector,
    },
};

/// Client state awaiting a 1-RTT Anchor issuance response.
#[must_use]
pub struct PendingEndorsement {
    config: AnchorConfig,
    state: vole_mole::ihat::PendingEndorsement,
}

/// A client endorsement bound to an Anchor key and issuance context.
///
/// May be presented to any Moderator whose `AnchorSet` includes this Anchor,
/// up to `presentation_limit` times per Moderator origin.
#[must_use]
pub struct Endorsement {
    config: AnchorConfig,
    token: Box<vole_mole::ihat::Endorsement>,
    presentations: BTreeMap<[u8; vole_mole::ihat::CTX_BYTES], u16>,
}

/// Client state awaiting a credential issuance response.
#[must_use]
pub struct PendingIssuance {
    config: Arc<ModeratorConfig>,
    state: vole_mole::act::PendingCredential,
    commitment: [u8; 32],
}

/// A usable client credential, bound to its issuing Moderator and context.
#[must_use]
pub struct Credential {
    config: Arc<ModeratorConfig>,
    token: Box<vole_mole::act::Credential>,
}

/// A spent credential's continuation and exact presentation bytes.
///
/// Persist this plus the original HTTP request before sending. Restoration does
/// not make the spent credential usable; only a valid replacement does that.
#[must_use]
pub struct PendingPresentation {
    config: Arc<ModeratorConfig>,
    state: vole_mole::act::PendingSpend,
    spend: u64,
    max_top_up: u64,
    presentation: CredentialPresentation,
    nullifier: CredentialNullifier,
}

#[derive(Debug)]
pub enum CredentialOutcome {
    Replaced(Credential),
    Consumed,
}

/// A failed update leaves its pending presentation available for recovery.
#[derive(Debug)]
pub struct UpdateError {
    pub error: Error,
    pub pending: Box<PendingPresentation>,
}

/// A failed presentation returns the credential unspent; nothing was sent.
#[derive(Debug)]
pub struct PresentError {
    pub error: Error,
    pub credential: Credential,
}

macro_rules! returned_error {
    ($($name:ident),+) => { $(
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.error.fmt(f)
            }
        }

        impl std::error::Error for $name {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.error)
            }
        }
    )+ };
}

returned_error!(UpdateError, PresentError);

impl AnchorConfig {
    /// Starts a 1-RTT Privacy Pass VOLE-IHAT endorsement issuance request with this Anchor.
    pub fn request_endorsement(&self) -> Result<(EndorsementRequest, PendingEndorsement), Error> {
        let mut rng = SeedRng::new()?;
        let (state, blinded_request) =
            vole_mole::ihat::issue_request(&self.key, &self.issuance_context, &mut rng);
        let mut body = Vec::with_capacity(3 + blinded_request.len());
        body.extend_from_slice(&VOLE_IHAT.to_be_bytes());
        body.push(self.truncated_key_id());
        body.extend_from_slice(&blinded_request);
        Ok((
            EndorsementRequest { body },
            PendingEndorsement {
                config: self.clone(),
                state,
            },
        ))
    }
}

impl PendingEndorsement {
    pub fn finalize(self, response: &EndorsementResponse) -> Result<Endorsement, Error> {
        if response.body.len() != vole_mole::ihat::ISSUE_RESPONSE_BYTES {
            return Err(Error::Malformed);
        }
        let token = self
            .state
            .finalize_issue(&self.config.key, &response.body)?;
        Ok(Endorsement {
            config: self.config,
            token: Box::new(token),
            presentations: BTreeMap::new(),
        })
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let payload = Zeroizing::new(self.state.to_bytes());
        secret_envelope(5, anchor_fingerprint(&self.config), &*payload)
    }

    pub fn from_storage_bytes(bytes: &[u8], configuration: &AnchorConfig) -> Result<Self, Error> {
        let payload = read_secret(bytes, 5, anchor_fingerprint(configuration))?;
        let state = vole_mole::ihat::PendingEndorsement::from_bytes(
            payload,
            &configuration.issuance_context,
        )?;
        Ok(Self {
            config: configuration.clone(),
            state,
        })
    }
}

impl Endorsement {
    pub fn configuration(&self) -> &AnchorConfig {
        &self.config
    }

    /// How many more times this endorsement may be presented to `moderator`.
    pub fn remaining_presentations(&self, moderator: &ModeratorConfig) -> u16 {
        let EndorsementPolicy::Required(set) = moderator.endorsements() else {
            return 0;
        };
        if set.issuance_context != self.config.issuance_context
            || !set
                .keys
                .iter()
                .any(|k| k.as_ref() == self.config.key.as_ref())
        {
            return 0;
        }
        let used = self
            .presentations
            .get(&moderator.redemption_context())
            .copied()
            .unwrap_or(0);
        set.presentation_limit().get().saturating_sub(used)
    }

    /// Presents this endorsement to `moderator` (1-RTT, non-interactive) and
    /// builds the paired VOLE-ACT credential issuance request. Advances the
    /// per-Moderator show counter only on success.
    pub fn present(
        &mut self,
        moderator: &ModeratorConfig,
    ) -> Result<(CredentialRequest, PendingIssuance), Error> {
        let EndorsementPolicy::Required(set) = moderator.endorsements() else {
            return Err(Error::Mismatch);
        };
        if set.issuance_context != self.config.issuance_context
            || !set
                .keys
                .iter()
                .any(|k| k.as_ref() == self.config.key.as_ref())
        {
            return Err(Error::Mismatch);
        }
        let ctx_red = moderator.redemption_context();
        let show_index = self.presentations.get(&ctx_red).copied().unwrap_or(0);
        if show_index >= set.presentation_limit().get() {
            return Err(Error::Replay);
        }
        let (issuance, pending_issuance) = build_issuance(moderator)?;
        let challenge_digest = derive_issuance_challenge_digest(&ctx_red, &issuance)?;
        let ihat_anchors = set.ihat_anchors();
        let redeem_cfg = vole_mole::ihat::RedeemConfig::new(
            &ihat_anchors,
            set.issuance_context,
            ctx_red,
            set.presentation_limit().get(),
        )?;
        let mut rng = SeedRng::new()?;
        let presentation =
            self.token
                .redeem_request(&redeem_cfg, &challenge_digest, show_index, &mut rng)?;
        // VOLE-IHAT Token: token_type (2B) || challenge_digest (32B) || presentation.
        let mut token = Vec::with_capacity(2 + 32 + presentation.len());
        token.extend_from_slice(&VOLE_IHAT.to_be_bytes());
        token.extend_from_slice(&challenge_digest);
        token.extend_from_slice(&presentation);
        self.presentations.insert(ctx_red, show_index + 1);
        Ok((
            CredentialRequest {
                endorsement_type: VOLE_IHAT,
                token,
                issuance,
            },
            pending_issuance,
        ))
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let token = Zeroizing::new(self.token.to_bytes());
        let count =
            u16::try_from(self.presentations.len()).expect("presentation map fits in u16 entries");
        let capacity = vole_mole::ihat::ENDORSEMENT_BYTES
            + 2
            + usize::from(count) * (vole_mole::ihat::CTX_BYTES + 2);
        let mut payload = Zeroizing::new(Vec::with_capacity(capacity));
        payload.extend_from_slice(&*token);
        payload.extend_from_slice(&count.to_be_bytes());
        for (ctx_red, used) in &self.presentations {
            payload.extend_from_slice(ctx_red);
            payload.extend_from_slice(&used.to_be_bytes());
        }
        secret_envelope(3, anchor_fingerprint(&self.config), &payload)
    }

    /// Reads trusted local storage. Decoding is not cryptographic verification.
    pub fn from_storage_bytes(bytes: &[u8], configuration: &AnchorConfig) -> Result<Self, Error> {
        let mut reader = Reader::trusted(read_secret(bytes, 3, anchor_fingerprint(configuration))?);
        let token_bytes = reader.take(vole_mole::ihat::ENDORSEMENT_BYTES)?;
        let token = vole_mole::ihat::Endorsement::from_bytes(token_bytes)?;
        let count = usize::from(u16::from_be_bytes(reader.array()?));
        let mut presentations = BTreeMap::new();
        let mut prev: Option<[u8; vole_mole::ihat::CTX_BYTES]> = None;
        for _ in 0..count {
            let ctx_red: [u8; vole_mole::ihat::CTX_BYTES] = reader.array()?;
            let used = u16::from_be_bytes(reader.array()?);
            if used == 0 || prev.is_some_and(|p| ctx_red <= p) {
                return Err(Error::Malformed);
            }
            prev = Some(ctx_red);
            presentations.insert(ctx_red, used);
        }
        reader.finish()?;
        Ok(Self {
            config: configuration.clone(),
            token: Box::new(token),
            presentations,
        })
    }
}

impl ModeratorConfig {
    /// Starts credential issuance for a Moderator whose policy is `NotRequired`.
    pub fn request_credential(&self) -> Result<(CredentialRequest, PendingIssuance), Error> {
        if !matches!(self.endorsements, EndorsementPolicy::NotRequired) {
            return Err(Error::Mismatch);
        }
        let (issuance, pending) = build_issuance(self)?;
        Ok((
            CredentialRequest {
                endorsement_type: NO_ENDORSEMENT,
                token: Vec::new(),
                issuance,
            },
            pending,
        ))
    }
}

fn build_issuance(configuration: &ModeratorConfig) -> Result<(Vec<u8>, PendingIssuance), Error> {
    let mut rng = SeedRng::new()?;
    let (state, req) =
        vole_mole::act::issue_request(&configuration.key, &configuration.act_context(), &mut rng);
    let commitment: [u8; 32] = req[..32]
        .try_into()
        .expect("issue request starts with 32B commitment");
    let mut issuance =
        Vec::with_capacity(1 + VECTOR_PREFIX + configuration.context.len() + req.len());
    issuance.push(configuration.key_id[31]);
    put_vector(&mut issuance, &configuration.context);
    issuance.extend_from_slice(&req);
    Ok((
        issuance,
        PendingIssuance {
            config: Arc::new(configuration.clone()),
            state,
            commitment,
        },
    ))
}

impl PendingIssuance {
    pub fn finalize(self, response: &CredentialResponse) -> Result<Credential, Error> {
        if response.body.len() != vole_mole::act::ISSUE_RESPONSE_BYTES {
            return Err(Error::Malformed);
        }
        let token = self
            .state
            .finalize_issue(&self.config.key, &response.body)?;
        if token.balance() != Some(self.config.initial_balance) {
            return Err(Error::Amount);
        }
        Ok(Credential {
            config: self.config,
            token: Box::new(token),
        })
    }

    /// Whether `request` is the one that started this issuance: same Moderator
    /// key, context, and issuance commitment.
    pub fn binds(&self, request: &CredentialRequest) -> bool {
        let mut prefix = Vec::with_capacity(1 + VECTOR_PREFIX + self.config.context.len());
        prefix.push(self.config.key_id[31]);
        put_vector(&mut prefix, &self.config.context);
        request.issuance.len() == prefix.len() + vole_mole::act::ISSUE_REQUEST_BYTES
            && request.issuance.starts_with(&prefix)
            && request.issuance[prefix.len()..][..32] == self.commitment
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let state = Zeroizing::new(self.state.to_bytes());
        let mut payload = Zeroizing::new(Vec::with_capacity(
            vole_mole::act::PENDING_CREDENTIAL_BYTES + 32,
        ));
        payload.extend_from_slice(&*state);
        payload.extend_from_slice(&self.commitment);
        secret_envelope(4, self.config.fingerprint(), &payload)
    }

    /// Reads trusted local secret storage, not an HTTP response.
    pub fn from_storage_bytes(
        bytes: &[u8],
        configuration: &ModeratorConfig,
    ) -> Result<Self, Error> {
        let mut reader = Reader::trusted(read_secret(bytes, 4, configuration.fingerprint())?);
        let state = vole_mole::act::PendingCredential::from_bytes(
            reader.take(vole_mole::act::PENDING_CREDENTIAL_BYTES)?,
            &configuration.act_context(),
        )?;
        let commitment = reader.array()?;
        reader.finish()?;
        Ok(Self {
            config: Arc::new(configuration.clone()),
            state,
            commitment,
        })
    }
}

impl Credential {
    pub fn balance(&self) -> u64 {
        self.token
            .balance()
            .expect("headroom enforced at finalize and load")
    }

    pub fn configuration(&self) -> &ModeratorConfig {
        &self.config
    }

    /// Consumes the credential immediately, before transmission. Errors return
    /// it unspent, e.g. `Error::Amount` when the balance cannot cover `spend`
    /// or lacks headroom for `max_top_up`.
    pub fn present(
        self,
        challenge: &CredentialChallenge,
    ) -> Result<PendingPresentation, PresentError> {
        if challenge.context != self.config.context {
            return Err(PresentError {
                error: Error::Mismatch,
                credential: self,
            });
        }
        let balance = self.balance();
        if balance < challenge.spend || balance.checked_add(challenge.max_top_up).is_none() {
            return Err(PresentError {
                error: Error::Amount,
                credential: self,
            });
        }
        let mut rng = match SeedRng::new() {
            Ok(rng) => rng,
            Err(error) => {
                return Err(PresentError {
                    error,
                    credential: self,
                });
            }
        };
        let Credential { config, token } = self;
        let (state, spend_bytes) = match token.spend_request(
            &config.key,
            challenge.spend,
            &config.act_context(),
            &challenge.digest(),
            &mut rng,
        ) {
            Ok(ok) => ok,
            Err(error) => {
                return Err(PresentError {
                    error: error.into(),
                    credential: Credential { config, token },
                });
            }
        };
        let (nullifier, _) =
            parse_unverified_spend_request(&spend_bytes).expect("fresh spend request");
        let mut body = Vec::with_capacity(32 + spend_bytes.len());
        body.extend_from_slice(&config.key_id);
        body.extend_from_slice(&spend_bytes);
        Ok(PendingPresentation {
            config,
            state,
            spend: challenge.spend,
            max_top_up: challenge.max_top_up,
            presentation: CredentialPresentation { body },
            nullifier,
        })
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let token = Zeroizing::new(self.token.to_bytes());
        secret_envelope(1, self.config.fingerprint(), &*token)
    }

    /// Reads trusted local storage. Decoding is not cryptographic verification.
    /// The host must atomically remove usable storage when starting presentation.
    pub fn from_storage_bytes(
        bytes: &[u8],
        configuration: &ModeratorConfig,
    ) -> Result<Self, Error> {
        let payload = read_secret(bytes, 1, configuration.fingerprint())?;
        let token = vole_mole::act::Credential::from_bytes(payload)?;
        if token.balance().is_none() {
            return Err(Error::Amount);
        }
        Ok(Self {
            config: Arc::new(configuration.clone()),
            token: Box::new(token),
        })
    }
}

impl PendingPresentation {
    pub fn presentation(&self) -> &CredentialPresentation {
        &self.presentation
    }

    pub fn configuration(&self) -> &ModeratorConfig {
        &self.config
    }

    pub fn spend(&self) -> u64 {
        self.spend
    }

    pub fn max_top_up(&self) -> u64 {
        self.max_top_up
    }

    /// Recovers the recorded update without resending the protected request.
    pub fn recovery_handle(&self) -> RecoveryHandle {
        RecoveryHandle::new(
            self.config.key_id,
            self.nullifier,
            digest(&self.presentation.body),
        )
    }

    pub fn finalize(self, update: &CredentialUpdate) -> Result<CredentialOutcome, UpdateError> {
        let Some(response) = &update.response else {
            return Ok(CredentialOutcome::Consumed);
        };
        if response.len() != vole_mole::act::SPEND_RESPONSE_BYTES {
            return Err(UpdateError {
                error: Error::Malformed,
                pending: Box::new(self),
            });
        }
        let refund = u64::from_le_bytes(response[..8].try_into().expect("8 bytes"));
        if refund > self.spend.saturating_add(self.max_top_up) {
            return Err(UpdateError {
                error: Error::Amount,
                pending: Box::new(self),
            });
        }
        let Self {
            config,
            state,
            spend,
            max_top_up,
            presentation,
            nullifier,
        } = self;
        match state.finalize_spend(&config.key, response) {
            Ok(token) => {
                // `present` checked `balance + max_top_up <= u64::MAX`, so
                // `(balance - spend) + (spend + max_top_up) <= u64::MAX`.
                let _ = token.balance().expect("headroom prevents balance overflow");
                Ok(CredentialOutcome::Replaced(Credential {
                    config,
                    token: Box::new(token),
                }))
            }
            Err(error) => Err(UpdateError {
                error: error.into(),
                pending: Box::new(Self {
                    config,
                    state,
                    spend,
                    max_top_up,
                    presentation,
                    nullifier,
                }),
            }),
        }
    }

    pub fn to_storage_bytes(&self) -> Zeroizing<Vec<u8>> {
        let state = Zeroizing::new(self.state.to_bytes());
        let presentation = self.presentation.to_bytes();
        // Full capacity up front: growth would free an unwiped copy of `state`.
        let mut payload = Zeroizing::new(Vec::with_capacity(
            vole_mole::act::PENDING_SPEND_BYTES + 8 + 8 + VECTOR_PREFIX + presentation.len(),
        ));
        payload.extend_from_slice(&*state);
        payload.extend_from_slice(&self.spend.to_be_bytes());
        payload.extend_from_slice(&self.max_top_up.to_be_bytes());
        put_vector(&mut payload, &presentation);
        secret_envelope(2, self.config.fingerprint(), &payload)
    }

    pub fn from_storage_bytes(
        bytes: &[u8],
        configuration: &ModeratorConfig,
    ) -> Result<Self, Error> {
        let mut payload = Reader::trusted(read_secret(bytes, 2, configuration.fingerprint())?);
        let state = vole_mole::act::PendingSpend::from_bytes(
            payload.take(vole_mole::act::PENDING_SPEND_BYTES)?,
            &configuration.act_context(),
        )?;
        let spend = u64::from_be_bytes(payload.array()?);
        let max_top_up = u64::from_be_bytes(payload.array()?);
        let presentation = CredentialPresentation::from_bytes(payload.vector()?)?;
        payload.finish()?;
        let mut body = Reader::new(&presentation.body)?;
        if body.array::<32>()? != configuration.key_id {
            return Err(Error::Mismatch);
        }
        let (nullifier, parsed_spend) =
            parse_unverified_spend_request(body.rest()).ok_or(Error::Malformed)?;
        if parsed_spend != spend {
            return Err(Error::Malformed);
        }
        Ok(Self {
            config: Arc::new(configuration.clone()),
            state,
            spend,
            max_top_up,
            presentation,
            nullifier,
        })
    }
}

pub(crate) fn anchor_fingerprint(config: &AnchorConfig) -> [u8; 32] {
    let mut bytes = config.key_id.to_vec();
    bytes.extend_from_slice(&config.issuance_context);
    digest(&bytes)
}

fn protocol_for_kind(kind: u8) -> u16 {
    if matches!(kind, 3 | 5) {
        VOLE_IHAT
    } else {
        VOLE_ACT
    }
}

pub(crate) fn secret_envelope(
    kind: u8,
    fingerprint: [u8; 32],
    secret: &[u8],
) -> Zeroizing<Vec<u8>> {
    // magic || kind || protocol || fingerprint || vector(secret), preallocated.
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        5 + 1 + 2 + 32 + VECTOR_PREFIX + secret.len(),
    ));
    bytes.extend_from_slice(b"GUAC\x05");
    bytes.push(kind);
    bytes.extend_from_slice(&protocol_for_kind(kind).to_be_bytes());
    bytes.extend_from_slice(&fingerprint);
    put_vector(&mut bytes, secret);
    bytes
}

pub(crate) fn read_secret(bytes: &[u8], kind: u8, fingerprint: [u8; 32]) -> Result<&[u8], Error> {
    let mut reader = Reader::trusted(bytes);
    if reader.take(5)? != b"GUAC\x05" || reader.take(1)? != [kind] {
        return Err(Error::Malformed);
    }
    reader.protocol(&[protocol_for_kind(kind)])?;
    if reader.array::<32>()? != fingerprint {
        return Err(Error::Mismatch);
    }
    let payload = reader.vector()?;
    reader.finish()?;
    Ok(payload)
}

macro_rules! redacted_debug {
    ($($name:ident),+) => { $(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+ };
}

redacted_debug!(
    PendingEndorsement,
    Endorsement,
    Credential,
    PendingIssuance,
    PendingPresentation
);
