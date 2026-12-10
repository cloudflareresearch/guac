use std::{fmt, sync::Arc};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    AnchorSet, EndorsementPolicy, Error, ModeratorConfig,
    client::{read_secret, secret_envelope},
    protocol::{
        CredentialChallenge, CredentialNullifier, CredentialPresentation, CredentialRequest,
        CredentialResponse, CredentialUpdate, EndorsementNullifier, Reader, RecoveryHandle,
        RedemptionChallenge, digest, put_vector,
    },
    storage::{IssuanceRecord, PresentationRecord, Redeemed, Settlement, Spent, Store},
};

/// Request-bound challenges are valid for the current and previous window,
/// so between one and two windows.
pub(crate) const CHALLENGE_WINDOW_SECONDS: u64 = 30;

/// The Moderator's decision after verifying a presentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdatePolicy {
    /// Replace the credential, returning this many credits (bounded by `spend + max_top_up`).
    Refund(u64),
    /// Accept the presentation and end its credential chain (`NoUpdate`).
    Consume,
}

/// Outcome of `Moderator::issue`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssuanceOutcome {
    Issued(CredentialResponse),
    Recovered(CredentialResponse),
}

impl IssuanceOutcome {
    pub fn response(&self) -> &CredentialResponse {
        match self {
            Self::Issued(response) | Self::Recovered(response) => response,
        }
    }

    pub fn into_response(self) -> CredentialResponse {
        match self {
            Self::Issued(response) | Self::Recovered(response) => response,
        }
    }
}

/// Outcome of `Moderator::process` or `Moderator::hold`.
///
/// Only `Accepted` authorizes an application-operation attempt. `None` means
/// the presentation is held for delayed `/finalize`; `Some` carries the
/// settled update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PresentationOutcome {
    Accepted(Option<CredentialUpdate>),
    Recovered(Option<CredentialUpdate>),
}

impl PresentationOutcome {
    pub fn update(&self) -> Option<&CredentialUpdate> {
        match self {
            Self::Accepted(update) | Self::Recovered(update) => update.as_ref(),
        }
    }
}

/// A verified issuance. Release the response only after atomically inserting
/// `record` under `replay_id`, when present.
#[must_use]
pub struct Issuance {
    replay: Option<(EndorsementNullifier, Vec<u8>, IssuanceRecord)>,
    response: CredentialResponse,
}

impl Issuance {
    /// No identifier when endorsements are not required; the host limits issuance.
    pub fn replay_id(&self) -> Option<EndorsementNullifier> {
        self.replay.as_ref().map(|(id, _, _)| *id)
    }

    /// The issuance epoch of the redeemed endorsement, which scopes `replay_id`.
    pub fn epoch(&self) -> Option<&[u8]> {
        self.replay.as_ref().map(|(_, epoch, _)| epoch.as_slice())
    }

    pub fn record(&self) -> Option<&IssuanceRecord> {
        self.replay.as_ref().map(|(_, _, record)| record)
    }

    pub fn response(&self) -> &CredentialResponse {
        &self.response
    }

    pub fn into_response(self) -> CredentialResponse {
        self.response
    }
}

/// A verified presentation ready to commit to a `Store`.
#[must_use]
pub struct Acceptance {
    nullifier: CredentialNullifier,
    record: PresentationRecord,
}

impl Acceptance {
    pub fn nullifier(&self) -> CredentialNullifier {
        self.nullifier
    }

    pub fn record(&self) -> &PresentationRecord {
        &self.record
    }
}

/// A publicly verified spend handle that can be consumed, held for delayed
/// settlement, or refunded by the Moderator holding the UOV secret key.
#[must_use]
pub struct VerifiedPresentation {
    config: Arc<ModeratorConfig>,
    verified: vole_mole::act::VerifiedSpend,
    nullifier: CredentialNullifier,
    spend: u64,
    max_top_up: u64,
    presentation_digest: [u8; 32],
    expires_at: u64,
}

impl fmt::Debug for VerifiedPresentation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPresentation")
            .field("spend", &self.spend)
            .field("max_top_up", &self.max_top_up)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl VerifiedPresentation {
    pub fn nullifier(&self) -> CredentialNullifier {
        self.nullifier
    }

    pub fn spend(&self) -> u64 {
        self.spend
    }

    pub fn max_top_up(&self) -> u64 {
        self.max_top_up
    }

    pub fn presentation_digest(&self) -> [u8; 32] {
        self.presentation_digest
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn recovery_handle(&self) -> RecoveryHandle {
        RecoveryHandle::new(self.config.key_id, self.nullifier, self.presentation_digest)
    }

    /// Consumes the presentation without issuing a refund (needs no `SecretKey`).
    pub fn consume(self) -> Acceptance {
        Acceptance {
            nullifier: self.nullifier,
            record: PresentationRecord {
                digest: self.presentation_digest,
                expires_at: self.expires_at,
                settlement: Settlement::Update(CredentialUpdate { response: None }),
            },
        }
    }

    /// Packs this verified presentation into a `Held` record for delayed `/finalize`.
    pub fn into_held(self) -> Acceptance {
        let held = self.to_trusted_bytes();
        Acceptance {
            nullifier: self.nullifier,
            record: PresentationRecord {
                digest: self.presentation_digest,
                expires_at: self.expires_at,
                settlement: Settlement::Held(held),
            },
        }
    }

    /// Serializes trusted Moderator state for storage in `Settlement::Held`.
    pub fn to_trusted_bytes(&self) -> Zeroizing<Vec<u8>> {
        let verified = self.verified.to_bytes();
        let capacity =
            vole_mole::act::VERIFIED_SPEND_BYTES + vole_mole::act::NF_BYTES + 8 + 8 + 32 + 8;
        let mut payload = Zeroizing::new(Vec::with_capacity(capacity));
        payload.extend_from_slice(&verified);
        payload.extend_from_slice(&self.nullifier);
        payload.extend_from_slice(&self.spend.to_be_bytes());
        payload.extend_from_slice(&self.max_top_up.to_be_bytes());
        payload.extend_from_slice(&self.presentation_digest);
        payload.extend_from_slice(&self.expires_at.to_be_bytes());
        secret_envelope(6, self.config.fingerprint(), &payload)
    }

    /// Restores trusted Moderator state previously produced by `to_trusted_bytes`.
    pub fn from_trusted_bytes(
        bytes: &[u8],
        configuration: &ModeratorConfig,
    ) -> Result<Self, Error> {
        let mut reader = Reader::trusted(read_secret(bytes, 6, configuration.fingerprint())?);
        let verified = vole_mole::act::VerifiedSpend::from_trusted_bytes(
            reader.take(vole_mole::act::VERIFIED_SPEND_BYTES)?,
        )
        .ok_or(Error::Malformed)?;
        let nullifier: CredentialNullifier = reader.array()?;
        let spend = u64::from_be_bytes(reader.array()?);
        let max_top_up = u64::from_be_bytes(reader.array()?);
        let presentation_digest: [u8; 32] = reader.array()?;
        let expires_at = u64::from_be_bytes(reader.array()?);
        reader.finish()?;
        Ok(Self {
            config: Arc::new(configuration.clone()),
            verified,
            nullifier,
            spend,
            max_top_up,
            presentation_digest,
            expires_at,
        })
    }
}

impl ModeratorConfig {
    /// Parses the unverified `(nullifier, spend)` from a presentation for this key.
    pub fn parse_presentation(
        &self,
        presentation: &CredentialPresentation,
    ) -> Result<(CredentialNullifier, u64), Error> {
        let mut reader = Reader::new(&presentation.body)?;
        if reader.array::<32>()? != self.key_id {
            return Err(Error::Mismatch);
        }
        vole_mole::act::parse_unverified_spend_request(reader.rest()).ok_or(Error::Malformed)
    }

    /// Publicly verifies a presentation against an already-authenticated
    /// `spend_context` (no `SecretKey` or `challenge_key` required).
    pub fn verify_presentation(
        &self,
        presentation: &CredentialPresentation,
        spend: u64,
        max_top_up: u64,
        authenticated_spend_context: &[u8],
        now: u64,
    ) -> Result<VerifiedPresentation, Error> {
        spend.checked_add(max_top_up).ok_or(Error::Amount)?;
        let (_, parsed_spend) = self.parse_presentation(presentation)?;
        if parsed_spend != spend {
            return Err(Error::Mismatch);
        }
        let challenge = CredentialChallenge::new(
            spend,
            max_top_up,
            self.context.clone(),
            authenticated_spend_context.to_vec(),
        )?;
        let spend_bytes = &presentation.body[32..];
        let (nullifier, verified_spend, verified) = vole_mole::act::verify_spend(
            &self.key,
            spend_bytes,
            &self.act_context(),
            &challenge.digest(),
        )
        .ok_or_else(|| Error::Credential("invalid spend proof".into()))?;
        debug_assert_eq!(verified_spend, spend);
        let expires_at = now
            .checked_add(self.retention)
            .ok_or(Error::Configuration("retention overflow"))?;
        Ok(VerifiedPresentation {
            config: Arc::new(self.clone()),
            verified,
            nullifier,
            spend,
            max_top_up,
            presentation_digest: digest(&presentation.body),
            expires_at,
        })
    }
}

/// Stateless HMAC `spend_context` verifier that does not hold the UOV `SecretKey`.
#[derive(Clone)]
pub struct Verifier {
    config: Arc<ModeratorConfig>,
    challenge_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Verifier {
    pub fn from_secret(challenge_key: &[u8; 32], configuration: ModeratorConfig) -> Self {
        Self {
            config: Arc::new(configuration),
            challenge_key: Zeroizing::new(*challenge_key),
        }
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.challenge_key.clone()
    }

    pub fn configuration(&self) -> &ModeratorConfig {
        &self.config
    }

    pub fn parse(
        &self,
        presentation: &CredentialPresentation,
    ) -> Result<(CredentialNullifier, u64), Error> {
        self.config.parse_presentation(presentation)
    }

    /// Builds a challenge for `binding`. Empty `binding` yields an empty
    /// `spend_context`; non-empty `binding` produces a window-scoped HMAC.
    pub fn challenge(
        &self,
        spend: u64,
        max_top_up: u64,
        binding: &[u8],
        now: u64,
    ) -> Result<CredentialChallenge, Error> {
        spend.checked_add(max_top_up).ok_or(Error::Amount)?;
        let spend_context =
            self.spend_context_for(spend, max_top_up, binding, now / CHALLENGE_WINDOW_SECONDS);
        CredentialChallenge::new(
            spend,
            max_top_up,
            self.config.context.clone(),
            spend_context,
        )
    }

    /// Verifies a presentation against the recomputed challenge for `binding`,
    /// trying the current window and (for non-empty bindings) the previous window.
    pub fn verify(
        &self,
        presentation: &CredentialPresentation,
        spend: u64,
        max_top_up: u64,
        binding: &[u8],
        now: u64,
    ) -> Result<VerifiedPresentation, Error> {
        spend.checked_add(max_top_up).ok_or(Error::Amount)?;
        let (_, parsed_spend) = self.parse(presentation)?;
        if parsed_spend != spend {
            return Err(Error::Mismatch);
        }
        let window = now / CHALLENGE_WINDOW_SECONDS;
        let spend_context = self.spend_context_for(spend, max_top_up, binding, window);
        match self
            .config
            .verify_presentation(presentation, spend, max_top_up, &spend_context, now)
        {
            Err(Error::Credential(_)) if !binding.is_empty() && window > 0 => {
                let prev = self.spend_context_for(spend, max_top_up, binding, window - 1);
                self.config
                    .verify_presentation(presentation, spend, max_top_up, &prev, now)
            }
            result => result,
        }
    }

    fn spend_context_for(
        &self,
        spend: u64,
        max_top_up: u64,
        binding: &[u8],
        window: u64,
    ) -> Vec<u8> {
        if binding.is_empty() {
            return Vec::new();
        }
        mac(
            &*self.challenge_key,
            &[
                b"present v2",
                &window.to_be_bytes(),
                &spend.to_be_bytes(),
                &max_top_up.to_be_bytes(),
                &digest(binding),
            ],
        )
        .to_vec()
    }
}

/// One Moderator key and credential context. Holds no mutable state: replay
/// records live in a `Store`, and challenges are authenticated, not stored.
pub struct Moderator {
    seed: Zeroizing<[u8; vole_mole::act::SECRET_KEY_BYTES]>,
    key: vole_mole::act::SecretKey,
    verifier: Verifier,
    /// Also accepted for redemption during an Anchor epoch rotation.
    previous: Option<AnchorSet>,
    /// Cached digest of `config` + `previous` for `redemption_challenge`.
    policy_digest: [u8; 32],
}

impl fmt::Debug for Moderator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Moderator")
            .field("config", self.verifier.configuration())
            .finish_non_exhaustive()
    }
}

impl Moderator {
    pub fn generate(
        endpoint: &str,
        context: Vec<u8>,
        endorsements: EndorsementPolicy,
        result_retention_seconds: u64,
    ) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; vole_mole::act::SECRET_KEY_BYTES]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
        Self::from_secret(
            &seed,
            endpoint,
            context,
            endorsements,
            result_retention_seconds,
        )
    }

    /// Derives the public configuration from a host-held key seed.
    pub fn from_secret(
        seed: &[u8; vole_mole::act::SECRET_KEY_BYTES],
        endpoint: &str,
        context: Vec<u8>,
        endorsements: EndorsementPolicy,
        result_retention_seconds: u64,
    ) -> Result<Self, Error> {
        let key = vole_mole::act::SecretKey::new(seed);
        let config = ModeratorConfig::new(
            endpoint,
            key.public_key().as_bytes(),
            context,
            endorsements,
            result_retention_seconds,
        )?;
        Self::new(seed, config)
    }

    pub fn new(
        seed: &[u8; vole_mole::act::SECRET_KEY_BYTES],
        configuration: ModeratorConfig,
    ) -> Result<Self, Error> {
        let key = vole_mole::act::SecretKey::new(seed);
        if key.public_key() != configuration.key.as_ref() {
            return Err(Error::Mismatch);
        }
        let challenge_key = Zeroizing::new(mac(seed, &[b"guac challenge key v2"]));
        let policy_digest = compute_policy_digest(&configuration, None);
        let verifier = Verifier::from_secret(&challenge_key, configuration);
        Ok(Self {
            seed: Zeroizing::new(*seed),
            key,
            verifier,
            previous: None,
            policy_digest,
        })
    }

    /// Also redeems endorsements from `set`, the previous issuance epoch's
    /// Anchors, so endorsements issued just before a rotation stay usable.
    pub fn accept_previous(mut self, set: AnchorSet) -> Result<Self, Error> {
        match &self.verifier.config.endorsements {
            EndorsementPolicy::Required(current) if current.epoch != set.epoch => {
                self.previous = Some(set);
                self.policy_digest =
                    compute_policy_digest(self.verifier.configuration(), self.previous.as_ref());
                Ok(self)
            }
            _ => Err(Error::Configuration(
                "previous Anchor set needs a required set with another epoch",
            )),
        }
    }

    /// Builds a fresh window-scoped `RedemptionChallenge` for 2-RTT `/issue`.
    pub fn redemption_challenge(&self, now: u64) -> RedemptionChallenge {
        self.redemption_challenge_for(now / CHALLENGE_WINDOW_SECONDS)
    }

    fn redemption_challenge_for(&self, window: u64) -> RedemptionChallenge {
        let config = self.configuration();
        let endorsement_type = config.endorsements.protocol_type();
        let redemption_context = mac(
            &*self.verifier.challenge_key,
            &[
                b"redeem v3",
                config.origin.as_bytes(),
                &endorsement_type.to_be_bytes(),
                &self.policy_digest,
                &window.to_be_bytes(),
            ],
        );
        RedemptionChallenge {
            endorsement_type,
            redemption_context,
        }
    }

    pub fn configuration(&self) -> &ModeratorConfig {
        self.verifier.configuration()
    }

    pub fn verifier(&self) -> Verifier {
        self.verifier.clone()
    }

    /// Secret key seed export for host-managed secure storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; vole_mole::act::SECRET_KEY_BYTES]> {
        self.seed.clone()
    }

    /// Verifies the endorsement redemption (if required) and ACT issuance
    /// request, then signs the initial balance. Nothing is recorded: see `Issuance`.
    pub fn prepare_issuance(
        &self,
        request: &CredentialRequest,
        initial_balance: u64,
        now: u64,
    ) -> Result<Issuance, Error> {
        let config = self.configuration();
        if request.endorsement_type != config.endorsements.protocol_type() {
            return Err(Error::Mismatch);
        }
        let mut issuance_reader = Reader::new(&request.issuance)?;
        if issuance_reader.take(1)?[0] != config.key_id[31]
            || issuance_reader.vector()? != config.context
        {
            return Err(Error::Mismatch);
        }
        let act_req = issuance_reader.rest();
        if act_req.len() != vole_mole::act::ISSUE_REQUEST_BYTES {
            return Err(Error::Malformed);
        }

        let redeemed = match &config.endorsements {
            EndorsementPolicy::NotRequired => {
                if !request.redemption.is_empty() {
                    return Err(Error::Malformed);
                }
                None
            }
            EndorsementPolicy::Required(current) => {
                let (set, redeem_bytes) = self.select_anchor_set(current, &request.redemption)?;
                let ihat_anchors = set.ihat_anchors();
                let redeem_cfg = vole_mole::ihat::RedeemConfig::new(
                    &ihat_anchors,
                    set.ihat_context(),
                    config.redemption_context(),
                    set.presentation_limit().get(),
                )
                .ok_or(Error::Configuration("invalid presentation limit"))?;
                vole_mole::ihat::parse_unverified_redeem_request(&redeem_cfg, redeem_bytes)
                    .ok_or(Error::Malformed)?;
                let window = now / CHALLENGE_WINDOW_SECONDS;
                let verify_for = |w: u64| {
                    let challenge = self.redemption_challenge_for(w);
                    vole_mole::ihat::finalize_redeem(
                        &redeem_cfg,
                        redeem_bytes,
                        &request.challenge_digest(&challenge),
                    )
                    .ok_or_else(|| Error::Endorsement("invalid endorsement presentation".into()))
                };
                let nf = match verify_for(window) {
                    Err(Error::Endorsement(_)) if window > 0 => verify_for(window - 1)?,
                    result => result?,
                };
                Some((nf, set.epoch.clone()))
            }
        };

        let response_bytes = vole_mole::act::issue_response(
            &self.key,
            act_req,
            &config.act_context(),
            initial_balance,
        )?;
        let response = CredentialResponse {
            body: response_bytes.to_vec(),
        };
        let replay = match redeemed {
            Some((nf, epoch)) => {
                let expires_at = now
                    .checked_add(config.retention)
                    .ok_or(Error::Configuration("retention overflow"))?;
                let record = IssuanceRecord {
                    digest: digest(&request.to_bytes()),
                    expires_at,
                    response: response.clone(),
                };
                Some((nf, epoch, record))
            }
            None => None,
        };
        Ok(Issuance { replay, response })
    }

    /// Idempotent issuance: checks the store for an existing redemption before
    /// running VOLEitH verification, and records new redemptions atomically.
    pub fn issue(
        &self,
        store: &impl Store,
        request: &CredentialRequest,
        initial_balance: u64,
        now: u64,
    ) -> Result<IssuanceOutcome, Error> {
        let config = self.configuration();
        if let EndorsementPolicy::Required(current) = &config.endorsements {
            if request.endorsement_type != config.endorsements.protocol_type() {
                return Err(Error::Mismatch);
            }
            let (set, redeem_bytes) = self.select_anchor_set(current, &request.redemption)?;
            let ihat_anchors = set.ihat_anchors();
            let redeem_cfg = vole_mole::ihat::RedeemConfig::new(
                &ihat_anchors,
                set.ihat_context(),
                config.redemption_context(),
                set.presentation_limit().get(),
            )
            .ok_or(Error::Configuration("invalid presentation limit"))?;
            let nf = vole_mole::ihat::parse_unverified_redeem_request(&redeem_cfg, redeem_bytes)
                .ok_or(Error::Malformed)?;
            if let Some(existing) = store.redemption(&nf)? {
                return match existing {
                    Redeemed::Retained(record) => {
                        Ok(IssuanceOutcome::Recovered(record.recover(request, now)?))
                    }
                    Redeemed::Expired => Err(Error::Replay),
                };
            }
        }

        let issuance = self.prepare_issuance(request, initial_balance, now)?;
        if let Some((nf, _, record)) = &issuance.replay
            && let Some(existing) = store.insert_redemption(*nf, record)?
        {
            return match existing {
                Redeemed::Retained(record) => {
                    Ok(IssuanceOutcome::Recovered(record.recover(request, now)?))
                }
                Redeemed::Expired => Err(Error::Replay),
            };
        }
        Ok(IssuanceOutcome::Issued(issuance.into_response()))
    }

    fn select_anchor_set<'a>(
        &'a self,
        current: &'a AnchorSet,
        redemption: &'a [u8],
    ) -> Result<(&'a AnchorSet, &'a [u8]), Error> {
        let mut reader = Reader::new(redemption)?;
        let epoch = reader.vector()?;
        let redeem_bytes = reader.rest();
        if epoch == current.epoch.as_slice() {
            return Ok((current, redeem_bytes));
        }
        if let Some(previous) = &self.previous
            && epoch == previous.epoch.as_slice()
        {
            return Ok((previous, redeem_bytes));
        }
        Err(Error::Mismatch)
    }

    pub fn challenge(
        &self,
        spend: u64,
        max_top_up: u64,
        binding: &[u8],
        now: u64,
    ) -> Result<CredentialChallenge, Error> {
        self.verifier.challenge(spend, max_top_up, binding, now)
    }

    pub fn verify(
        &self,
        presentation: &CredentialPresentation,
        spend: u64,
        max_top_up: u64,
        binding: &[u8],
        now: u64,
    ) -> Result<VerifiedPresentation, Error> {
        self.verifier
            .verify(presentation, spend, max_top_up, binding, now)
    }

    /// Signs a refund replacement token for a previously verified presentation.
    pub fn refund(&self, verified: VerifiedPresentation, refund: u64) -> Result<Acceptance, Error> {
        if refund > verified.spend.saturating_add(verified.max_top_up) {
            return Err(Error::Amount);
        }
        let response = vole_mole::act::issue_refund(&self.key, verified.verified, refund)
            .map_err(|(_, err)| Error::from(err))?;
        Ok(Acceptance {
            nullifier: verified.nullifier,
            record: PresentationRecord {
                digest: verified.presentation_digest,
                expires_at: verified.expires_at,
                settlement: Settlement::Update(CredentialUpdate {
                    response: Some(response.to_vec()),
                }),
            },
        })
    }

    pub fn settle(
        &self,
        verified: VerifiedPresentation,
        policy: UpdatePolicy,
    ) -> Result<Acceptance, Error> {
        match policy {
            UpdatePolicy::Consume => Ok(verified.consume()),
            UpdatePolicy::Refund(amount) => self.refund(verified, amount),
        }
    }

    /// Immediate 1-call presentation settlement.
    #[allow(clippy::too_many_arguments)]
    pub fn process(
        &self,
        store: &impl Store,
        presentation: &CredentialPresentation,
        spend: u64,
        max_top_up: u64,
        binding: &[u8],
        policy: UpdatePolicy,
        now: u64,
    ) -> Result<PresentationOutcome, Error> {
        let (nullifier, _) = self.verifier.parse(presentation)?;
        let existing = match store.presentation(&nullifier)? {
            Some(existing) => existing,
            None => {
                let verified = self.verify(presentation, spend, max_top_up, binding, now)?;
                let acceptance = self.settle(verified, policy)?;
                match store.insert_presentation(acceptance.nullifier, &acceptance.record)? {
                    None => {
                        return Ok(PresentationOutcome::Accepted(
                            acceptance.record.update().cloned(),
                        ));
                    }
                    Some(existing) => existing,
                }
            }
        };
        match existing {
            Spent::Retained(record) => Ok(PresentationOutcome::Recovered(
                record.recover(presentation, now)?,
            )),
            Spent::Expired => Err(Error::Replay),
        }
    }

    /// Delayed 2-stage `/present`: verifies and records the presentation as
    /// `Held` until `finalize_held` settles it.
    pub fn hold(
        &self,
        store: &impl Store,
        presentation: &CredentialPresentation,
        spend: u64,
        max_top_up: u64,
        binding: &[u8],
        now: u64,
    ) -> Result<PresentationOutcome, Error> {
        let (nullifier, _) = self.verifier.parse(presentation)?;
        let existing = match store.presentation(&nullifier)? {
            Some(existing) => existing,
            None => {
                let verified = self.verify(presentation, spend, max_top_up, binding, now)?;
                let acceptance = verified.into_held();
                match store.insert_presentation(acceptance.nullifier, &acceptance.record)? {
                    None => return Ok(PresentationOutcome::Accepted(None)),
                    Some(existing) => existing,
                }
            }
        };
        match existing {
            Spent::Retained(record) => Ok(PresentationOutcome::Recovered(
                record.recover(presentation, now)?,
            )),
            Spent::Expired => Err(Error::Replay),
        }
    }

    /// Delayed `/finalize`: settles a previously held presentation atomically.
    /// Idempotent on retry once settled.
    pub fn finalize_held(
        &self,
        store: &impl Store,
        handle: &RecoveryHandle,
        policy: UpdatePolicy,
        now: u64,
    ) -> Result<CredentialUpdate, Error> {
        let config = self.configuration();
        if handle.key_id != config.key_id {
            return Err(Error::Mismatch);
        }
        let Some(Spent::Retained(record)) = store.presentation(&handle.nullifier)? else {
            return Err(Error::Replay);
        };
        if record.expires_at <= now || record.digest != handle.digest {
            return Err(Error::Replay);
        }
        let bytes = match record.settlement {
            Settlement::Update(update) => return Ok(update),
            Settlement::Held(bytes) => bytes,
        };
        let verified = VerifiedPresentation::from_trusted_bytes(&bytes, config)?;
        let acceptance = self.settle(verified, policy)?;
        let update = acceptance
            .record
            .update()
            .cloned()
            .expect("settle always produces an Update");
        match store.settle_presentation(&handle.nullifier, &update)? {
            None => Ok(update),
            Some(Spent::Retained(won)) => won.recover_handle(handle, now)?.ok_or(Error::Replay),
            Some(Spent::Expired) => Err(Error::Replay),
        }
    }

    /// Lookup-only recovery: returns `Ok(Some(update))` if settled, `Ok(None)`
    /// if still `Held` and unexpired, `Err(Error::Mismatch)` for another key,
    /// and `Err(Error::Replay)` if unknown, mismatched, or expired.
    pub fn recover(
        &self,
        store: &impl Store,
        handle: &RecoveryHandle,
        now: u64,
    ) -> Result<Option<CredentialUpdate>, Error> {
        if handle.key_id != self.configuration().key_id {
            return Err(Error::Mismatch);
        }
        match store.presentation(&handle.nullifier)? {
            Some(Spent::Retained(record)) => record.recover_handle(handle, now),
            _ => Err(Error::Replay),
        }
    }
}

fn compute_policy_digest(config: &ModeratorConfig, previous: Option<&AnchorSet>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut header = Vec::new();
    put_vector(&mut header, &config.context);
    header.extend_from_slice(&config.endorsements.protocol_type().to_be_bytes());
    hasher.update(&header);
    if let EndorsementPolicy::Required(current) = &config.endorsements {
        for set in std::iter::once(current).chain(previous) {
            let mut set_hdr = Vec::new();
            put_vector(&mut set_hdr, &set.epoch);
            set_hdr.extend_from_slice(&set.presentation_limit.get().to_be_bytes());
            set_hdr.extend_from_slice(&(set.keys.len() as u32).to_be_bytes());
            hasher.update(&set_hdr);
            for key in set.keys.iter() {
                hasher.update(digest(key.as_bytes()));
            }
        }
    }
    hasher.finalize().into()
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        unreachable!("HMAC accepts any key length")
    };
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use super::*;
    use crate::{
        Anchor, AnchorSet, Credential, CredentialOutcome, Endorsement, PendingEndorsement,
        PendingIssuance, PendingPresentation,
        protocol::{CredentialRequest, RecoveryHandle},
        storage::{IssuanceRecord, MemoryStore, PresentationRecord},
    };

    fn test_anchor(seed_byte: u8, epoch: &[u8]) -> Anchor {
        Anchor::from_secret(
            &[seed_byte; vole_mole::ihat::SECRET_KEY_BYTES],
            epoch.to_vec(),
        )
        .unwrap()
    }

    fn test_moderator(seed_byte: u8, endpoint: &str, policy: EndorsementPolicy) -> Moderator {
        Moderator::from_secret(
            &[seed_byte; vole_mole::act::SECRET_KEY_BYTES],
            endpoint,
            b"ctx-1".to_vec(),
            policy,
            60,
        )
        .unwrap()
    }

    #[test]
    fn endorsement_multishow_cross_moderator_and_idempotent_retry() {
        let a1 = test_anchor(1, b"2026-04");
        let a2 = test_anchor(2, b"2026-04");
        let limit = NonZeroU16::new(2).unwrap();
        let set = AnchorSet::new(
            &[a1.configuration().clone(), a2.configuration().clone()],
            limit,
        )
        .unwrap();

        let mod_a = test_moderator(
            10,
            "https://mod-a.example/mole",
            EndorsementPolicy::Required(set.clone()),
        );
        let mod_b = test_moderator(
            11,
            "https://mod-b.example/mole",
            EndorsementPolicy::Required(set),
        );
        let store_a = MemoryStore::default();
        let store_b = MemoryStore::default();

        // 1-RTT endorsement issuance + PendingEndorsement storage roundtrip.
        let (ereq, pending_e) = a1.configuration().request_endorsement().unwrap();
        let pending_e = PendingEndorsement::from_storage_bytes(
            &pending_e.to_storage_bytes(),
            a1.configuration(),
        )
        .unwrap();
        let eresp = a1.issue(&ereq).unwrap();
        let mut endorsement = pending_e.finalize(&eresp).unwrap();
        assert_eq!(
            endorsement.remaining_presentations(mod_a.configuration()),
            2
        );

        // Show 0 at Moderator A + idempotent issuance retry.
        let ch_a = mod_a.redemption_challenge(1000);
        assert_eq!(
            RedemptionChallenge::from_bytes(&ch_a.to_bytes()).unwrap(),
            ch_a
        );
        let (creq0, pending_c0) = endorsement.present(mod_a.configuration(), &ch_a).unwrap();
        assert!(pending_c0.binds(&creq0));
        let wire = CredentialRequest::from_bytes(&creq0.to_bytes()).unwrap();
        assert_eq!(wire, creq0);

        let out0 = mod_a.issue(&store_a, &wire, 100, 1000).unwrap();
        assert!(matches!(out0, IssuanceOutcome::Issued(_)));
        let retry0 = mod_a.issue(&store_a, &wire, 100, 1010).unwrap();
        assert_eq!(retry0, IssuanceOutcome::Recovered(out0.response().clone()));

        let pending_c0 = PendingIssuance::from_storage_bytes(
            &pending_c0.to_storage_bytes(),
            mod_a.configuration(),
        )
        .unwrap();
        let cred0 = pending_c0.finalize(retry0.response()).unwrap();
        assert_eq!(cred0.balance(), 100);
        assert_eq!(
            endorsement.remaining_presentations(mod_a.configuration()),
            1
        );

        // Endorsement storage roundtrip preserves show counter.
        let mut endorsement =
            Endorsement::from_storage_bytes(&endorsement.to_storage_bytes(), a1.configuration())
                .unwrap();
        assert_eq!(
            endorsement.remaining_presentations(mod_a.configuration()),
            1
        );

        // Show 1 at Moderator A succeeds in the next window (window - 1 retry);
        // show 2 is rejected locally with Replay.
        let (creq1, pending_c1) = endorsement.present(mod_a.configuration(), &ch_a).unwrap();
        // Two windows later is rejected as stale (Endorsement error).
        assert!(matches!(
            mod_a.prepare_issuance(&creq1, 50, 1000 + 2 * CHALLENGE_WINDOW_SECONDS),
            Err(Error::Endorsement(_))
        ));
        let out1 = mod_a
            .issue(&store_a, &creq1, 50, 1000 + CHALLENGE_WINDOW_SECONDS)
            .unwrap();
        assert!(matches!(out1, IssuanceOutcome::Issued(_)));
        let _cred1 = pending_c1.finalize(out1.response()).unwrap();
        assert_eq!(
            endorsement.remaining_presentations(mod_a.configuration()),
            0
        );
        assert!(matches!(
            endorsement.present(mod_a.configuration(), &ch_a),
            Err(Error::Replay)
        ));

        // Same endorsement works at Moderator B (late-binding) with unlinkable nullifier.
        assert_eq!(
            endorsement.remaining_presentations(mod_b.configuration()),
            2
        );
        let ch_b = mod_b.redemption_challenge(1000);
        let (creq_b, pending_b) = endorsement.present(mod_b.configuration(), &ch_b).unwrap();
        let issuance_b = mod_b.prepare_issuance(&creq_b, 25, 1000).unwrap();
        let nf_b = issuance_b.replay_id().unwrap();
        let rec_b = issuance_b.record().unwrap();
        assert_eq!(
            IssuanceRecord::from_bytes(&rec_b.to_bytes()).unwrap(),
            *rec_b
        );
        // Nullifier at Moderator B is not in Moderator A's store.
        assert!(store_a.redemption(&nf_b).unwrap().is_none());
        let out_b = mod_b.issue(&store_b, &creq_b, 25, 1000).unwrap();
        let cred_b = pending_b.finalize(out_b.response()).unwrap();
        assert_eq!(cred_b.balance(), 25);
    }

    #[test]
    fn two_stage_public_verification_immediate_and_delayed_settlement() {
        let moderator = test_moderator(20, "https://mod.example/", EndorsementPolicy::NotRequired);
        let verifier = moderator.verifier();
        let store = MemoryStore::default();

        // Issue credential with 100 credits.
        let rch = moderator.redemption_challenge(100);
        let (req, pending) = moderator.configuration().request_credential(&rch).unwrap();
        let resp = moderator.issue(&store, &req, 100, 100).unwrap();
        let cred = pending.finalize(resp.response()).unwrap();

        // Delayed 2-stage flow: Verifier builds challenge, Moderator holds, recovers None,
        // finalizes with refund, recovers Some(update), client finalizes.
        let ch = verifier.challenge(30, 10, b"POST /item", 100).unwrap();
        let pending = cred.present(&ch).unwrap();
        let handle = RecoveryHandle::from_bytes(&pending.recovery_handle().to_bytes()).unwrap();

        // Public verification works with Verifier (no UOV SecretKey).
        let verified = verifier
            .verify(pending.presentation(), 30, 10, b"POST /item", 105)
            .unwrap();
        let roundtrip = VerifiedPresentation::from_trusted_bytes(
            &verified.to_trusted_bytes(),
            moderator.configuration(),
        )
        .unwrap();
        assert_eq!(roundtrip.nullifier(), verified.nullifier());
        assert_eq!(roundtrip.spend(), 30);
        assert_eq!(roundtrip.max_top_up(), 10);

        // Hold in store.
        let held = moderator
            .hold(&store, pending.presentation(), 30, 10, b"POST /item", 105)
            .unwrap();
        assert_eq!(held, PresentationOutcome::Accepted(None));
        assert_eq!(moderator.recover(&store, &handle, 110).unwrap(), None);

        // Retry hold returns Recovered(None).
        let retry_held = moderator
            .hold(&store, pending.presentation(), 30, 10, b"POST /item", 110)
            .unwrap();
        assert_eq!(retry_held, PresentationOutcome::Recovered(None));

        // Finalize held presentation with refund 35 (<= spend 30 + max_top_up 10).
        let update = moderator
            .finalize_held(&store, &handle, UpdatePolicy::Refund(35), 115)
            .unwrap();
        assert!(!update.is_consumed());
        // Idempotent retry of finalize_held returns same update.
        let update2 = moderator
            .finalize_held(&store, &handle, UpdatePolicy::Consume, 120)
            .unwrap();
        assert_eq!(update2, update);
        assert_eq!(
            moderator.recover(&store, &handle, 120).unwrap(),
            Some(update.clone())
        );

        // PendingPresentation storage roundtrip + finalize.
        let pending = PendingPresentation::from_storage_bytes(
            &pending.to_storage_bytes(),
            moderator.configuration(),
        )
        .unwrap();
        let CredentialOutcome::Replaced(cred) = pending.finalize(&update).unwrap() else {
            panic!("expected replacement");
        };
        assert_eq!(cred.balance(), 105);

        // Immediate settlement with Consume.
        let cred =
            Credential::from_storage_bytes(&cred.to_storage_bytes(), moderator.configuration())
                .unwrap();
        let ch2 = moderator.challenge(25, 0, b"", 200).unwrap();
        let pending2 = cred.present(&ch2).unwrap();
        let res = moderator
            .process(
                &store,
                pending2.presentation(),
                25,
                0,
                b"",
                UpdatePolicy::Consume,
                200,
            )
            .unwrap();
        assert!(matches!(res, PresentationOutcome::Accepted(Some(ref u)) if u.is_consumed()));
        let rec = match store
            .presentation(&pending2.recovery_handle().nullifier())
            .unwrap()
        {
            Some(Spent::Retained(r)) => r,
            _ => panic!("expected retained record"),
        };
        assert_eq!(
            PresentationRecord::from_bytes(&rec.to_bytes()).unwrap(),
            rec
        );
        assert!(matches!(
            pending2.finalize(res.update().unwrap()).unwrap(),
            CredentialOutcome::Consumed
        ));
    }

    #[test]
    fn headroom_and_max_top_up_enforced() {
        let moderator = test_moderator(30, "https://mod.example/", EndorsementPolicy::NotRequired);
        let store = MemoryStore::default();

        // Issue credential near u64::MAX.
        let rch = moderator.redemption_challenge(100);
        let (req, pending) = moderator.configuration().request_credential(&rch).unwrap();
        let resp = moderator.issue(&store, &req, u64::MAX - 5, 100).unwrap();
        let cred = pending.finalize(resp.response()).unwrap();

        // Client rejects max_top_up that would overflow balance headroom, returning credential.
        let ch_overflow = moderator.challenge(10, 10, b"", 100).unwrap();
        let err = cred.present(&ch_overflow).unwrap_err();
        assert!(matches!(err.error, Error::Amount));
        let cred = err.credential;

        // Client rejects spend exceeding balance, returning credential.
        let ch_too_big = moderator.challenge(u64::MAX, 0, b"", 100).unwrap();
        let err = cred.present(&ch_too_big).unwrap_err();
        assert!(matches!(err.error, Error::Amount));
        let cred = err.credential;

        // Valid spend with headroom of 5.
        let ch_ok = moderator.challenge(10, 5, b"", 100).unwrap();
        let pending = cred.present(&ch_ok).unwrap();

        // Moderator rejects refund > spend + max_top_up.
        let verified = moderator
            .verify(pending.presentation(), 10, 5, b"", 100)
            .unwrap();
        assert!(matches!(moderator.refund(verified, 16), Err(Error::Amount)));

        // Client also rejects a forged/excessive refund amount before touching state.
        let mut fake_resp = vec![0u8; vole_mole::act::SPEND_RESPONSE_BYTES];
        fake_resp[..8].copy_from_slice(&16u64.to_le_bytes());
        let bad_update = CredentialUpdate::from_bytes(&fake_resp).unwrap();
        let err = pending.finalize(&bad_update).unwrap_err();
        assert!(matches!(err.error, Error::Amount));
    }
}
