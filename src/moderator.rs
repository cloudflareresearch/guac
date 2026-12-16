use std::{fmt, sync::Arc};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    AnchorSet, EndorsementPolicy, Error, ModeratorConfig,
    client::{read_secret, secret_envelope},
    protocol::{
        CredentialChallenge, CredentialNullifier, CredentialPresentation, CredentialRequest,
        CredentialResponse, CredentialUpdate, EndorsementNullifier, Reader, RecoveryHandle,
        VOLE_IHAT, derive_issuance_challenge_digest, digest, parse_unverified_spend_request,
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
    replay: Option<(
        EndorsementNullifier,
        vole_mole::ihat::Context,
        IssuanceRecord,
    )>,
    response: CredentialResponse,
}

impl Issuance {
    /// No identifier when endorsements are not required; the host limits issuance.
    pub fn replay_id(&self) -> Option<EndorsementNullifier> {
        self.replay.as_ref().map(|(id, _, _)| *id)
    }

    /// The 16-octet issuance context of the redeemed endorsement, which scopes `replay_id`.
    pub fn issuance_context(&self) -> Option<&vole_mole::ihat::Context> {
        self.replay.as_ref().map(|(_, ctx, _)| ctx)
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
/// settlement, or refunded by the Moderator holding the UOV issuance key.
#[must_use]
pub struct VerifiedPresentation {
    config: Arc<ModeratorConfig>,
    pending: vole_mole::act::PendingRefund,
    spend_request: Vec<u8>,
    challenge_digest: [u8; 32],
    max_top_up: u64,
    presentation_digest: [u8; 32],
    expires_at: u64,
}

impl fmt::Debug for VerifiedPresentation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPresentation")
            .field("spend", &self.pending.spend_amount())
            .field("max_top_up", &self.max_top_up)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl VerifiedPresentation {
    pub fn nullifier(&self) -> CredentialNullifier {
        *self.pending.nullifier()
    }

    pub fn spend(&self) -> u64 {
        self.pending.spend_amount()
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
        RecoveryHandle::new(
            self.config.key_id,
            self.nullifier(),
            self.presentation_digest,
        )
    }

    /// Consumes the presentation without issuing a refund (needs no `IssueKey`).
    pub fn consume(self) -> Acceptance {
        Acceptance {
            nullifier: self.nullifier(),
            record: PresentationRecord {
                digest: self.presentation_digest,
                expires_at: self.expires_at,
                settlement: Settlement::Update(CredentialUpdate { response: None }),
            },
        }
    }

    /// Packs this verified presentation into a `Held` record for delayed `/finalize`.
    pub fn into_held(self) -> Acceptance {
        let nullifier = self.nullifier();
        let held = self.to_trusted_bytes();
        Acceptance {
            nullifier,
            record: PresentationRecord {
                digest: self.presentation_digest,
                expires_at: self.expires_at,
                settlement: Settlement::Held(held),
            },
        }
    }

    /// Serializes trusted Moderator state for storage in `Settlement::Held`.
    pub fn to_trusted_bytes(&self) -> Zeroizing<Vec<u8>> {
        let capacity = vole_mole::act::SPEND_REQUEST_BYTES + 32 + 8 + 32 + 8;
        let mut payload = Zeroizing::new(Vec::with_capacity(capacity));
        payload.extend_from_slice(&self.spend_request);
        payload.extend_from_slice(&self.challenge_digest);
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
        let spend_request = reader.take(vole_mole::act::SPEND_REQUEST_BYTES)?.to_vec();
        let challenge_digest: [u8; 32] = reader.array()?;
        let max_top_up = u64::from_be_bytes(reader.array()?);
        let presentation_digest: [u8; 32] = reader.array()?;
        let expires_at = u64::from_be_bytes(reader.array()?);
        reader.finish()?;
        let pending = vole_mole::act::verify_spend(
            &configuration.key,
            &spend_request,
            &configuration.act_context(),
            &challenge_digest,
        )?;
        Ok(Self {
            config: Arc::new(configuration.clone()),
            pending,
            spend_request,
            challenge_digest,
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
        parse_unverified_spend_request(reader.rest()).ok_or(Error::Malformed)
    }

    /// Publicly verifies a presentation against an already-authenticated
    /// `spend_context` (no `IssueKey` or `challenge_key` required).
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
        let challenge_digest = challenge.digest();
        let spend_bytes = &presentation.body[32..];
        let pending = vole_mole::act::verify_spend(
            &self.key,
            spend_bytes,
            &self.act_context(),
            &challenge_digest,
        )?;
        debug_assert_eq!(pending.spend_amount(), spend);
        let expires_at = now
            .checked_add(self.retention)
            .ok_or(Error::Configuration("retention overflow"))?;
        Ok(VerifiedPresentation {
            config: Arc::new(self.clone()),
            pending,
            spend_request: spend_bytes.to_vec(),
            challenge_digest,
            max_top_up,
            presentation_digest: digest(&presentation.body),
            expires_at,
        })
    }
}

/// Stateless HMAC `spend_context` verifier that does not hold the UOV `IssueKey`.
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
    seed: Zeroizing<[u8; vole_mole::act::ISSUE_KEY_BYTES]>,
    key: vole_mole::act::IssueKey,
    verifier: Verifier,
    /// Also accepted for redemption during an Anchor issuance-context rotation.
    previous: Option<AnchorSet>,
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
        initial_balance: u64,
        endorsements: EndorsementPolicy,
        result_retention_seconds: u64,
    ) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; vole_mole::act::ISSUE_KEY_BYTES]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Entropy)?;
        Self::from_secret(
            &seed,
            endpoint,
            context,
            initial_balance,
            endorsements,
            result_retention_seconds,
        )
    }

    /// Derives the public configuration from a host-held key seed.
    pub fn from_secret(
        seed: &[u8; vole_mole::act::ISSUE_KEY_BYTES],
        endpoint: &str,
        context: Vec<u8>,
        initial_balance: u64,
        endorsements: EndorsementPolicy,
        result_retention_seconds: u64,
    ) -> Result<Self, Error> {
        let key = vole_mole::act::IssueKey::new(seed);
        let config = ModeratorConfig::new(
            endpoint,
            key.verify_key().as_bytes(),
            context,
            initial_balance,
            endorsements,
            result_retention_seconds,
        )?;
        Ok(Self::from_key(seed, key, config))
    }

    pub fn new(
        seed: &[u8; vole_mole::act::ISSUE_KEY_BYTES],
        configuration: ModeratorConfig,
    ) -> Result<Self, Error> {
        let key = vole_mole::act::IssueKey::new(seed);
        if key.verify_key() != configuration.key.as_ref() {
            return Err(Error::Mismatch);
        }
        Ok(Self::from_key(seed, key, configuration))
    }

    fn from_key(
        seed: &[u8; vole_mole::act::ISSUE_KEY_BYTES],
        key: vole_mole::act::IssueKey,
        configuration: ModeratorConfig,
    ) -> Self {
        let challenge_key = Zeroizing::new(mac(seed, &[b"guac challenge key v2"]));
        let verifier = Verifier::from_secret(&challenge_key, configuration);
        Self {
            seed: Zeroizing::new(*seed),
            key,
            verifier,
            previous: None,
        }
    }

    /// Also redeems endorsements from `set`, the previous issuance context's
    /// Anchors, so endorsements issued just before a rotation stay usable.
    pub fn accept_previous(mut self, set: AnchorSet) -> Result<Self, Error> {
        match &self.verifier.config.endorsements {
            EndorsementPolicy::Required(current)
                if current.issuance_context != set.issuance_context =>
            {
                self.previous = Some(set);
                Ok(self)
            }
            _ => Err(Error::Configuration(
                "previous Anchor set needs a required set with another issuance context",
            )),
        }
    }

    pub fn configuration(&self) -> &ModeratorConfig {
        self.verifier.configuration()
    }

    pub fn verifier(&self) -> Verifier {
        self.verifier.clone()
    }

    /// Secret key seed export for host-managed secure storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; vole_mole::act::ISSUE_KEY_BYTES]> {
        self.seed.clone()
    }

    fn parse_ihat_token<'a>(
        token: &'a [u8],
        expected_challenge_digest: &[u8; 32],
    ) -> Result<&'a [u8], Error> {
        let mut reader = Reader::new(token)?;
        reader.protocol(&[VOLE_IHAT])?;
        let token_digest: [u8; 32] = reader.array()?;
        if token_digest != *expected_challenge_digest {
            return Err(Error::Mismatch);
        }
        Ok(reader.rest())
    }

    /// Verifies the endorsement `Token` (if required) and ACT `IssuanceRequest`,
    /// then signs the configured `initial_balance`. Nothing is recorded: see `Issuance`.
    pub fn prepare_issuance(
        &self,
        request: &CredentialRequest,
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
                if !request.token.is_empty() {
                    return Err(Error::Malformed);
                }
                None
            }
            EndorsementPolicy::Required(current) => {
                let ctx_red = config.redemption_context();
                let challenge_digest =
                    derive_issuance_challenge_digest(&ctx_red, &request.issuance)?;
                let presentation = Self::parse_ihat_token(&request.token, &challenge_digest)?;
                let mut verified = None;
                let mut length_matched = false;
                let mut last_err = None;
                for set in std::iter::once(current).chain(self.previous.as_ref()) {
                    if presentation.len() != vole_mole::ihat::redeem_request_bytes(set.len()) {
                        continue;
                    }
                    length_matched = true;
                    let ihat_anchors = set.ihat_anchors();
                    let redeem_cfg = vole_mole::ihat::RedeemConfig::new(
                        &ihat_anchors,
                        set.issuance_context,
                        ctx_red,
                        set.presentation_limit().get(),
                    )?;
                    match vole_mole::ihat::finalize_redeem(
                        &redeem_cfg,
                        presentation,
                        &challenge_digest,
                    ) {
                        Ok(nf) => {
                            verified = Some((nf, set.issuance_context));
                            break;
                        }
                        Err(err) => last_err = Some(err),
                    }
                }
                let Some(pair) = verified else {
                    if !length_matched {
                        return Err(Error::Malformed);
                    }
                    return Err(last_err
                        .map(Error::from)
                        .unwrap_or_else(|| Error::Endorsement("invalid endorsement".into())));
                };
                Some(pair)
            }
        };

        let response_bytes = vole_mole::act::issue_response(
            &self.key,
            act_req,
            &config.act_context(),
            config.initial_balance(),
        )?;
        let response = CredentialResponse {
            body: response_bytes.to_vec(),
        };
        let replay = match redeemed {
            Some((nf, ctx_iss)) => {
                let expires_at = now
                    .checked_add(config.retention)
                    .ok_or(Error::Configuration("retention overflow"))?;
                let record = IssuanceRecord {
                    digest: digest(&request.to_bytes()),
                    expires_at,
                    response: response.clone(),
                };
                Some((nf, ctx_iss, record))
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
        now: u64,
    ) -> Result<IssuanceOutcome, Error> {
        let config = self.configuration();
        if let EndorsementPolicy::Required(current) = &config.endorsements {
            if request.endorsement_type != config.endorsements.protocol_type() {
                return Err(Error::Mismatch);
            }
            let ctx_red = config.redemption_context();
            let challenge_digest = derive_issuance_challenge_digest(&ctx_red, &request.issuance)?;
            let presentation = Self::parse_ihat_token(&request.token, &challenge_digest)?;
            let length_ok = std::iter::once(current)
                .chain(self.previous.as_ref())
                .any(|set| presentation.len() == vole_mole::ihat::redeem_request_bytes(set.len()));
            if !length_ok {
                return Err(Error::Malformed);
            }
            // Read-only replay lookup on the unverified nullifier prefix before
            // proof verification (MOLE Endorsement Protocol §7.2.2).
            let nf: EndorsementNullifier = presentation[..vole_mole::ihat::NF_BYTES]
                .try_into()
                .expect("redeem_request_bytes >= NF_BYTES");
            if let Some(existing) = store.redemption(&nf)? {
                return match existing {
                    Redeemed::Retained(record) => {
                        Ok(IssuanceOutcome::Recovered(record.recover(request, now)?))
                    }
                    Redeemed::Expired => Err(Error::Replay),
                };
            }
        }

        let issuance = self.prepare_issuance(request, now)?;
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
        if refund > verified.spend().saturating_add(verified.max_top_up) {
            return Err(Error::Amount);
        }
        let response = verified.pending.issue_refund(&self.key, refund)?;
        Ok(Acceptance {
            nullifier: verified.nullifier(),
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
