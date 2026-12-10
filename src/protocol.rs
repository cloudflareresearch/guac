//! MOLE payloads. [`crate::http`] carries them over HTTP.
//!
//! HTTP carries type-specific payloads without outer type or length wrappers;
//! the type travels in the media type or header. Challenge digests still cover
//! the canonical `type || vector(payload)` encodings.

use core::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;

/// Nullifier identifying one endorsement presentation within a Moderator scope.
pub type EndorsementNullifier = vole_mole::ihat::Nullifier;
/// Nullifier identifying one credential spend within a Moderator key and context.
pub type CredentialNullifier = vole_mole::act::Nullifier;

pub const NO_ENDORSEMENT: u16 = 0x0001;
pub const VOLE_IHAT: u16 = 0x7014;
pub const VOLE_ACT: u16 = 0x7015;
/// Local input limit, checked before copying message payloads.
pub const MAX_MESSAGE_BYTES: usize = 128 * 1024;

pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Largest length prefix `put_vector` writes, for exact preallocation.
pub(crate) const VECTOR_PREFIX: usize = 4;

pub(crate) fn put_vector(out: &mut Vec<u8>, value: &[u8]) {
    // All callers validate sizes against MAX_MESSAGE_BYTES or u16::MAX.
    let length = value.len();
    let (size, tag) = if length < 64 {
        (1, 0)
    } else if length < 16384 {
        (2, 0x40)
    } else {
        (4, 0x80)
    };
    let bytes = length.to_be_bytes();
    let start = bytes.len() - size;
    out.push(bytes[start] | tag);
    out.extend_from_slice(&bytes[start + 1..]);
    out.extend_from_slice(value);
}

/// SHA-256 of the canonical `type || vector(payload)` challenge encoding.
pub(crate) fn canonical_digest(kind: u16, payload: &[u8]) -> [u8; 32] {
    let mut out = kind.to_be_bytes().to_vec();
    put_vector(&mut out, payload);
    digest(&out)
}

/// Rejects the reserved type 0 and types outside `supported`.
pub(crate) fn check_type(value: u16, supported: &[u16]) -> Result<u16, Error> {
    if value == 0 {
        return Err(Error::Malformed);
    }
    if !supported.contains(&value) {
        return Err(Error::Unsupported(value));
    }
    Ok(value)
}

/// Pre-filled CSPRNG buffer so `vole_mole` calls never panic on entropy failure.
///
/// Each `vole_mole` operation draws at most 32 bytes; 64 bytes gives headroom.
pub(crate) struct SeedRng {
    buf: Zeroizing<[u8; 64]>,
    offset: usize,
}

impl SeedRng {
    pub(crate) fn new() -> Result<Self, Error> {
        let mut buf = Zeroizing::new([0u8; 64]);
        getrandom::fill(&mut *buf).map_err(|_| Error::Entropy)?;
        Ok(Self { buf, offset: 0 })
    }
}

impl TryRng for SeedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let available = self.buf.len().saturating_sub(self.offset);
        debug_assert!(dst.len() <= available, "SeedRng capacity exceeded");
        let n = dst.len().min(available);
        dst[..n].copy_from_slice(&self.buf[self.offset..self.offset + n]);
        dst[n..].fill(0);
        self.offset += n;
        Ok(())
    }
}

impl TryCryptoRng for SeedRng {}

fn bounded(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(Error::Malformed);
    }
    Ok(bytes.to_vec())
}

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(Error::Malformed);
        }
        Ok(Self(bytes))
    }

    /// Trusted local storage: unbounded, since long epochs or stored states
    /// may exceed the network cap.
    pub(crate) fn trusted(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let (value, rest) = self.0.split_at_checked(length).ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(value)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Malformed)
    }

    pub(crate) fn protocol(&mut self, supported: &[u16]) -> Result<u16, Error> {
        check_type(u16::from_be_bytes(self.array()?), supported)
    }

    pub(crate) fn vector(&mut self) -> Result<&'a [u8], Error> {
        let first = self.take(1)?[0];
        let size = 1usize << (first >> 6);
        let mut length = u64::from(first & 0x3f);
        for byte in self.take(size - 1)? {
            length = (length << 8) | u64::from(*byte);
        }
        if size > 1 && length < 1 << (8 * (size / 2) - 2) {
            return Err(Error::Malformed);
        }
        self.take(usize::try_from(length).map_err(|_| Error::Malformed)?)
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

// Opaque payloads: role operations validate their content.
macro_rules! payload {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            pub(crate) body: Vec<u8>,
        }

        impl $name {
            pub fn to_bytes(&self) -> Vec<u8> {
                self.body.clone()
            }

            /// Checks only the size; role operations validate the content.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                Ok(Self {
                    body: bounded(bytes)?,
                })
            }
        }
    };
}

payload!(
    EndorsementRequest,
    "A VOLE-IHAT (0x7014) 1-RTT endorsement issuance request body."
);
payload!(
    EndorsementResponse,
    "A VOLE-IHAT (0x7014) 1-RTT endorsement issuance response body."
);
payload!(CredentialResponse, "A VOLE-ACT (0x7015) issuance response.");
payload!(
    CredentialPresentation,
    "A VOLE-ACT (0x7015) presentation: `key_id (32B) || spend_request`."
);

impl CredentialPresentation {
    /// The credential key it names, so hosts holding several keys can route
    /// it. `None` when too short; the Moderator rejects it then anyway.
    pub fn key_id(&self) -> Option<[u8; 32]> {
        self.body.get(..32)?.try_into().ok()
    }
}

/// A Moderator's redemption challenge for 2-RTT credential issuance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedemptionChallenge {
    pub(crate) endorsement_type: u16,
    pub(crate) redemption_context: [u8; 32],
}

impl RedemptionChallenge {
    pub fn from_parts(endorsement_type: u16, payload: &[u8]) -> Result<Self, Error> {
        let endorsement_type = check_type(endorsement_type, &[NO_ENDORSEMENT, VOLE_IHAT])?;
        let redemption_context: [u8; 32] = payload.try_into().map_err(|_| Error::Malformed)?;
        Ok(Self {
            endorsement_type,
            redemption_context,
        })
    }

    pub fn endorsement_type(&self) -> u16 {
        self.endorsement_type
    }

    pub fn payload(&self) -> &[u8; 32] {
        &self.redemption_context
    }

    /// Binary wire encoding: `endorsement_type (u16be) || redemption_context (32B)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34);
        out.extend_from_slice(&self.endorsement_type.to_be_bytes());
        out.extend_from_slice(&self.redemption_context);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes)?;
        let endorsement_type = u16::from_be_bytes(reader.array()?);
        let payload = reader.take(32)?;
        reader.finish()?;
        Self::from_parts(endorsement_type, payload)
    }
}

/// Challenge digest binding both a Moderator's fresh `RedemptionChallenge`
/// and the accompanying VOLE-ACT issuance payload.
pub(crate) fn redemption_challenge_digest(
    challenge: &RedemptionChallenge,
    issuance: &[u8],
) -> [u8; 32] {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&canonical_digest(
        challenge.endorsement_type,
        &challenge.redemption_context,
    ));
    out.extend_from_slice(&canonical_digest(VOLE_ACT, issuance));
    digest(&out)
}

/// An endorsement redemption and VOLE-ACT issuance request carried together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRequest {
    pub(crate) endorsement_type: u16,
    pub(crate) redemption: Vec<u8>,
    pub(crate) issuance: Vec<u8>,
}

impl CredentialRequest {
    pub fn from_parts(
        endorsement_type: u16,
        redemption: &[u8],
        issuance: &[u8],
    ) -> Result<Self, Error> {
        let endorsement_type = check_type(endorsement_type, &[NO_ENDORSEMENT, VOLE_IHAT])?;
        if (endorsement_type == NO_ENDORSEMENT) != redemption.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            endorsement_type,
            redemption: bounded(redemption)?,
            issuance: bounded(issuance)?,
        })
    }

    pub fn endorsement_type(&self) -> u16 {
        self.endorsement_type
    }

    /// Empty for `NO_ENDORSEMENT` (0x0001).
    pub fn redemption(&self) -> &[u8] {
        &self.redemption
    }

    pub fn issuance(&self) -> &[u8] {
        &self.issuance
    }

    /// Binary wire encoding: `endorsement_type (u16be) || vector(redemption) || vector(issuance)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(2 + 2 * VECTOR_PREFIX + self.redemption.len() + self.issuance.len());
        out.extend_from_slice(&self.endorsement_type.to_be_bytes());
        put_vector(&mut out, &self.redemption);
        put_vector(&mut out, &self.issuance);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes)?;
        let endorsement_type = u16::from_be_bytes(reader.array()?);
        let redemption = reader.vector()?;
        let issuance = reader.vector()?;
        reader.finish()?;
        Self::from_parts(endorsement_type, redemption, issuance)
    }

    /// Challenge digest binding the endorsement redemption to both the
    /// Moderator's fresh `RedemptionChallenge` and the ACT issuance payload.
    pub(crate) fn challenge_digest(&self, challenge: &RedemptionChallenge) -> [u8; 32] {
        redemption_challenge_digest(challenge, &self.issuance)
    }
}

/// A VOLE-ACT challenge: credit amounts and contexts a presentation must answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialChallenge {
    pub(crate) spend: u64,
    pub(crate) max_top_up: u64,
    pub(crate) context: Vec<u8>,
    pub(crate) spend_context: Vec<u8>,
}

impl CredentialChallenge {
    pub fn new(
        spend: u64,
        max_top_up: u64,
        context: Vec<u8>,
        spend_context: Vec<u8>,
    ) -> Result<Self, Error> {
        if context.len() > usize::from(u16::MAX) - 1 || spend_context.len() > MAX_MESSAGE_BYTES {
            return Err(Error::Malformed);
        }
        Ok(Self {
            spend,
            max_top_up,
            context,
            spend_context,
        })
    }

    pub fn spend(&self) -> u64 {
        self.spend
    }

    pub fn max_top_up(&self) -> u64 {
        self.max_top_up
    }

    pub fn context(&self) -> &[u8] {
        &self.context
    }

    pub fn spend_context(&self) -> &[u8] {
        &self.spend_context
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(
            16 + 2 * VECTOR_PREFIX + self.context.len() + self.spend_context.len(),
        );
        body.extend_from_slice(&self.spend.to_be_bytes());
        body.extend_from_slice(&self.max_top_up.to_be_bytes());
        put_vector(&mut body, &self.context);
        put_vector(&mut body, &self.spend_context);
        body
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut body = Reader::new(bytes)?;
        let spend = u64::from_be_bytes(body.array()?);
        let max_top_up = u64::from_be_bytes(body.array()?);
        let context = body.vector()?.to_vec();
        let spend_context = body.vector()?.to_vec();
        body.finish()?;
        Self::new(spend, max_top_up, context, spend_context)
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        canonical_digest(VOLE_ACT, &self.to_bytes())
    }
}

/// A VOLE-ACT update: a refund response, or empty for explicit consumption (`NoUpdate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialUpdate {
    pub(crate) response: Option<Vec<u8>>,
}

impl CredentialUpdate {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.response.clone().unwrap_or_default()
    }

    /// Empty bytes represent explicit consumption (`NoUpdate`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = bounded(bytes)?;
        Ok(Self {
            response: (!bytes.is_empty()).then_some(bytes),
        })
    }

    pub fn is_consumed(&self) -> bool {
        self.response.is_none()
    }
}

/// VOLE-ACT recovery handle: `key_id (32B) || nullifier (24B) || SHA-256(presentation) (32B)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryHandle {
    pub(crate) key_id: [u8; 32],
    pub(crate) nullifier: CredentialNullifier,
    pub(crate) digest: [u8; 32],
}

impl RecoveryHandle {
    pub fn new(key_id: [u8; 32], nullifier: CredentialNullifier, digest: [u8; 32]) -> Self {
        Self {
            key_id,
            nullifier,
            digest,
        }
    }

    pub fn key_id(&self) -> [u8; 32] {
        self.key_id
    }

    /// The replay-store key of the presentation's record.
    pub fn nullifier(&self) -> CredentialNullifier {
        self.nullifier
    }

    pub fn presentation_digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + vole_mole::act::NF_BYTES + 32);
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&self.nullifier);
        out.extend_from_slice(&self.digest);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes)?;
        let handle = Self {
            key_id: reader.array()?,
            nullifier: reader.array()?,
            digest: reader.array()?,
        };
        reader.finish()?;
        Ok(handle)
    }
}
