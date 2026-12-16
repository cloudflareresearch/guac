//! Replay records for one Moderator key and credential context.
//!
//! Records are independent, so a store can shard them by identifier across
//! any number of atomic partitions: only insert-if-absent and conditional
//! settlement must be atomic.

use std::{collections::HashMap, fmt, sync::Mutex};

use zeroize::Zeroizing;

use crate::{
    Error,
    protocol::{
        CredentialNullifier, CredentialPresentation, CredentialRequest, CredentialResponse,
        CredentialUpdate, EndorsementNullifier, Reader, RecoveryHandle, VECTOR_PREFIX, digest,
        put_vector,
    },
};

/// The committed result of an accepted endorsement redemption for idempotent
/// issuance retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuanceRecord {
    pub(crate) digest: [u8; 32],
    pub(crate) expires_at: u64,
    pub(crate) response: CredentialResponse,
}

impl IssuanceRecord {
    /// Recovery rules: only a byte-identical credential request, while retained.
    pub fn recover(
        &self,
        request: &CredentialRequest,
        now: u64,
    ) -> Result<CredentialResponse, Error> {
        if self.expires_at > now && self.digest == digest(&request.to_bytes()) {
            Ok(self.response.clone())
        } else {
            Err(Error::Replay)
        }
    }

    pub fn response(&self) -> &CredentialResponse {
        &self.response
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Local storage encoding, not a protocol message.
    pub fn to_bytes(&self) -> Vec<u8> {
        let body = self.response.to_bytes();
        let mut out = Vec::with_capacity(1 + 32 + 8 + VECTOR_PREFIX + body.len());
        out.push(1);
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        put_vector(&mut out, &body);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes)?;
        if reader.take(1)? != [1] {
            return Err(Error::Malformed);
        }
        let digest = reader.array()?;
        let expires_at = u64::from_be_bytes(reader.array()?);
        let response = CredentialResponse::from_bytes(reader.vector()?)?;
        reader.finish()?;
        Ok(Self {
            digest,
            expires_at,
            response,
        })
    }
}

/// What a store holds for a redeemed endorsement nullifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Redeemed {
    /// The issuance response, recoverable until `expires_at`.
    Retained(IssuanceRecord),
    /// The response was deleted; the endorsement nullifier stays spent.
    Expired,
}

/// The settlement state of an accepted credential presentation.
#[derive(Clone, PartialEq, Eq)]
pub enum Settlement {
    /// Opaque trusted `VerifiedPresentation` bytes awaiting delayed `/finalize`.
    Held(Zeroizing<Vec<u8>>),
    /// Finalized update (refund response or explicit consumption).
    Update(CredentialUpdate),
}

impl fmt::Debug for Settlement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Held(_) => f.debug_tuple("Held").finish_non_exhaustive(),
            Self::Update(update) => f.debug_tuple("Update").field(update).finish(),
        }
    }
}

/// The committed result of an accepted presentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresentationRecord {
    pub(crate) digest: [u8; 32],
    pub(crate) expires_at: u64,
    pub(crate) settlement: Settlement,
}

impl PresentationRecord {
    pub fn settlement(&self) -> &Settlement {
        &self.settlement
    }

    /// The finalized update, or `None` while the presentation is still `Held`.
    pub fn update(&self) -> Option<&CredentialUpdate> {
        match &self.settlement {
            Settlement::Held(_) => None,
            Settlement::Update(update) => Some(update),
        }
    }

    /// Recovery deadline. After it, stores delete the result, keeping
    /// `Spent::Expired` while the key and context are accepted.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Recovery rules: only a byte-identical presentation, while retained.
    /// Returns `Ok(None)` if still `Held`, `Ok(Some(update))` if settled.
    /// Recovery never authorizes another protected operation.
    pub fn recover(
        &self,
        presentation: &CredentialPresentation,
        now: u64,
    ) -> Result<Option<CredentialUpdate>, Error> {
        self.recover_digest(digest(&presentation.body), now)
    }

    pub(crate) fn recover_handle(
        &self,
        handle: &RecoveryHandle,
        now: u64,
    ) -> Result<Option<CredentialUpdate>, Error> {
        self.recover_digest(handle.digest, now)
    }

    fn recover_digest(
        &self,
        digest: [u8; 32],
        now: u64,
    ) -> Result<Option<CredentialUpdate>, Error> {
        if self.expires_at > now && self.digest == digest {
            Ok(self.update().cloned())
        } else {
            Err(Error::Replay)
        }
    }

    /// Local storage encoding (version 3), not a protocol message.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let (tag, payload): (u8, &[u8]) = match &self.settlement {
            Settlement::Held(bytes) => (0, bytes.as_slice()),
            Settlement::Update(update) => {
                let body = update.to_bytes();
                let mut out = Zeroizing::new(Vec::with_capacity(
                    1 + 32 + 8 + 1 + VECTOR_PREFIX + body.len(),
                ));
                out.push(3);
                out.extend_from_slice(&self.digest);
                out.extend_from_slice(&self.expires_at.to_be_bytes());
                out.push(1);
                put_vector(&mut out, &body);
                return out;
            }
        };
        // Preallocate full capacity so `Held` bytes never leave unwiped copies.
        let mut out = Zeroizing::new(Vec::with_capacity(
            1 + 32 + 8 + 1 + VECTOR_PREFIX + payload.len(),
        ));
        out.push(3);
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.push(tag);
        put_vector(&mut out, payload);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes)?;
        if reader.take(1)? != [3] {
            return Err(Error::Malformed);
        }
        let digest = reader.array()?;
        let expires_at = u64::from_be_bytes(reader.array()?);
        let tag = reader.take(1)?[0];
        let payload = reader.vector()?;
        reader.finish()?;
        let settlement = match tag {
            0 => Settlement::Held(Zeroizing::new(payload.to_vec())),
            1 => Settlement::Update(CredentialUpdate::from_bytes(payload)?),
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            digest,
            expires_at,
            settlement,
        })
    }
}

/// What a store holds for a spent credential nullifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Spent {
    /// The result, recoverable until `expires_at`.
    Retained(PresentationRecord),
    /// The result was deleted; the nullifier stays spent.
    Expired,
}

/// Durable, atomic replay store for one Moderator key and credential context.
///
/// All servers accepting one key and credential context must share these
/// records. Losing them re-admits spent credentials or endorsements. Retiring
/// the key or context ends acceptance; inserts racing retirement must fail.
pub trait Store {
    fn redemption(&self, id: &EndorsementNullifier) -> Result<Option<Redeemed>, Error>;
    /// Inserts `record` under `id`, returning `None` on insert or the existing
    /// record if `id` was already recorded.
    fn insert_redemption(
        &self,
        id: EndorsementNullifier,
        record: &IssuanceRecord,
    ) -> Result<Option<Redeemed>, Error>;
    fn presentation(&self, nullifier: &CredentialNullifier) -> Result<Option<Spent>, Error>;
    /// Inserts `record` under `nullifier`, returning `None` on insert or the
    /// existing record if `nullifier` was already recorded.
    fn insert_presentation(
        &self,
        nullifier: CredentialNullifier,
        record: &PresentationRecord,
    ) -> Result<Option<Spent>, Error>;
    /// Atomically transitions a `Retained` `Settlement::Held` record to
    /// `Settlement::Update(update.clone())`.
    ///
    /// Returns `Ok(None)` when this call won the transition,
    /// `Ok(Some(Spent::Retained(existing)))` if already settled,
    /// `Ok(Some(Spent::Expired))` if expired, and `Err(Error::Session)` if missing.
    fn settle_presentation(
        &self,
        nullifier: &CredentialNullifier,
        update: &CredentialUpdate,
    ) -> Result<Option<Spent>, Error>;
}

/// Volatile store for native examples and tests.
#[derive(Default)]
pub struct MemoryStore {
    redemptions: Mutex<HashMap<EndorsementNullifier, IssuanceRecord>>,
    presentations: Mutex<HashMap<CredentialNullifier, PresentationRecord>>,
}

fn poisoned<T>(_: T) -> Error {
    Error::Storage("poisoned store".into())
}

// shortcut: never evicts; expired results are unrecoverable through
// `IssuanceRecord::recover` / `PresentationRecord::recover`. Durable adapters delete them.
impl Store for MemoryStore {
    fn redemption(&self, id: &EndorsementNullifier) -> Result<Option<Redeemed>, Error> {
        Ok(self
            .redemptions
            .lock()
            .map_err(poisoned)?
            .get(id)
            .cloned()
            .map(Redeemed::Retained))
    }

    fn insert_redemption(
        &self,
        id: EndorsementNullifier,
        record: &IssuanceRecord,
    ) -> Result<Option<Redeemed>, Error> {
        let mut redemptions = self.redemptions.lock().map_err(poisoned)?;
        if let Some(existing) = redemptions.get(&id) {
            return Ok(Some(Redeemed::Retained(existing.clone())));
        }
        redemptions.insert(id, record.clone());
        Ok(None)
    }

    fn presentation(&self, nullifier: &CredentialNullifier) -> Result<Option<Spent>, Error> {
        Ok(self
            .presentations
            .lock()
            .map_err(poisoned)?
            .get(nullifier)
            .cloned()
            .map(Spent::Retained))
    }

    fn insert_presentation(
        &self,
        nullifier: CredentialNullifier,
        record: &PresentationRecord,
    ) -> Result<Option<Spent>, Error> {
        let mut presentations = self.presentations.lock().map_err(poisoned)?;
        if let Some(existing) = presentations.get(&nullifier) {
            return Ok(Some(Spent::Retained(existing.clone())));
        }
        presentations.insert(nullifier, record.clone());
        Ok(None)
    }

    fn settle_presentation(
        &self,
        nullifier: &CredentialNullifier,
        update: &CredentialUpdate,
    ) -> Result<Option<Spent>, Error> {
        let mut presentations = self.presentations.lock().map_err(poisoned)?;
        let record = presentations.get_mut(nullifier).ok_or(Error::Session)?;
        match &record.settlement {
            Settlement::Held(_) => {
                record.settlement = Settlement::Update(update.clone());
                Ok(None)
            }
            Settlement::Update(_) => Ok(Some(Spent::Retained(record.clone()))),
        }
    }
}
