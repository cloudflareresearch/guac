#![allow(dead_code)]

use std::num::NonZeroU16;

use guac::{
    Anchor, AnchorSet, CredentialOutcome, EndorsementPolicy, Moderator, UpdatePolicy,
    http::SpendChallenge, storage::MemoryStore, url::Url, vole_mole,
};
use serde::{Deserialize, Serialize};

pub const MOLE_REV: &str = "2f441470c353b388ec3c8c6c0f50bdfbd165c54f";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Corpus {
    pub version: u8,
    pub draft: String,
    pub mole_revision: String,
    pub generation: String,
    pub cases: Vec<Transcript>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorVector {
    pub public_key: String,
    pub issuance_context: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transcript {
    pub name: String,
    pub anchors: Vec<AnchorVector>,
    pub presentation_limit: u16,
    pub endorsement_request: Option<String>,
    pub endorsement_response: Option<String>,
    pub pending_endorsement: Option<String>,
    pub endorsement_storage_initial: Option<String>,
    pub endorsement_storage_after_present: Option<String>,
    pub moderator_secret: String,
    pub moderator_public: String,
    pub endpoint: String,
    pub credential_context: String,
    pub initial_balance: String,
    pub retention_seconds: String,
    /// Hex of `CredentialRequest::to_bytes()`.
    pub issuance_request: String,
    pub issuance_state_raw: String,
    pub issuance_state: String,
    pub issuance_response: String,
    pub credential_storage: String,
    pub credential_raw: String,
    /// `Mole-Spend-Challenge` header value.
    pub spend_challenge_header: String,
    pub presentation_challenge: String,
    pub pending_presentation: String,
    pub presentation_state_raw: String,
    pub presentation: String,
    pub update: String,
    pub expected_balance: Option<String>,
}

pub fn capture(
    name: &str,
    anchor_index: Option<usize>,
    policy: UpdatePolicy,
) -> Result<Transcript, Box<dyn std::error::Error>> {
    let ctx_iss = *b"epoch 2026-10-06                ";
    let anchors = [Anchor::generate(ctx_iss)?, Anchor::generate(ctx_iss)?];
    let configurations: Vec<_> = anchors
        .iter()
        .map(|anchor| anchor.configuration().clone())
        .collect();
    let presentation_limit = NonZeroU16::new(2).expect("non-zero");
    let endorsements = match anchor_index {
        Some(_) => {
            EndorsementPolicy::Required(AnchorSet::new(&configurations, presentation_limit)?)
        }
        None => EndorsementPolicy::NotRequired,
    };
    let store = MemoryStore::default();
    let moderator = Moderator::generate(
        "https://moderator.example/",
        b"credits-1".to_vec(),
        8,
        endorsements,
        60,
    )?;

    let mut endorsement_request = None;
    let mut endorsement_response = None;
    let mut pending_endorsement = None;
    let mut endorsement_storage_initial = None;
    let mut endorsement_storage_after_present = None;

    let (request, pending_issuance) = if let Some(index) = anchor_index {
        let anchor = anchors.get(index).ok_or("invalid Anchor index")?;
        let (req, pending) = anchor.configuration().request_endorsement()?;
        endorsement_request = Some(hex::encode(req.to_bytes()));
        pending_endorsement = Some(hex::encode(pending.to_storage_bytes()));
        let resp = anchor.issue(&req)?;
        endorsement_response = Some(hex::encode(resp.to_bytes()));
        let mut endorsement = pending.finalize(&resp)?;
        endorsement_storage_initial = Some(hex::encode(endorsement.to_storage_bytes()));
        let pair = endorsement.present(moderator.configuration())?;
        endorsement_storage_after_present = Some(hex::encode(endorsement.to_storage_bytes()));
        pair
    } else {
        moderator.configuration().request_credential()?
    };

    let issuance_state = pending_issuance.to_storage_bytes();
    let issuance_outcome = moderator.issue(&store, &request, 100)?;
    let response = issuance_outcome.into_response();
    let credential = pending_issuance.finalize(&response)?;
    let credential_storage = credential.to_storage_bytes();

    let presentation_challenge = moderator.challenge(2, 1, b"operation-1", 100)?;
    let spend_challenge = SpendChallenge::new(
        moderator.configuration().endpoint().clone(),
        Url::parse("https://moderator.example/respond")?,
        presentation_challenge.spend(),
        presentation_challenge.max_top_up(),
        presentation_challenge.spend_context().to_vec(),
    )?;
    let pending = credential.present(&presentation_challenge)?;
    let pending_storage = pending.to_storage_bytes();
    let presentation = pending.presentation().to_bytes();
    let outcome = moderator.process(
        &store,
        pending.presentation(),
        2,
        1,
        b"operation-1",
        policy,
        100,
    )?;
    let update = outcome.update().ok_or("immediate process settles")?.clone();
    let expected_balance = match pending.finalize(&update)? {
        CredentialOutcome::Replaced(credential) => Some(credential.balance().to_string()),
        CredentialOutcome::Consumed => None,
    };

    let issuance_payload = secret_payload(&issuance_state);
    let credential_payload = secret_payload(&credential_storage);
    let pending_payload = secret_payload(&pending_storage);

    Ok(Transcript {
        name: name.into(),
        anchors: if anchor_index.is_some() {
            configurations
                .iter()
                .map(|config| AnchorVector {
                    public_key: hex::encode(config.public_key()),
                    issuance_context: hex::encode(config.issuance_context()),
                })
                .collect()
        } else {
            Vec::new()
        },
        presentation_limit: if anchor_index.is_some() {
            presentation_limit.get()
        } else {
            0
        },
        endorsement_request,
        endorsement_response,
        pending_endorsement,
        endorsement_storage_initial,
        endorsement_storage_after_present,
        moderator_secret: hex::encode(moderator.to_secret_bytes()),
        moderator_public: hex::encode(moderator.configuration().public_key()),
        endpoint: moderator.configuration().endpoint().to_string(),
        credential_context: hex::encode(moderator.configuration().credential_context()),
        initial_balance: "8".into(),
        retention_seconds: "60".into(),
        issuance_request: hex::encode(request.to_bytes()),
        issuance_state_raw: hex::encode(
            &issuance_payload[..vole_mole::act::PENDING_CREDENTIAL_BYTES],
        ),
        issuance_state: hex::encode(&issuance_state),
        issuance_response: hex::encode(response.to_bytes()),
        credential_storage: hex::encode(&credential_storage),
        credential_raw: hex::encode(credential_payload),
        spend_challenge_header: spend_challenge.to_string(),
        presentation_challenge: hex::encode(presentation_challenge.to_bytes()),
        pending_presentation: hex::encode(&pending_storage),
        presentation_state_raw: hex::encode(
            &pending_payload[..vole_mole::act::PENDING_SPEND_BYTES],
        ),
        presentation: hex::encode(presentation),
        update: hex::encode(update.to_bytes()),
        expected_balance,
    })
}

// Extract backend-independent ACT state bytes from guac's trusted test exports.
// No production API exposes these upstream types or depends on this extractor.
fn secret_payload(bytes: &[u8]) -> &[u8] {
    assert_eq!(&bytes[..5], b"GUAC\x05");
    let (payload, rest) = vector(&bytes[40..]);
    assert!(rest.is_empty());
    payload
}

pub fn vector(bytes: &[u8]) -> (&[u8], &[u8]) {
    let first = bytes[0];
    let size = 1usize << (first >> 6);
    let mut length = u64::from(first & 0x3f);
    for byte in &bytes[1..size] {
        length = (length << 8) | u64::from(*byte);
    }
    let length = usize::try_from(length).expect("test vector length");
    bytes[size..].split_at(length)
}
