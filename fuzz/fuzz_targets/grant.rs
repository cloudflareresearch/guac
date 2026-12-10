#![no_main]

use std::{num::NonZeroU16, sync::LazyLock};

use guac::{
    Anchor, AnchorSet, Credential, Endorsement, EndorsementPolicy, Moderator, PendingEndorsement,
    PendingIssuance, PendingPresentation, VerifiedPresentation,
    protocol::{
        CredentialChallenge, CredentialPresentation, CredentialRequest, CredentialUpdate,
        EndorsementRequest, RecoveryHandle, RedemptionChallenge,
    },
    storage::{IssuanceRecord, MemoryStore, PresentationRecord},
    vole_mole,
};
use libfuzzer_sys::fuzz_target;

struct Fixtures {
    anchor: Anchor,
    moderator: Moderator,
}

static FIXTURES: LazyLock<Fixtures> = LazyLock::new(|| {
    let anchor = Anchor::from_secret(
        &[7; vole_mole::ihat::SECRET_KEY_BYTES],
        b"fuzz-epoch".to_vec(),
    )
    .expect("fuzz Anchor");
    let set = AnchorSet::new(
        &[anchor.configuration().clone()],
        NonZeroU16::new(2).expect("non-zero"),
    )
    .expect("fuzz AnchorSet");
    let moderator = Moderator::from_secret(
        &[9; vole_mole::act::SECRET_KEY_BYTES],
        "https://moderator.example/",
        b"fuzz-ctx".to_vec(),
        EndorsementPolicy::Required(set),
        60,
    )
    .expect("fuzz Moderator");
    Fixtures { anchor, moderator }
});

fuzz_target!(|bytes: &[u8]| {
    let f = &*FIXTURES;
    let anchor_cfg = f.anchor.configuration();
    let mod_cfg = f.moderator.configuration();
    let verifier = f.moderator.verifier();
    let store = MemoryStore::default();

    if let Ok(req) = EndorsementRequest::from_bytes(bytes) {
        let _ = f.anchor.issue(&req);
    }
    if let Ok(ch) = RedemptionChallenge::from_bytes(bytes) {
        assert_eq!(
            RedemptionChallenge::from_bytes(&ch.to_bytes()).ok(),
            Some(ch)
        );
    }
    if let Ok(req) = CredentialRequest::from_bytes(bytes) {
        let _ = f.moderator.issue(&store, &req, 8, 100);
    }
    if let Ok(pres) = CredentialPresentation::from_bytes(bytes) {
        let _ = pres.key_id();
        let _ = verifier.parse(&pres);
    }
    if let Ok(ch) = CredentialChallenge::from_bytes(bytes) {
        assert_eq!(
            CredentialChallenge::from_bytes(&ch.to_bytes()).ok(),
            Some(ch)
        );
    }
    if let Ok(handle) = RecoveryHandle::from_bytes(bytes) {
        assert_eq!(
            RecoveryHandle::from_bytes(&handle.to_bytes()).ok(),
            Some(handle)
        );
    }
    let _ = CredentialUpdate::from_bytes(bytes);
    let _ = PresentationRecord::from_bytes(bytes);
    let _ = IssuanceRecord::from_bytes(bytes);
    let _ = PendingEndorsement::from_storage_bytes(bytes, anchor_cfg);
    let _ = Endorsement::from_storage_bytes(bytes, anchor_cfg);
    let _ = PendingIssuance::from_storage_bytes(bytes, mod_cfg);
    let _ = Credential::from_storage_bytes(bytes, mod_cfg);
    let _ = PendingPresentation::from_storage_bytes(bytes, mod_cfg);
    let _ = VerifiedPresentation::from_trusted_bytes(bytes, mod_cfg);
});
