use std::num::NonZeroU16;

use guac::{
    Anchor, AnchorSet, Endorsement, EndorsementPolicy, Error, IssuanceOutcome, Moderator,
    ModeratorConfig, storage::MemoryStore,
};

const ENDPOINT: &str = "https://moderator.example/issue";

fn endorse(anchor: &Anchor) -> Endorsement {
    let (request, pending) = anchor.configuration().request_endorsement().unwrap();
    let response = anchor.issue(&request).unwrap();
    pending.finalize(&response).unwrap()
}

/// What a client builds from one epoch entry of the directory.
fn client_config(moderator: &Moderator, set: &AnchorSet) -> ModeratorConfig {
    let config = moderator.configuration();
    ModeratorConfig::new(
        ENDPOINT,
        config.public_key(),
        config.credential_context().to_vec(),
        EndorsementPolicy::Required(set.clone()),
        60,
    )
    .unwrap()
}

#[test]
fn previous_epoch_endorsements_redeem_during_rotation() {
    let limit = NonZeroU16::new(2).unwrap();
    let old = Anchor::generate(b"day-1".to_vec()).unwrap();
    let other = Anchor::generate(b"day-1".to_vec()).unwrap();
    let new = Anchor::generate(b"day-2".to_vec()).unwrap();
    let unknown = Anchor::generate(b"day-0".to_vec()).unwrap();

    let old_set = AnchorSet::new(
        &[old.configuration().clone(), other.configuration().clone()],
        limit,
    )
    .unwrap();
    let new_set = AnchorSet::new(&[new.configuration().clone()], limit).unwrap();
    let unknown_set = AnchorSet::new(&[unknown.configuration().clone()], limit).unwrap();

    let only_new = Moderator::generate(
        ENDPOINT,
        b"ctx".to_vec(),
        EndorsementPolicy::Required(new_set.clone()),
        60,
    )
    .unwrap();
    let secret = only_new.to_secret_bytes();
    let moderator = Moderator::from_secret(
        &secret,
        ENDPOINT,
        b"ctx".to_vec(),
        EndorsementPolicy::Required(new_set.clone()),
        60,
    )
    .unwrap()
    .accept_previous(old_set.clone())
    .unwrap();

    let store = MemoryStore::default();
    let challenge = moderator.redemption_challenge(0);
    for (anchor, set, epoch) in [(&old, &old_set, b"day-1"), (&new, &new_set, b"day-2")] {
        let mut endorsement = endorse(anchor);
        let initial_storage = endorsement.to_storage_bytes();
        let cfg = client_config(&moderator, set);
        let (request, pending) = endorsement.present(&cfg, &challenge).unwrap();

        let issuance = moderator.prepare_issuance(&request, 8, 0).unwrap();
        assert_eq!(issuance.epoch(), Some(&epoch[..]));
        assert!(issuance.replay_id().is_some());

        let first = moderator.issue(&store, &request, 8, 0).unwrap();
        assert!(matches!(first, IssuanceOutcome::Issued(_)));
        assert_eq!(pending.finalize(first.response()).unwrap().balance(), 8);

        // Byte-identical retry is idempotently recovered.
        let retry = moderator.issue(&store, &request, 8, 10).unwrap();
        assert_eq!(retry, IssuanceOutcome::Recovered(first.response().clone()));

        // A different issuance reusing show_index=0 from the same endorsement replays the nullifier.
        let mut restored =
            Endorsement::from_storage_bytes(&initial_storage, anchor.configuration()).unwrap();
        let (conflicting, _) = restored.present(&cfg, &challenge).unwrap();
        assert!(matches!(
            moderator.issue(&store, &conflicting, 8, 10),
            Err(Error::Replay)
        ));
    }

    // Unknown epoch is rejected in O(1) via the embedded epoch prefix with Error::Mismatch.
    let mut unknown_endorsement = endorse(&unknown);
    let (unknown_req, _) = unknown_endorsement
        .present(&client_config(&moderator, &unknown_set), &challenge)
        .unwrap();
    assert!(matches!(
        moderator.prepare_issuance(&unknown_req, 8, 0),
        Err(Error::Mismatch)
    ));
    assert!(matches!(
        moderator.issue(&store, &unknown_req, 8, 0),
        Err(Error::Mismatch)
    ));

    // Without accept_previous, a previous-epoch endorsement is rejected with Error::Mismatch.
    let mut old_endorsement = endorse(&old);
    let (old_req, _) = old_endorsement
        .present(
            &client_config(&only_new, &old_set),
            &only_new.redemption_challenge(0),
        )
        .unwrap();
    assert!(matches!(
        only_new.prepare_issuance(&old_req, 8, 0),
        Err(Error::Mismatch)
    ));
}

#[test]
fn previous_set_needs_another_epoch_and_a_required_policy() {
    let limit = NonZeroU16::new(1).unwrap();
    let set = AnchorSet::new(
        &[Anchor::generate(b"day-1".to_vec())
            .unwrap()
            .configuration()
            .clone()],
        limit,
    )
    .unwrap();
    let make = |policy| Moderator::generate(ENDPOINT, b"ctx".to_vec(), policy, 60).unwrap();
    assert!(matches!(
        make(EndorsementPolicy::Required(set.clone())).accept_previous(set.clone()),
        Err(Error::Configuration(_))
    ));
    assert!(matches!(
        make(EndorsementPolicy::NotRequired).accept_previous(set),
        Err(Error::Configuration(_))
    ));
}
