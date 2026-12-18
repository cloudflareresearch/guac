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

/// What a client builds from one issuance-context entry of the directory.
fn client_config(moderator: &Moderator, set: &AnchorSet) -> ModeratorConfig {
    let config = moderator.configuration();
    ModeratorConfig::new(
        ENDPOINT,
        config.public_key(),
        config.credential_context().to_vec(),
        config.initial_balance(),
        EndorsementPolicy::Required(set.clone()),
        60,
    )
    .unwrap()
}

#[test]
fn previous_epoch_endorsements_redeem_during_rotation() {
    let limit = NonZeroU16::new(2).unwrap();
    let day1 = *b"epoch 2026-10-01                ";
    let day2 = *b"epoch 2026-10-02                ";
    let day0 = *b"epoch 2026-09-30                ";
    let old = Anchor::generate(day1).unwrap();
    let other = Anchor::generate(day1).unwrap();
    let new = Anchor::generate(day2).unwrap();
    let unknown = Anchor::generate(day0).unwrap();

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
        8,
        EndorsementPolicy::Required(new_set.clone()),
        60,
    )
    .unwrap();
    let secret = only_new.to_secret_bytes();
    let moderator = Moderator::from_secret(
        &secret,
        ENDPOINT,
        b"ctx".to_vec(),
        8,
        EndorsementPolicy::Required(new_set.clone()),
        60,
    )
    .unwrap()
    .accept_previous(old_set.clone())
    .unwrap();

    let store = MemoryStore::default();
    for (anchor, set, ctx_iss) in [(&old, &old_set, &day1), (&new, &new_set, &day2)] {
        let mut endorsement = endorse(anchor);
        let initial_storage = endorsement.to_storage_bytes();
        let cfg = client_config(&moderator, set);
        let (request, pending) = endorsement.present(&cfg).unwrap();

        let issuance = moderator.prepare_issuance(&request, 0).unwrap();
        assert_eq!(issuance.issuance_context(), Some(ctx_iss));
        assert!(issuance.replay_id().is_some());

        let first = moderator.issue(&store, &request, 0).unwrap();
        assert!(matches!(first, IssuanceOutcome::Issued(_)));
        assert_eq!(pending.finalize(first.response()).unwrap().balance(), 8);

        // Byte-identical retry is idempotently recovered.
        let retry = moderator.issue(&store, &request, 10).unwrap();
        assert_eq!(retry, IssuanceOutcome::Recovered(first.response().clone()));

        // A different issuance reusing show_index=0 from the same endorsement replays the nullifier.
        let mut restored =
            Endorsement::from_storage_bytes(&initial_storage, anchor.configuration()).unwrap();
        let (conflicting, _) = restored.present(&cfg).unwrap();
        assert!(matches!(
            moderator.issue(&store, &conflicting, 10),
            Err(Error::Replay)
        ));
    }

    // Unknown issuance context is rejected (same AnchorSet size as `new_set` -> Endorsement proof error).
    let mut unknown_endorsement = endorse(&unknown);
    let (unknown_req, _) = unknown_endorsement
        .present(&client_config(&moderator, &unknown_set))
        .unwrap();
    assert!(matches!(
        moderator.prepare_issuance(&unknown_req, 0),
        Err(Error::Endorsement(_))
    ));
    assert!(matches!(
        moderator.issue(&store, &unknown_req, 0),
        Err(Error::Endorsement(_))
    ));

    // Without accept_previous, a previous-context endorsement (2 anchors vs 1) is rejected.
    let mut old_endorsement = endorse(&old);
    let (old_req, _) = old_endorsement
        .present(&client_config(&only_new, &old_set))
        .unwrap();
    assert!(only_new.prepare_issuance(&old_req, 0).is_err());
}

#[test]
fn previous_set_needs_another_epoch_and_a_required_policy() {
    let limit = NonZeroU16::new(1).unwrap();
    let set = AnchorSet::new(
        &[Anchor::generate(*b"epoch 2026-10-01                ")
            .unwrap()
            .configuration()
            .clone()],
        limit,
    )
    .unwrap();
    let make = |policy| Moderator::generate(ENDPOINT, b"ctx".to_vec(), 8, policy, 60).unwrap();
    assert!(matches!(
        make(EndorsementPolicy::Required(set.clone())).accept_previous(set.clone()),
        Err(Error::Configuration(_))
    ));
    assert!(matches!(
        make(EndorsementPolicy::NotRequired).accept_previous(set),
        Err(Error::Configuration(_))
    ));
}
