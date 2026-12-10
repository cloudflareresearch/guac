#![cfg(not(target_family = "wasm"))]

use std::{num::NonZeroU16, sync::LazyLock};

use guac::{
    Anchor, AnchorSet, Credential, CredentialOutcome, Endorsement, EndorsementPolicy, Error,
    IssuanceOutcome, Moderator, PendingPresentation, PresentationOutcome, UpdatePolicy,
    protocol::{CredentialPresentation, CredentialResponse, CredentialUpdate},
    storage::{MemoryStore, Store},
    vole_mole,
};
use proptest::prelude::*;

struct Fixtures {
    anchors: [Anchor; 2],
    mod_a: Moderator,
    mod_b: Moderator,
    mod_unendorsed: Moderator,
}

static FIXTURES: LazyLock<Fixtures> = LazyLock::new(|| {
    let a0 = Anchor::from_secret(
        &[1; vole_mole::ihat::SECRET_KEY_BYTES],
        b"prop-epoch".to_vec(),
    )
    .unwrap();
    let a1 = Anchor::from_secret(
        &[2; vole_mole::ihat::SECRET_KEY_BYTES],
        b"prop-epoch".to_vec(),
    )
    .unwrap();
    let set = AnchorSet::new(
        &[a0.configuration().clone(), a1.configuration().clone()],
        NonZeroU16::new(2).unwrap(),
    )
    .unwrap();
    let mod_a = Moderator::from_secret(
        &[10; vole_mole::act::SECRET_KEY_BYTES],
        "https://mod-a.example/",
        b"prop-ctx".to_vec(),
        EndorsementPolicy::Required(set.clone()),
        60,
    )
    .unwrap();
    let mod_b = Moderator::from_secret(
        &[11; vole_mole::act::SECRET_KEY_BYTES],
        "https://mod-b.example/",
        b"prop-ctx".to_vec(),
        EndorsementPolicy::Required(set),
        60,
    )
    .unwrap();
    let mod_unendorsed = Moderator::from_secret(
        &[12; vole_mole::act::SECRET_KEY_BYTES],
        "https://mod-u.example/",
        b"prop-ctx".to_vec(),
        EndorsementPolicy::NotRequired,
        60,
    )
    .unwrap();
    Fixtures {
        anchors: [a0, a1],
        mod_a,
        mod_b,
        mod_unendorsed,
    }
});

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 8,
        failure_persistence: Some(Box::new(
            proptest::test_runner::FileFailurePersistence::WithSource("proptest-regressions"),
        )),
        ..ProptestConfig::default()
    })]

    #[test]
    fn endorse_multishow_and_cross_moderator_unlinkability(
        anchor_idx in 0usize..2,
        initial_a0 in 1u64..1000,
        initial_a1 in 1u64..1000,
        initial_b0 in 1u64..1000,
        now in 0u64..1_000_000,
    ) {
        let f = &*FIXTURES;
        let anchor = &f.anchors[anchor_idx];
        let store_a = MemoryStore::default();
        let store_b = MemoryStore::default();

        // 1-RTT endorsement issuance.
        let (ereq, epending) = anchor.configuration().request_endorsement().unwrap();
        let eresp = anchor.issue(&ereq).unwrap();
        let mut endorsement = epending.finalize(&eresp).unwrap();
        prop_assert_eq!(endorsement.remaining_presentations(f.mod_a.configuration()), 2);
        prop_assert_eq!(endorsement.remaining_presentations(f.mod_b.configuration()), 2);

        // Wrong endorsement_type challenge is rejected without advancing show count.
        let wrong_ch = f.mod_unendorsed.redemption_challenge(now);
        prop_assert!(matches!(
            endorsement.present(f.mod_a.configuration(), &wrong_ch),
            Err(Error::Mismatch)
        ));
        prop_assert_eq!(endorsement.remaining_presentations(f.mod_a.configuration()), 2);

        // Show 0 at Moderator A + idempotent retry.
        let ch_a = f.mod_a.redemption_challenge(now);
        let (req0, pend0) = endorsement.present(f.mod_a.configuration(), &ch_a).unwrap();
        let out0 = f.mod_a.issue(&store_a, &req0, initial_a0, now).unwrap();
        prop_assert!(matches!(out0, IssuanceOutcome::Issued(_)));
        let retry0 = f.mod_a.issue(&store_a, &req0, initial_a0, now + 10).unwrap();
        prop_assert_eq!(retry0, IssuanceOutcome::Recovered(out0.response().clone()));
        let cred0 = pend0.finalize(out0.response()).unwrap();
        prop_assert_eq!(cred0.balance(), initial_a0);
        prop_assert_eq!(endorsement.remaining_presentations(f.mod_a.configuration()), 1);

        // Storage roundtrip preserves per-Moderator show count.
        let mut endorsement = Endorsement::from_storage_bytes(
            &endorsement.to_storage_bytes(),
            anchor.configuration(),
        ).unwrap();
        prop_assert_eq!(endorsement.remaining_presentations(f.mod_a.configuration()), 1);

        // Show 1 at Moderator A: rejected 2 windows later (stale), accepted in next window (window - 1);
        // show 2 is rejected locally with Error::Replay.
        let (req1, pend1) = endorsement.present(f.mod_a.configuration(), &ch_a).unwrap();
        prop_assert!(matches!(
            f.mod_a.prepare_issuance(&req1, initial_a1, now + 60),
            Err(Error::Endorsement(_))
        ));
        let out1 = f.mod_a.issue(&store_a, &req1, initial_a1, now + 30).unwrap();
        prop_assert!(matches!(out1, IssuanceOutcome::Issued(_)));
        prop_assert_eq!(pend1.finalize(out1.response()).unwrap().balance(), initial_a1);
        prop_assert_eq!(endorsement.remaining_presentations(f.mod_a.configuration()), 0);
        prop_assert!(matches!(
            endorsement.present(f.mod_a.configuration(), &ch_a),
            Err(Error::Replay)
        ));

        // Same endorsement works at Moderator B (late-binding) with unlinkable nullifier.
        let ch_b = f.mod_b.redemption_challenge(now);
        let (req_b, pend_b) = endorsement.present(f.mod_b.configuration(), &ch_b).unwrap();
        let prep_b = f.mod_b.prepare_issuance(&req_b, initial_b0, now).unwrap();
        let nf_b = prep_b.replay_id().unwrap();
        prop_assert!(store_a.redemption(&nf_b).unwrap().is_none());
        let out_b = f.mod_b.issue(&store_b, &req_b, initial_b0, now).unwrap();
        prop_assert_eq!(pend_b.finalize(out_b.response()).unwrap().balance(), initial_b0);
    }

    #[test]
    fn spend_refund_headroom_and_delayed_settlement(
        initial in 1u64..10_000,
        now in 0u64..1_000_000,
        steps in prop::collection::vec(
            (any::<u16>(), any::<u16>(), any::<u16>(),
             prop::collection::vec(any::<u8>(), 0..33), 0u64..=30, any::<bool>()),
            1..4,
        ),
    ) {
        let f = &*FIXTURES;
        let moderator = &f.mod_unendorsed;
        let verifier = moderator.verifier();
        let config = moderator.configuration();
        let retention = config.result_retention_seconds();
        let store = MemoryStore::default();

        let rch = moderator.redemption_challenge(now);
        let (req, pending) = config.request_credential(&rch).unwrap();
        let out = moderator.issue(&store, &req, initial, now).unwrap();
        let resp = CredentialResponse::from_bytes(&out.response().to_bytes()).unwrap();
        let mut credential = pending.finalize(&resp).unwrap();
        let mut balance = initial;
        prop_assert_eq!(credential.balance(), balance);

        let mut now = now;
        for (raw_spend, raw_top_up, raw_refund, binding, delay, delayed) in steps {
            // Spend > balance is rejected locally and returns the credential unspent.
            let over_spend = moderator.challenge(balance + 1, 0, &binding, now).unwrap();
            let err = credential.present(&over_spend).unwrap_err();
            prop_assert!(matches!(err.error, Error::Amount));
            credential = err.credential;

            // Headroom overflow (balance + max_top_up > u64::MAX) is rejected locally when balance > 0.
            if balance > 0 {
                let over_headroom = moderator
                    .challenge(0, u64::MAX - balance + 1, &binding, now)
                    .unwrap();
                let err = credential.present(&over_headroom).unwrap_err();
                prop_assert!(matches!(err.error, Error::Amount));
                credential = err.credential;
            }

            let spend = u64::from(raw_spend) % (balance + 1);
            let max_top_up = u64::from(raw_top_up);
            let refund = u64::from(raw_refund) % (spend + max_top_up + 1);

            credential =
                Credential::from_storage_bytes(&credential.to_storage_bytes(), config).unwrap();
            let challenge = verifier.challenge(spend, max_top_up, &binding, now).unwrap();
            let pending = credential.present(&challenge).unwrap();
            let pending =
                PendingPresentation::from_storage_bytes(&pending.to_storage_bytes(), config)
                    .unwrap();
            let presentation =
                CredentialPresentation::from_bytes(&pending.presentation().to_bytes()).unwrap();
            let handle = pending.recovery_handle();

            // Wrong binding fails verification before committing anything.
            let mut wrong_binding = binding.clone();
            wrong_binding.push(0);
            prop_assert!(matches!(
                verifier.verify(&presentation, spend, max_top_up, &wrong_binding, now + delay),
                Err(Error::Credential(_))
            ));

            let committed_update = if delayed {
                let held = moderator
                    .hold(&store, &presentation, spend, max_top_up, &binding, now + delay)
                    .unwrap();
                prop_assert_eq!(held, PresentationOutcome::Accepted(None));
                prop_assert_eq!(moderator.recover(&store, &handle, now + delay).unwrap(), None);

                // Refund exceeding spend + max_top_up fails without settling.
                prop_assert!(matches!(
                    moderator.finalize_held(
                        &store,
                        &handle,
                        UpdatePolicy::Refund(spend + max_top_up + 1),
                        now + delay,
                    ),
                    Err(Error::Amount)
                ));

                let update = moderator
                    .finalize_held(&store, &handle, UpdatePolicy::Refund(refund), now + delay)
                    .unwrap();
                // Idempotent retry returns the same update even under another policy.
                let retry = moderator
                    .finalize_held(&store, &handle, UpdatePolicy::Consume, now + delay)
                    .unwrap();
                prop_assert_eq!(&retry, &update);
                prop_assert_eq!(
                    moderator.recover(&store, &handle, now + delay + retention - 1).unwrap(),
                    Some(update.clone())
                );
                update
            } else {
                // Racing immediate settlements authorize exactly once.
                let barrier = std::sync::Barrier::new(2);
                let outcomes = std::thread::scope(|scope| {
                    let handles: Vec<_> = (0..2)
                        .map(|_| {
                            scope.spawn(|| {
                                barrier.wait();
                                moderator
                                    .process(
                                        &store,
                                        &presentation,
                                        spend,
                                        max_top_up,
                                        &binding,
                                        UpdatePolicy::Refund(refund),
                                        now + delay,
                                    )
                                    .unwrap()
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().unwrap())
                        .collect::<Vec<_>>()
                });
                prop_assert_eq!(
                    outcomes
                        .iter()
                        .filter(|o| matches!(o, PresentationOutcome::Accepted(Some(_))))
                        .count(),
                    1
                );
                prop_assert_eq!(outcomes[0].update(), outcomes[1].update());
                outcomes[0].update().unwrap().clone()
            };

            // Retention deadline expires recovery.
            prop_assert!(matches!(
                moderator.recover(&store, &handle, now + delay + retention),
                Err(Error::Replay)
            ));

            let update = CredentialUpdate::from_bytes(&committed_update.to_bytes()).unwrap();
            let CredentialOutcome::Replaced(next) = pending.finalize(&update).unwrap() else {
                panic!("expected replacement credential");
            };
            balance = balance - spend + refund;
            prop_assert_eq!(next.balance(), balance);
            credential = next;
            now += delay + retention;
        }

        // Final consume.
        let challenge = verifier.challenge(balance, 0, b"consume", now).unwrap();
        let pending = credential.present(&challenge).unwrap();
        let accepted = moderator
            .process(
                &store,
                pending.presentation(),
                balance,
                0,
                b"consume",
                UpdatePolicy::Consume,
                now,
            )
            .unwrap();
        prop_assert!(matches!(accepted, PresentationOutcome::Accepted(Some(_))));
        let recovered = moderator
            .process(
                &store,
                pending.presentation(),
                balance,
                0,
                b"consume",
                UpdatePolicy::Refund(0),
                now,
            )
            .unwrap();
        prop_assert!(matches!(recovered, PresentationOutcome::Recovered(Some(_))));
        prop_assert_eq!(recovered.update(), accepted.update());
        prop_assert!(matches!(
            pending.finalize(recovered.update().unwrap()).unwrap(),
            CredentialOutcome::Consumed
        ));
    }
}
