mod support;

use std::num::NonZeroU16;

use guac::{
    AnchorConfig, AnchorSet, Credential, CredentialNullifier, CredentialOutcome, Endorsement,
    EndorsementNullifier, EndorsementPolicy, Error, IssuanceOutcome, Moderator, ModeratorConfig,
    PendingEndorsement, PendingIssuance, PendingPresentation, PresentationOutcome, UpdatePolicy,
    VerifiedPresentation, Verifier,
    http::SpendChallenge,
    protocol::{
        CredentialChallenge, CredentialPresentation, CredentialRequest, CredentialResponse,
        CredentialUpdate, EndorsementRequest, EndorsementResponse, NO_ENDORSEMENT, RecoveryHandle,
        RedemptionChallenge, VOLE_IHAT,
    },
    storage::{IssuanceRecord, MemoryStore, PresentationRecord, Redeemed, Spent, Store},
    vole_mole,
};
use sha2::{Digest, Sha256};

fn corpus() -> support::Corpus {
    serde_json::from_str(include_str!("vectors/transcripts.json")).expect("vector corpus")
}

fn bytes(hex: &str) -> Vec<u8> {
    hex::decode(hex).expect("hex bytes")
}

fn array<const N: usize>(hex: &str) -> [u8; N] {
    bytes(hex).try_into().expect("fixed length")
}

fn put_vector(out: &mut Vec<u8>, value: &[u8]) {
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

fn act_context(config: &ModeratorConfig) -> vole_mole::act::Context {
    let mut input = b"guac-vole-act-ctx-iss-v1".to_vec();
    input.extend_from_slice(&config.key_id());
    put_vector(&mut input, config.credential_context());
    Sha256::digest(&input)[..vole_mole::act::CTX_BYTES]
        .try_into()
        .expect("SHA-256 is 32 bytes")
}

fn anchor_configs(case: &support::Transcript) -> Vec<AnchorConfig> {
    case.anchors
        .iter()
        .map(|anchor| AnchorConfig::new(&array(&anchor.public_key), bytes(&anchor.epoch)).unwrap())
        .collect()
}

fn configuration(case: &support::Transcript) -> ModeratorConfig {
    let endorsements = if case.anchors.is_empty() {
        EndorsementPolicy::NotRequired
    } else {
        let anchors = anchor_configs(case);
        let limit = NonZeroU16::new(case.presentation_limit).expect("non-zero presentation limit");
        EndorsementPolicy::Required(AnchorSet::new(&anchors, limit).unwrap())
    };
    ModeratorConfig::new(
        &case.endpoint,
        &array(&case.moderator_public),
        bytes(&case.credential_context),
        endorsements,
        case.retention_seconds.parse().unwrap(),
    )
    .unwrap()
}

fn issuance(case: &support::Transcript) -> CredentialRequest {
    CredentialRequest::from_bytes(&bytes(&case.issuance_request)).unwrap()
}

fn setup(case: &support::Transcript) -> (Moderator, MemoryStore) {
    let moderator = Moderator::new(&array(&case.moderator_secret), configuration(case)).unwrap();
    (moderator, MemoryStore::default())
}

const OPERATION: &[u8] = b"operation-1";

#[test]
fn moderator_seed_restores_key_and_verifier_challenges() {
    let original = Moderator::generate(
        "https://moderator.example/",
        b"credits-1".to_vec(),
        EndorsementPolicy::NotRequired,
        60,
    )
    .unwrap();
    let seed = original.to_secret_bytes();
    let restored = Moderator::from_secret(
        &seed,
        "https://moderator.example/",
        b"credits-1".to_vec(),
        EndorsementPolicy::NotRequired,
        60,
    )
    .unwrap();
    assert_eq!(restored.to_secret_bytes(), seed);
    assert_eq!(
        restored.configuration().public_key(),
        original.configuration().public_key()
    );
    let verifier = Verifier::from_secret(
        &original.verifier().to_secret_bytes(),
        original.configuration().clone(),
    );
    assert_eq!(
        restored.redemption_challenge(100),
        original.redemption_challenge(100)
    );
    assert_eq!(
        restored.challenge(2, 1, OPERATION, 100).unwrap(),
        original.challenge(2, 1, OPERATION, 100).unwrap()
    );
    assert_eq!(
        verifier.challenge(2, 1, OPERATION, 100).unwrap(),
        original.challenge(2, 1, OPERATION, 100).unwrap()
    );
    let mut wrong_seed = seed.clone();
    wrong_seed[0] ^= 1;
    assert!(matches!(
        Moderator::new(&wrong_seed, original.configuration().clone()),
        Err(Error::Mismatch)
    ));
}

#[test]
fn checked_in_transcripts_verify_and_finalize() {
    let corpus = corpus();
    assert_eq!(corpus.version, 3);
    assert_eq!(corpus.mole_revision, support::MOLE_REV);

    for case in corpus.cases {
        let (moderator, store) = setup(&case);
        let verifier = moderator.verifier();
        let config = moderator.configuration();

        if let (
            Some(req_hex),
            Some(resp_hex),
            Some(pending_hex),
            Some(initial_hex),
            Some(after_hex),
        ) = (
            &case.endorsement_request,
            &case.endorsement_response,
            &case.pending_endorsement,
            &case.endorsement_storage_initial,
            &case.endorsement_storage_after_present,
        ) {
            let ereq = EndorsementRequest::from_bytes(&bytes(req_hex)).unwrap();
            assert_eq!(ereq.to_bytes(), bytes(req_hex));
            let eresp = EndorsementResponse::from_bytes(&bytes(resp_hex)).unwrap();
            assert_eq!(eresp.to_bytes(), bytes(resp_hex));

            let anchors = anchor_configs(&case);
            let mut issuing_index = None;
            for (idx, anchor_cfg) in anchors.iter().enumerate() {
                if let Ok(endorsement) =
                    Endorsement::from_storage_bytes(&bytes(initial_hex), anchor_cfg)
                {
                    assert!(issuing_index.replace(idx).is_none());
                    assert_eq!(endorsement.remaining_presentations(config), 2);
                }
            }
            let issuing_index = issuing_index.expect("exactly one issuing Anchor");
            let issuing_cfg = &anchors[issuing_index];
            let other_cfg = &anchors[1 - issuing_index];

            // Non-issuing Anchor rejects both initial and post-present storage.
            assert!(Endorsement::from_storage_bytes(&bytes(initial_hex), other_cfg).is_err());
            assert!(Endorsement::from_storage_bytes(&bytes(after_hex), other_cfg).is_err());

            // PendingEndorsement restores and finalizes against the captured response.
            let pending_e =
                PendingEndorsement::from_storage_bytes(&bytes(pending_hex), issuing_cfg).unwrap();
            let finalized_e = pending_e.finalize(&eresp).unwrap();
            assert_eq!(finalized_e.remaining_presentations(config), 2);

            // Post-present Endorsement reflects the decremented remaining count.
            let after_e = Endorsement::from_storage_bytes(&bytes(after_hex), issuing_cfg).unwrap();
            assert_eq!(after_e.remaining_presentations(config), 1);
        }

        // Raw vole_mole::act cross-check on issuance_state_raw & credential_raw.
        let act_pk = vole_mole::act::PublicKey::new(&array(&case.moderator_public));
        let act_ctx = act_context(config);
        let raw_pending =
            vole_mole::act::PendingToken::from_bytes(&bytes(&case.issuance_state_raw)).unwrap();
        let raw_token = raw_pending
            .finalize_issue(&act_pk, &act_ctx, &bytes(&case.issuance_response))
            .unwrap();
        assert_eq!(raw_token.to_bytes().as_slice(), bytes(&case.credential_raw));
        assert_eq!(raw_token.balance(), Some(8));

        // RedemptionChallenge wire roundtrip and Moderator derivation check.
        let redemption_challenge =
            RedemptionChallenge::from_bytes(&bytes(&case.redemption_challenge)).unwrap();
        assert_eq!(
            redemption_challenge.to_bytes(),
            bytes(&case.redemption_challenge)
        );
        assert_eq!(redemption_challenge, moderator.redemption_challenge(100));

        // Issuance wire roundtrip and idempotent Moderator::issue recovery.
        let request = issuance(&case);
        assert_eq!(request.to_bytes(), bytes(&case.issuance_request));
        let stored_response =
            CredentialResponse::from_bytes(&bytes(&case.issuance_response)).unwrap();
        assert_eq!(stored_response.to_bytes(), bytes(&case.issuance_response));

        let pending_issuance =
            PendingIssuance::from_storage_bytes(&bytes(&case.issuance_state), config).unwrap();
        assert!(pending_issuance.binds(&request));
        assert_eq!(
            pending_issuance
                .finalize(&stored_response)
                .unwrap()
                .balance(),
            8
        );

        let first = moderator.issue(&store, &request, 8, 100).unwrap();
        assert!(matches!(first, IssuanceOutcome::Issued(_)));
        let pending_issuance =
            PendingIssuance::from_storage_bytes(&bytes(&case.issuance_state), config).unwrap();
        assert_eq!(
            pending_issuance
                .finalize(first.response())
                .unwrap()
                .balance(),
            8
        );

        let second = moderator.issue(&store, &request, 8, 105).unwrap();
        if case.anchors.is_empty() {
            assert!(matches!(second, IssuanceOutcome::Issued(_)));
        } else {
            assert_eq!(second, IssuanceOutcome::Recovered(first.response().clone()));
            // Different issuance with the same show_index=0 redemption nullifier -> Error::Replay.
            let anchors = anchor_configs(&case);
            let initial_hex = case.endorsement_storage_initial.as_ref().unwrap();
            let mut endorsement = anchors
                .iter()
                .find_map(|cfg| Endorsement::from_storage_bytes(&bytes(initial_hex), cfg).ok())
                .unwrap();
            let (other_req, _) = endorsement.present(config, &redemption_challenge).unwrap();
            assert_ne!(other_req.to_bytes(), request.to_bytes());
            assert!(matches!(
                moderator.issue(&store, &other_req, 8, 105),
                Err(Error::Replay)
            ));
        }

        // Credential & PendingPresentation storage + raw vole_mole::act refund cross-check.
        let credential =
            Credential::from_storage_bytes(&bytes(&case.credential_storage), config).unwrap();
        assert_eq!(credential.balance(), 8);

        let spend_header = SpendChallenge::parse(&case.spend_challenge_header, None).unwrap();
        assert_eq!(spend_header.to_string(), case.spend_challenge_header);
        let presentation_challenge =
            CredentialChallenge::from_bytes(&bytes(&case.presentation_challenge)).unwrap();
        assert_eq!(
            presentation_challenge.to_bytes(),
            bytes(&case.presentation_challenge)
        );
        assert_eq!(
            spend_header.to_credential_challenge(config).unwrap(),
            presentation_challenge
        );
        assert_eq!(
            verifier.challenge(2, 1, OPERATION, 100).unwrap(),
            presentation_challenge
        );

        let pending =
            PendingPresentation::from_storage_bytes(&bytes(&case.pending_presentation), config)
                .unwrap();
        assert_eq!(pending.presentation().to_bytes(), bytes(&case.presentation));
        let update = CredentialUpdate::from_bytes(&bytes(&case.update)).unwrap();
        assert_eq!(update.to_bytes(), bytes(&case.update));

        if let Some(balance) = &case.expected_balance {
            let raw_spend =
                vole_mole::act::PendingSpend::from_bytes(&bytes(&case.presentation_state_raw))
                    .unwrap();
            let raw_next = raw_spend
                .finalize_spend(&act_pk, &act_ctx, &bytes(&case.update))
                .unwrap();
            assert_eq!(raw_next.balance().unwrap().to_string(), *balance);
        }

        match pending.finalize(&update).unwrap() {
            CredentialOutcome::Replaced(credential) => assert_eq!(
                Some(credential.balance().to_string()),
                case.expected_balance
            ),
            CredentialOutcome::Consumed => assert!(case.expected_balance.is_none()),
        }

        // Immediate Moderator::process + recovery after challenge window expiry.
        let presentation = CredentialPresentation::from_bytes(&bytes(&case.presentation)).unwrap();
        let policy = if case.expected_balance.is_some() {
            UpdatePolicy::Refund(1)
        } else {
            UpdatePolicy::Consume
        };
        let result = moderator
            .process(&store, &presentation, 2, 1, OPERATION, policy, 100)
            .unwrap();
        assert!(matches!(result, PresentationOutcome::Accepted(Some(_))));

        let recovered = moderator
            .process(
                &store,
                &presentation,
                2,
                1,
                OPERATION,
                UpdatePolicy::Consume,
                159,
            )
            .unwrap();
        assert!(matches!(recovered, PresentationOutcome::Recovered(Some(_))));
        assert_eq!(result.update(), recovered.update());

        let pending =
            PendingPresentation::from_storage_bytes(&bytes(&case.pending_presentation), config)
                .unwrap();
        match pending.finalize(recovered.update().unwrap()).unwrap() {
            CredentialOutcome::Replaced(credential) => assert_eq!(
                Some(credential.balance().to_string()),
                case.expected_balance
            ),
            CredentialOutcome::Consumed => assert!(case.expected_balance.is_none()),
        }

        // 2-stage Verifier::verify + Moderator::hold + Moderator::finalize_held on a fresh store.
        let held_store = MemoryStore::default();
        let verified = verifier
            .verify(&presentation, 2, 1, OPERATION, 100)
            .unwrap();
        let handle = verified.recovery_handle();
        let rt_verified =
            VerifiedPresentation::from_trusted_bytes(&verified.to_trusted_bytes(), config).unwrap();
        assert_eq!(rt_verified.nullifier(), verified.nullifier());

        let held = moderator
            .hold(&held_store, &presentation, 2, 1, OPERATION, 100)
            .unwrap();
        assert_eq!(held, PresentationOutcome::Accepted(None));
        assert_eq!(moderator.recover(&held_store, &handle, 105).unwrap(), None);

        let settled = moderator
            .finalize_held(&held_store, &handle, policy, 105)
            .unwrap();
        assert_eq!(
            moderator
                .finalize_held(&held_store, &handle, UpdatePolicy::Consume, 110)
                .unwrap(),
            settled
        );
        assert_eq!(
            moderator.recover(&held_store, &handle, 159).unwrap(),
            Some(settled.clone())
        );

        let pending =
            PendingPresentation::from_storage_bytes(&bytes(&case.pending_presentation), config)
                .unwrap();
        match pending.finalize(&settled).unwrap() {
            CredentialOutcome::Replaced(credential) => assert_eq!(
                Some(credential.balance().to_string()),
                case.expected_balance
            ),
            CredentialOutcome::Consumed => assert!(case.expected_balance.is_none()),
        }
    }
}

#[test]
#[cfg(not(target_os = "emscripten"))]
fn racing_presentations_authorize_once() {
    let case = &corpus().cases[0];
    let (moderator, store) = setup(case);
    let presentation = CredentialPresentation::from_bytes(&bytes(&case.presentation)).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    moderator
                        .process(
                            &store,
                            &presentation,
                            2,
                            1,
                            OPERATION,
                            UpdatePolicy::Refund(1),
                            100,
                        )
                        .unwrap()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    let accepted = results
        .iter()
        .filter(|result| matches!(result, PresentationOutcome::Accepted(_)))
        .count();
    assert_eq!(accepted, 1);
    assert_eq!(results[0].update(), results[1].update());
}

#[test]
fn recovery_survives_store_restart_but_not_retention() {
    let case = &corpus().cases[0];
    let (moderator, store) = setup(case);
    let presentation = CredentialPresentation::from_bytes(&bytes(&case.presentation)).unwrap();
    let result = moderator
        .process(
            &store,
            &presentation,
            2,
            1,
            OPERATION,
            UpdatePolicy::Refund(1),
            100,
        )
        .unwrap();
    let (nullifier, _) = moderator.verifier().parse(&presentation).unwrap();
    let Some(Spent::Retained(stored)) = store.presentation(&nullifier).unwrap() else {
        panic!("retained record");
    };
    let stored = stored.to_bytes();
    let restored = MemoryStore::default();
    let record = PresentationRecord::from_bytes(&stored).unwrap();
    assert!(
        restored
            .insert_presentation(nullifier, &record)
            .unwrap()
            .is_none()
    );
    let process = |now| {
        moderator.process(
            &restored,
            &presentation,
            2,
            1,
            OPERATION,
            UpdatePolicy::Consume,
            now,
        )
    };
    let recovered = process(131).unwrap();
    assert!(matches!(recovered, PresentationOutcome::Recovered(_)));
    assert_eq!(recovered.update(), result.update());
    // Retention ends at 160; the nullifier stays recorded.
    assert!(matches!(process(160), Err(Error::Replay)));
    assert!(matches!(process(1_000), Err(Error::Replay)));
}

#[test]
fn recovery_handle_is_lookup_only() {
    let case = &corpus().cases[0];
    let (moderator, store) = setup(case);
    let config = moderator.configuration();
    let pending =
        PendingPresentation::from_storage_bytes(&bytes(&case.pending_presentation), config)
            .unwrap();
    let handle = RecoveryHandle::from_bytes(&pending.recovery_handle().to_bytes()).unwrap();
    // Nothing recorded: unavailable, and recovery records nothing.
    assert!(matches!(
        moderator.recover(&store, &handle, 100),
        Err(Error::Replay)
    ));
    assert!(store.presentation(&handle.nullifier()).unwrap().is_none());

    let result = moderator
        .process(
            &store,
            pending.presentation(),
            2,
            1,
            OPERATION,
            UpdatePolicy::Refund(1),
            100,
        )
        .unwrap();
    assert_eq!(
        moderator.recover(&store, &handle, 159).unwrap().as_ref(),
        result.update()
    );
    assert!(matches!(
        moderator.recover(&store, &handle, 160),
        Err(Error::Replay)
    ));

    let mut wrong = handle.to_bytes();
    *wrong.last_mut().unwrap() ^= 1;
    let wrong = RecoveryHandle::from_bytes(&wrong).unwrap();
    assert!(matches!(
        moderator.recover(&store, &wrong, 100),
        Err(Error::Replay)
    ));

    let mut foreign = handle.to_bytes();
    foreign[0] ^= 1;
    let foreign = RecoveryHandle::from_bytes(&foreign).unwrap();
    assert!(matches!(
        moderator.recover(&store, &foreign, 100),
        Err(Error::Mismatch)
    ));
}

#[test]
fn redemption_challenges_cover_one_to_two_windows_and_reject_wrong_type() {
    let case = &corpus().cases[0];
    let (moderator, store) = setup(case);
    let request = issuance(case);

    // Captured at 100 in window 3; accepted in windows 3 and 4 (90..=149).
    assert!(moderator.prepare_issuance(&request, 8, 90).is_ok());
    assert!(moderator.prepare_issuance(&request, 8, 149).is_ok());
    assert!(matches!(
        moderator.prepare_issuance(&request, 8, 150),
        Err(Error::Endorsement(_))
    ));
    assert!(matches!(
        moderator.prepare_issuance(&request, 8, 89),
        Err(Error::Endorsement(_))
    ));
    assert!(matches!(
        moderator.issue(&store, &request, 8, 150),
        Err(Error::Endorsement(_))
    ));
    assert!(matches!(
        moderator.issue(&store, &request, 8, 149),
        Ok(IssuanceOutcome::Issued(_))
    ));

    // Wrong endorsement_type in RedemptionChallenge is rejected with Error::Mismatch.
    let anchors = anchor_configs(case);
    let endorsement_hex = case.endorsement_storage_initial.as_ref().unwrap();
    let mut endorsement =
        Endorsement::from_storage_bytes(&bytes(endorsement_hex), &anchors[0]).unwrap();
    let wrong_for_ihat = RedemptionChallenge::from_parts(NO_ENDORSEMENT, &[0; 32]).unwrap();
    assert!(matches!(
        endorsement.present(moderator.configuration(), &wrong_for_ihat),
        Err(Error::Mismatch)
    ));

    let unendorsed = &corpus().cases[2];
    let (unendorsed_mod, _) = setup(unendorsed);
    let wrong_for_none = RedemptionChallenge::from_parts(VOLE_IHAT, &[0; 32]).unwrap();
    assert!(matches!(
        unendorsed_mod
            .configuration()
            .request_credential(&wrong_for_none),
        Err(Error::Mismatch)
    ));
}

#[test]
fn request_bound_challenges_cover_one_to_two_windows() {
    let case = &corpus().cases[2];
    let (moderator, _) = setup(case);
    let presentation = CredentialPresentation::from_bytes(&bytes(&case.presentation)).unwrap();
    let verify = |now| moderator.verify(&presentation, 2, 1, OPERATION, now);
    // Captured at 100 in window 3; accepted in windows 3 and 4 (90..=149).
    assert!(verify(90).is_ok());
    assert!(verify(149).is_ok());
    assert!(verify(150).is_err());
    assert!(verify(89).is_err());
    assert!(matches!(
        moderator.verify(&presentation, 2, 0, OPERATION, 100),
        Err(Error::Credential(_))
    ));
    assert!(matches!(
        moderator.verify(&presentation, 3, 1, OPERATION, 100),
        Err(Error::Mismatch)
    ));
}

#[test]
fn invalid_update_preserves_pending_state() {
    let case = &corpus().cases[0];
    let config = configuration(case);
    let pending =
        PendingPresentation::from_storage_bytes(&bytes(&case.pending_presentation), &config)
            .unwrap();
    let mut corrupt = bytes(&case.update);
    *corrupt.last_mut().unwrap() ^= 1;
    let corrupt = CredentialUpdate::from_bytes(&corrupt).unwrap();
    let failure = pending.finalize(&corrupt).unwrap_err();
    assert_eq!(
        failure.pending.presentation().to_bytes(),
        bytes(&case.presentation)
    );
    let valid = CredentialUpdate::from_bytes(&bytes(&case.update)).unwrap();
    assert!(matches!(
        failure.pending.finalize(&valid),
        Ok(CredentialOutcome::Replaced(_))
    ));
}

#[test]
fn wrong_binding_and_changed_replay_are_rejected() {
    let case = &corpus().cases[0];
    let (moderator, store) = setup(case);
    let presentation = CredentialPresentation::from_bytes(&bytes(&case.presentation)).unwrap();
    let process = |presentation, binding: &[u8]| {
        moderator.process(
            &store,
            presentation,
            2,
            1,
            binding,
            UpdatePolicy::Refund(1),
            100,
        )
    };
    assert!(process(&presentation, b"another-operation").is_err());
    assert!(process(&presentation, b"").is_err());
    assert!(matches!(
        process(&presentation, OPERATION),
        Ok(PresentationOutcome::Accepted(Some(_)))
    ));
    let mut changed = presentation.to_bytes();
    *changed.last_mut().unwrap() ^= 1;
    let changed = CredentialPresentation::from_bytes(&changed).unwrap();
    assert!(process(&changed, OPERATION).is_err());
}

#[test]
fn rejected_update_policy_does_not_record_a_spend() {
    let case = &corpus().cases[0];
    let (moderator, store) = setup(case);
    let presentation = CredentialPresentation::from_bytes(&bytes(&case.presentation)).unwrap();
    let process = |credits| {
        moderator.process(
            &store,
            &presentation,
            2,
            1,
            OPERATION,
            UpdatePolicy::Refund(credits),
            100,
        )
    };
    assert!(matches!(process(4), Err(Error::Amount)));
    assert!(matches!(
        process(1),
        Ok(PresentationOutcome::Accepted(Some(_)))
    ));
}

#[test]
fn credential_storage_cannot_change_destination_or_context() {
    let case = &corpus().cases[2];
    let config = ModeratorConfig::new(
        "https://other.example/",
        &array(&case.moderator_public),
        bytes(&case.credential_context),
        EndorsementPolicy::NotRequired,
        60,
    )
    .unwrap();
    assert!(matches!(
        Credential::from_storage_bytes(&bytes(&case.credential_storage), &config),
        Err(Error::Mismatch)
    ));
    let config = ModeratorConfig::new(
        &case.endpoint,
        &array(&case.moderator_public),
        b"next-context".to_vec(),
        EndorsementPolicy::NotRequired,
        60,
    )
    .unwrap();
    assert!(matches!(
        PendingPresentation::from_storage_bytes(&bytes(&case.pending_presentation), &config),
        Err(Error::Mismatch)
    ));
}

#[test]
fn endorsement_policy_changes_do_not_change_credential_identity() {
    let case = &corpus().cases[0];
    let config = ModeratorConfig::new(
        &case.endpoint,
        &array(&case.moderator_public),
        bytes(&case.credential_context),
        EndorsementPolicy::NotRequired,
        120,
    )
    .unwrap();
    assert!(Credential::from_storage_bytes(&bytes(&case.credential_storage), &config).is_ok());
    assert!(
        PendingPresentation::from_storage_bytes(&bytes(&case.pending_presentation), &config)
            .is_ok()
    );
}

#[test]
fn restored_credentials_follow_credit_bounds() {
    let case = &corpus().cases[2];
    let (moderator, _) = setup(case);
    // Spend > balance (9 > 8), and balance + max_top_up overflow u64.
    for (spend, max_top_up) in [(9, 0), (0, u64::MAX)] {
        let challenge = moderator.challenge(spend, max_top_up, b"", 100).unwrap();
        let credential = Credential::from_storage_bytes(
            &bytes(&case.credential_storage),
            moderator.configuration(),
        )
        .unwrap();
        // Rejected locally: typed, and the credential comes back unspent.
        let failure = credential.present(&challenge).unwrap_err();
        assert!(matches!(failure.error, Error::Amount));
        let valid = moderator.challenge(2, 1, OPERATION, 100).unwrap();
        assert!(failure.credential.present(&valid).is_ok());
    }
}

#[test]
fn redemption_binds_the_ordered_anchor_set() {
    let case = &corpus().cases[0];
    let (moderator, store) = setup(case);
    let mut anchors = anchor_configs(case);
    let endorsement_hex = case.endorsement_storage_initial.as_ref().unwrap();
    let mut endorsement =
        Endorsement::from_storage_bytes(&bytes(endorsement_hex), &anchors[0]).unwrap();
    anchors.reverse();
    let limit = NonZeroU16::new(case.presentation_limit).unwrap();
    let reversed = ModeratorConfig::new(
        &case.endpoint,
        &array(&case.moderator_public),
        bytes(&case.credential_context),
        EndorsementPolicy::Required(AnchorSet::new(&anchors, limit).unwrap()),
        60,
    )
    .unwrap();
    let challenge = moderator.redemption_challenge(100);
    let (request, _) = endorsement.present(&reversed, &challenge).unwrap();
    assert!(matches!(
        moderator.issue(&store, &request, 8, 100),
        Err(Error::Endorsement(_))
    ));
    let valid = issuance(case);
    assert!(moderator.issue(&store, &valid, 8, 100).is_ok());
}

#[derive(Default)]
struct FailingStore {
    memory: MemoryStore,
    fail: std::sync::atomic::AtomicBool,
}

impl FailingStore {
    fn check(&self) -> Result<(), Error> {
        if self.fail.swap(false, std::sync::atomic::Ordering::SeqCst) {
            Err(Error::Storage("simulated commit failure".into()))
        } else {
            Ok(())
        }
    }
}

impl Store for FailingStore {
    fn redemption(&self, id: &EndorsementNullifier) -> Result<Option<Redeemed>, Error> {
        self.memory.redemption(id)
    }

    fn insert_redemption(
        &self,
        id: EndorsementNullifier,
        record: &IssuanceRecord,
    ) -> Result<Option<Redeemed>, Error> {
        self.check()?;
        self.memory.insert_redemption(id, record)
    }

    fn presentation(&self, nullifier: &CredentialNullifier) -> Result<Option<Spent>, Error> {
        self.memory.presentation(nullifier)
    }

    fn insert_presentation(
        &self,
        nullifier: CredentialNullifier,
        record: &PresentationRecord,
    ) -> Result<Option<Spent>, Error> {
        self.check()?;
        self.memory.insert_presentation(nullifier, record)
    }

    fn settle_presentation(
        &self,
        nullifier: &CredentialNullifier,
        update: &CredentialUpdate,
    ) -> Result<Option<Spent>, Error> {
        self.check()?;
        self.memory.settle_presentation(nullifier, update)
    }
}

#[test]
fn failed_commits_release_nothing_and_can_be_retried() {
    let case = &corpus().cases[0];
    let (moderator, _) = setup(case);
    let store = FailingStore::default();
    let request = issuance(case);
    store.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        moderator.issue(&store, &request, 8, 100),
        Err(Error::Storage(_))
    ));
    assert!(matches!(
        moderator.issue(&store, &request, 8, 100),
        Ok(IssuanceOutcome::Issued(_))
    ));
    let presentation = CredentialPresentation::from_bytes(&bytes(&case.presentation)).unwrap();
    let process = || {
        moderator.process(
            &store,
            &presentation,
            2,
            1,
            OPERATION,
            UpdatePolicy::Refund(1),
            100,
        )
    };
    store.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(process(), Err(Error::Storage(_))));
    assert!(matches!(
        process(),
        Ok(PresentationOutcome::Accepted(Some(_)))
    ));
}
