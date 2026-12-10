use std::num::NonZeroU16;

use guac::{
    Anchor, AnchorSet, CredentialOutcome, EndorsementPolicy, IssuanceOutcome, Moderator,
    PendingPresentation, PresentationOutcome, UpdatePolicy, storage::MemoryStore,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let epoch = b"demo-epoch-1".to_vec();
    let anchor = Anchor::generate(epoch.clone())?;
    let second_anchor = Anchor::generate(epoch)?;
    let presentation_limit = NonZeroU16::new(2).expect("non-zero");
    let anchors = AnchorSet::new(
        &[
            anchor.configuration().clone(),
            second_anchor.configuration().clone(),
        ],
        presentation_limit,
    )?;
    let moderator = Moderator::generate(
        "https://moderator.example/",
        b"demo-credits-1".to_vec(),
        EndorsementPolicy::Required(anchors),
        60,
    )?;
    let verifier = moderator.verifier();
    let store = MemoryStore::default();

    // 1-RTT VOLE-IHAT endorsement issuance (stateless Anchor).
    let (endorsement_req, pending_endorsement) = anchor.configuration().request_endorsement()?;
    let endorsement_resp = anchor.issue(&endorsement_req)?;
    let mut endorsement = pending_endorsement.finalize(&endorsement_resp)?;

    // 2-RTT credential issuance:
    //   Client -- POST /issue (empty)           --> Moderator
    //   Client <-- 200 RedemptionChallenge      --- Moderator
    //   Client -- POST /issue CredentialRequest --> Moderator
    //   Client <-- 200 CredentialResponse       --- Moderator
    let redemption_challenge = moderator.redemption_challenge(0);
    let (cred_req, pending_issuance) =
        endorsement.present(moderator.configuration(), &redemption_challenge)?;
    let issuance_outcome = moderator.issue(&store, &cred_req, 8, 0)?;
    assert!(matches!(issuance_outcome, IssuanceOutcome::Issued(_)));
    let credential = pending_issuance.finalize(issuance_outcome.response())?;
    println!("issued credential balance: {}", credential.balance());

    // First presentation: immediate settlement + recovery on lost response.
    let binding = b"POST https://moderator.example/counter";
    let challenge = moderator.challenge(2, 1, binding, 0)?;
    let pending = credential.present(&challenge)?;
    // A client must persist this AND the original HTTP request before sending.
    let stored = pending.to_storage_bytes();
    let result = moderator.process(
        &store,
        pending.presentation(),
        2,
        1,
        binding,
        UpdatePolicy::Refund(1),
        0,
    )?;
    assert!(matches!(result, PresentationOutcome::Accepted(Some(_))));
    // Perform the protected operation only for Accepted.

    // Simulate a lost response. Recovery succeeds even after challenge expiry.
    let pending = PendingPresentation::from_storage_bytes(&stored, moderator.configuration())?;
    let recovered = moderator.process(
        &store,
        pending.presentation(),
        2,
        1,
        binding,
        UpdatePolicy::Consume,
        59,
    )?;
    assert!(matches!(recovered, PresentationOutcome::Recovered(Some(_))));
    let update = recovered.update().ok_or("missing settled update")?;
    let CredentialOutcome::Replaced(credential) = pending.finalize(update)? else {
        return Err("expected replacement credential".into());
    };
    println!(
        "balance after immediate settlement: {}",
        credential.balance()
    );

    // Second presentation: 2-stage Verifier + delayed hold / finalize_held.
    let binding2 = b"POST https://moderator.example/upload";
    let challenge2 = verifier.challenge(3, 1, binding2, 60)?;
    let pending2 = credential.present(&challenge2)?;
    let handle = pending2.recovery_handle();

    // Public verification does not need the Moderator's UOV secret key.
    let verified = verifier.verify(pending2.presentation(), 3, 1, binding2, 60)?;
    assert_eq!(verified.recovery_handle(), handle);

    // Hold the presentation while the protected operation runs.
    let held = moderator.hold(&store, pending2.presentation(), 3, 1, binding2, 60)?;
    assert!(matches!(held, PresentationOutcome::Accepted(None)));
    assert_eq!(moderator.recover(&store, &handle, 65)?, None);

    // Operation succeeded; finalize with a 2-credit refund (net spend 1).
    let final_update = moderator.finalize_held(&store, &handle, UpdatePolicy::Refund(2), 65)?;
    assert_eq!(
        moderator.recover(&store, &handle, 70)?,
        Some(final_update.clone())
    );
    match pending2.finalize(&final_update)? {
        CredentialOutcome::Replaced(credential) => {
            println!(
                "remaining credits after delayed settle: {}",
                credential.balance()
            )
        }
        CredentialOutcome::Consumed => println!("credential consumed"),
    }
    Ok(())
}
