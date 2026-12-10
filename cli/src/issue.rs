//! Redeem & Issue: a 1-RTT body-carried VOLE-ACT credential issuance request.
//!
//! Endorsements are multi-use: presenting one advances its per-Moderator show
//! counter in place (atomically with saving the pending issuance) without
//! deleting the endorsement row.

use anyhow::{Context, Result, bail};
use guac::{Endorsement as Token, PendingIssuance, protocol::CredentialResponse};

use crate::{
    Output, held, hex_id, http,
    remote::{Accepted, ModeratorDirectory},
    store::{self, Credential, Endorsement, Pending, PendingRow, Put, Store, Take},
};

pub fn issue(
    store: &mut Store,
    moderator: &str,
    directory: ModeratorDirectory,
    endorsement: Option<&Endorsement>,
    name: &str,
    out: &Output,
) -> Result<Credential> {
    let (request, pending, updated_secret) = match endorsement {
        None => {
            if !directory.endorsements.contains(&Accepted::NoEndorsement) {
                bail!(
                    "Moderator `{moderator}` requires an Anchor endorsement\nhint: run `guac endorsement request --anchor <name>`, then pass --endorsement"
                );
            }
            let config = directory.config_for(&Accepted::NoEndorsement)?;
            let (request, pending) = config
                .request_credential()
                .context("cannot build credential request")?;
            (request, pending, None)
        }
        Some(e) => {
            let accepted = directory
                .endorsements
                .iter()
                .find(|entry| matches!(entry, Accepted::VoleIhat { anchors, .. } if anchors.contains(&e.directory.anchor)))
                .with_context(|| {
                    format!(
                        "endorsement `{}` is from an Anchor key or epoch Moderator `{moderator}` does not accept",
                        e.id
                    )
                })?
                .clone();
            let config = directory.config_for(&accepted)?;
            let mut token = Token::from_storage_bytes(&e.secret, &e.directory.anchor.config()?)?;
            if token.remaining_presentations(&config) == 0 {
                bail!(
                    "endorsement `{}` has no remaining presentations for Moderator `{moderator}`\nhint: run `guac endorsement request --anchor {}` for a fresh endorsement",
                    e.id,
                    e.anchor
                );
            }
            let (request, pending) = token
                .present(&config)
                .context("cannot present endorsement")?;
            (request, pending, Some(token.to_storage_bytes()))
        }
    };
    let row = PendingRow {
        id: hex_id("op")?,
        record: Pending::Issuance {
            credential: name.to_owned(),
            moderator: moderator.to_owned(),
            directory,
            request: request.to_bytes(),
        },
        secret: pending.to_storage_bytes(),
        created_at: store::now(),
    };
    // Advance the endorsement show counter atomically with saving the request.
    let take = match (endorsement, &updated_secret) {
        (Some(e), Some(secret)) => Some(Take::AdvanceEndorsement(e, secret.as_slice())),
        _ => None,
    };
    store
        .transition(take, Some(Put::Pending(&row)))
        .context("cannot save the pending issuance; nothing was sent")?;
    out.progress("Redeeming with the Moderator…");
    finish(store, &row.id)
}

/// Sends the saved 1-RTT issuance request; stores the credential on success.
pub fn finish(store: &mut Store, id: &str) -> Result<Credential> {
    exchange(store, id).map_err(|e| held(id, e))
}

fn exchange(store: &mut Store, id: &str) -> Result<Credential> {
    let row = store.pending(id)?;
    let Pending::Issuance {
        credential,
        moderator,
        directory,
        request,
    } = &row.record
    else {
        bail!("`{id}` is not an issuance");
    };
    let response = http::request(
        "POST",
        &directory.issuance_uri,
        directory.access,
        &[format!("Content-Type: {}", guac::http::CREDENTIAL_REQUEST)],
        Some(request),
    )?;
    if response.head.status != 200 {
        bail!(
            "Moderator did not issue (HTTP {}): {}",
            response.head.status,
            String::from_utf8_lossy(&response.body).trim()
        );
    }
    guac::http::check_content_type(
        response.head.first("content-type").unwrap_or(""),
        guac::http::CREDENTIAL_RESPONSE,
    )
    .context("Moderator answered with the wrong media type")?;
    let issued = CredentialResponse::from_bytes(&response.body)?;
    let token = PendingIssuance::from_storage_bytes(&row.secret, &directory.config()?)?
        .finalize(&issued)
        .context("invalid issuance response")?;
    let credential = Credential {
        name: credential.clone(),
        moderator: moderator.clone(),
        directory: directory.clone(),
        secret: token.to_storage_bytes(),
        balance: token.balance(),
        created_at: store::now(),
    };
    store.transition(Some(Take::Pending(id)), Some(Put::Credential(&credential)))?;
    Ok(credential)
}
