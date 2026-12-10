//! Redeem & Issue: 2-POST `/issue` VOLE-ACT credential issuance.
//!
//! Endorsements are multi-use: presenting one advances its per-Moderator show
//! counter in place (atomically with saving the pending issuance) without
//! deleting the endorsement row.

use anyhow::{Context, Result, bail};
use guac::{
    Endorsement as Token, PendingIssuance, RedemptionChallenge, protocol::CredentialResponse,
};
use serde_json::json;

use crate::{
    Output, held, hex_id, http,
    remote::{Accepted, ModeratorDirectory},
    store::{self, Credential, Endorsement, Pending, PendingRow, Put, Store, Take},
};

fn fetch_redemption_challenge(directory: &ModeratorDirectory) -> Result<RedemptionChallenge> {
    let response = http::request(
        "POST",
        &directory.issuance_uri,
        directory.access,
        &[],
        Some(&[]),
    )?;
    if response.head.status != 200 {
        bail!(
            "Moderator did not return a redemption challenge (HTTP {}): {}",
            response.head.status,
            String::from_utf8_lossy(&response.body).trim()
        );
    }
    RedemptionChallenge::from_bytes(&response.body)
        .context("Moderator returned a malformed redemption challenge")
}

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
            let challenge = fetch_redemption_challenge(&directory)?;
            let (request, pending) = config
                .request_credential(&challenge)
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
            let challenge = fetch_redemption_challenge(&directory)?;
            let (request, pending) = token
                .present(&config, &challenge)
                .context("cannot present endorsement")?;
            (request, pending, Some(token.to_storage_bytes()))
        }
    };
    let body = serde_json::to_vec(&json!({
        "redemption": http::encode(request.redemption()),
        "issuance_request": http::encode(request.issuance()),
    }))?;
    let row = PendingRow {
        id: hex_id("op")?,
        record: Pending::Issuance {
            credential: name.to_owned(),
            moderator: moderator.to_owned(),
            directory,
            request: body,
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

enum ExchangeError {
    Discarded(anyhow::Error),
    Held(anyhow::Error),
}

/// Sends the saved issuance request; stores the credential on success.
pub fn finish(store: &mut Store, id: &str) -> Result<Credential> {
    match exchange(store, id) {
        Ok(credential) => Ok(credential),
        Err(ExchangeError::Discarded(e)) => Err(e),
        Err(ExchangeError::Held(e)) => Err(held(id, e)),
    }
}

fn exchange(store: &mut Store, id: &str) -> std::result::Result<Credential, ExchangeError> {
    let row = store.pending(id).map_err(ExchangeError::Held)?;
    let Pending::Issuance {
        credential,
        moderator,
        directory,
        request,
    } = &row.record
    else {
        return Err(ExchangeError::Held(anyhow::anyhow!(
            "`{id}` is not an issuance"
        )));
    };
    let response = http::request(
        "POST",
        &directory.issuance_uri,
        directory.access,
        &[
            format!("Content-Type: {}", guac::http::ISSUANCE_REQUEST),
            format!("Accept: {}", guac::http::ISSUANCE_RESPONSE),
        ],
        Some(request),
    )
    .map_err(ExchangeError::Held)?;
    if (400..500).contains(&response.head.status) {
        let _ = store.transition(Some(Take::Pending(id)), None);
        return Err(ExchangeError::Discarded(anyhow::anyhow!(
            "Moderator rejected issuance (HTTP {}): {}",
            response.head.status,
            String::from_utf8_lossy(&response.body).trim()
        )));
    }
    if response.head.status != 200 {
        return Err(ExchangeError::Held(anyhow::anyhow!(
            "Moderator did not issue (HTTP {}): {}",
            response.head.status,
            String::from_utf8_lossy(&response.body).trim()
        )));
    }
    guac::http::check_content_type(
        response.head.first("content-type").unwrap_or(""),
        guac::http::ISSUANCE_RESPONSE,
    )
    .context("Moderator answered with the wrong media type")
    .map_err(ExchangeError::Held)?;
    let issued = CredentialResponse::from_bytes(&response.body)
        .map_err(|e| ExchangeError::Held(e.into()))?;
    let config = directory.config().map_err(ExchangeError::Held)?;
    let token = PendingIssuance::from_storage_bytes(&row.secret, &config)
        .map_err(|e| ExchangeError::Held(e.into()))?
        .finalize(&issued)
        .context("invalid issuance response")
        .map_err(ExchangeError::Held)?;
    let credential = Credential {
        name: credential.clone(),
        moderator: moderator.clone(),
        directory: directory.clone(),
        secret: token.to_storage_bytes(),
        balance: token.balance(),
        created_at: store::now(),
    };
    store
        .transition(Some(Take::Pending(id)), Some(Put::Credential(&credential)))
        .map_err(ExchangeError::Held)?;
    Ok(credential)
}
