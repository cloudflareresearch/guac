//! Redeem & Issue: 1-RTT `/issue` VOLE-ACT credential issuance.
//!
//! Endorsements are multi-use: presenting one advances its per-Moderator show
//! counter in place (atomically with saving the pending issuance) without
//! deleting the endorsement row.

use anyhow::{Context, Result, bail};
use guac::{Endorsement as Token, PendingIssuance, protocol::CredentialResponse};
use serde_json::json;

use crate::{
    ExchangeError, Output, discard_pending, hex_id, http, is_terminal_rejection,
    remote::{Accepted, ModeratorDirectory},
    store::{self, Credential, Endorsement, Pending, PendingRow, Put, Store, Take},
    unwrap_exchange,
};

pub fn issue(
    store: &mut Store,
    moderator: &str,
    mut directory: ModeratorDirectory,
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
                        "endorsement `{}` is from an Anchor key or issuance context Moderator `{moderator}` does not accept",
                        e.id
                    )
                })?;
            let config = directory.config_for(accepted)?;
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
    // Accepted Anchor sets are only needed while building the issuance request;
    // dropping them avoids duplicating ~62 KB per Anchor on every credential.
    directory.endorsements.clear();
    let body = serde_json::to_vec(&json!({
        "token": http::encode(request.token()),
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
    finish(store, &row)
}

/// Sends the saved issuance request; stores the credential on success.
pub fn finish(store: &mut Store, row: &PendingRow) -> Result<Credential> {
    unwrap_exchange(&row.id, exchange(store, row))
}

fn exchange(store: &mut Store, row: &PendingRow) -> std::result::Result<Credential, ExchangeError> {
    let Pending::Issuance {
        credential,
        moderator,
        directory,
        request,
    } = &row.record
    else {
        return Err(ExchangeError::Held(anyhow::anyhow!(
            "`{}` is not an issuance",
            row.id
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
    if is_terminal_rejection(response.head.status) {
        return Err(discard_pending(
            store,
            &row.id,
            anyhow::anyhow!(
                "Moderator rejected issuance (HTTP {}): {}",
                response.head.status,
                String::from_utf8_lossy(&response.body).trim()
            ),
        ));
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
        .transition(
            Some(Take::Pending(&row.id)),
            Some(Put::Credential(&credential)),
        )
        .map_err(ExchangeError::Held)?;
    Ok(credential)
}
