//! Browser client bindings. Secret storage and HTTP remain the host's responsibility.
//!
//! Protocol messages travel in HTTP request/response bodies with the media types
//! returned by `endorsementRequestType()`, `issuanceRequestType()`,
//! `presentationRequestType()`, and `finalizeRequestType()`; spend challenges
//! arrive in `Mole-Spend-Challenge`.
//!
//! Errors are `Error` objects whose `code` is an `ErrorCode`.
//!
//! Treat stored snapshots as secrets. Do not reuse consumed state or share it
//! across tabs or workers.
//!
//! Every call is synchronous and CPU-bound: run the module in a Web Worker and
//! reuse configurations.

use std::num::NonZeroU16;

use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::{Error, http, protocol};

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
/** `Error.code` values; keep in step with `code` in browser.rs. */
export type ErrorCode = 'configuration' | 'malformed' | 'unsupported' | 'mismatch'
  | 'challenge' | 'replay' | 'retired' | 'amount' | 'session' | 'storage' | 'entropy'
  | 'endorsement' | 'credential' | 'consumed' | 'missing';
export type PresentationOutcome = { kind: 'replaced'; credential: Credential } | { kind: 'consumed' };
"#;

fn code(error: &Error) -> &'static str {
    match error {
        Error::Configuration(_) => "configuration",
        Error::Malformed => "malformed",
        Error::Unsupported(_) => "unsupported",
        Error::Mismatch => "mismatch",
        Error::Challenge => "challenge",
        Error::Replay => "replay",
        Error::Retired => "retired",
        Error::Amount => "amount",
        Error::Session => "session",
        Error::Storage(_) => "storage",
        Error::Entropy => "entropy",
        Error::Endorsement(_) => "endorsement",
        Error::Credential(_) => "credential",
    }
}

fn js_error(message: &str, code: &str) -> JsValue {
    let error = js_sys::Error::new(message);
    // Setting a data property on a fresh Error object cannot fail.
    let _ = js_sys::Reflect::set(&error, &"code".into(), &code.into());
    error.into()
}

impl From<Error> for JsValue {
    fn from(error: Error) -> Self {
        js_error(&error.to_string(), code(&error))
    }
}

fn outcome(kind: &str, value: Option<(&str, JsValue)>) -> JsValue {
    let object = js_sys::Object::new();
    // Setting data properties on a fresh plain object cannot fail.
    let _ = js_sys::Reflect::set(&object, &"kind".into(), &kind.into());
    if let Some((key, value)) = value {
        let _ = js_sys::Reflect::set(&object, &key.into(), &value);
    }
    object.into()
}

fn consumed(what: &str) -> JsValue {
    js_error(&format!("{what} already consumed"), "consumed")
}

fn public_key<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], Error> {
    bytes
        .try_into()
        .map_err(|_| Error::Configuration("public key length"))
}

/// Takes ownership of wasm-bindgen's input copy so it is wiped on every path.
fn secret(bytes: Vec<u8>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes)
}

/// Overwrites the Wasm shadow stack below the caller with volatile zeros so
/// moved-from secret structs do not linger in linear memory.
#[inline(never)]
fn scrub_stack() {
    let mut pad = Zeroizing::new([0u8; 4096]);
    std::hint::black_box(&mut pad);
}

#[inline(never)]
fn with_scrub<T>(f: impl FnOnce() -> T) -> T {
    let out = f();
    scrub_stack();
    out
}

/// `Content-Type` of endorsement issuance requests.
#[wasm_bindgen(js_name = endorsementRequestType)]
pub fn endorsement_request_type() -> String {
    http::ENDORSEMENT_REQUEST.into()
}

/// `Content-Type` of Moderator `/issue` requests.
#[wasm_bindgen(js_name = issuanceRequestType)]
pub fn issuance_request_type() -> String {
    http::ISSUANCE_REQUEST.into()
}

/// `Content-Type` of Moderator `/present` requests.
#[wasm_bindgen(js_name = presentationRequestType)]
pub fn presentation_request_type() -> String {
    http::PRESENTATION_AND_UPDATE.into()
}

/// `Content-Type` of Moderator `/finalize` requests.
#[wasm_bindgen(js_name = finalizeRequestType)]
pub fn finalize_request_type() -> String {
    http::FINALIZE.into()
}

fn ihat_context(bytes: &[u8]) -> Result<vole_mole::ihat::Context, Error> {
    bytes
        .try_into()
        .map_err(|_| Error::Configuration("issuance context length"))
}

#[wasm_bindgen]
pub struct AnchorConfig(crate::AnchorConfig);

#[wasm_bindgen]
impl AnchorConfig {
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8], issuance_context: &[u8]) -> Result<AnchorConfig, JsValue> {
        Ok(Self(crate::AnchorConfig::new(
            public_key(key)?,
            ihat_context(issuance_context)?,
        )))
    }

    /// Starts a 1-RTT endorsement issuance request with this Anchor.
    #[wasm_bindgen(js_name = requestEndorsement)]
    pub fn request_endorsement(&self) -> Result<PendingEndorsement, JsValue> {
        with_scrub(|| {
            let (request, pending) = self.0.request_endorsement()?;
            Ok(PendingEndorsement {
                config: self.0.clone(),
                request,
                pending: Some(pending.to_storage_bytes()),
            })
        })
    }
}

#[wasm_bindgen]
pub struct ModeratorConfig(crate::ModeratorConfig);

#[wasm_bindgen]
impl ModeratorConfig {
    #[wasm_bindgen(js_name = withoutEndorsement)]
    pub fn without_endorsement(
        endpoint: &str,
        key: &[u8],
        context: Vec<u8>,
        initial_balance: u64,
        retention: u64,
    ) -> Result<ModeratorConfig, JsValue> {
        Ok(Self(crate::ModeratorConfig::new(
            endpoint,
            public_key(key)?,
            context,
            initial_balance,
            crate::EndorsementPolicy::NotRequired,
            retention,
        )?))
    }

    /// Anchor keys are concatenated VOLE-IHAT public keys in their advertised order.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = withEndorsements)]
    pub fn with_endorsements(
        endpoint: &str,
        key: &[u8],
        context: Vec<u8>,
        initial_balance: u64,
        retention: u64,
        anchor_keys: &[u8],
        issuance_context: &[u8],
        presentation_limit: u16,
    ) -> Result<ModeratorConfig, JsValue> {
        let (keys, remainder) = anchor_keys.as_chunks::<{ vole_mole::ihat::VERIFY_KEY_BYTES }>();
        if !remainder.is_empty() {
            return Err(Error::Configuration("Anchor public key length").into());
        }
        if keys.len() > usize::from(u16::MAX) {
            return Err(Error::Configuration("Anchor configuration too large").into());
        }
        let ctx_iss = ihat_context(issuance_context)?;
        let presentation_limit = NonZeroU16::new(presentation_limit)
            .ok_or(Error::Configuration("presentation limit"))?;
        let anchors: Vec<_> = keys
            .iter()
            .map(|key| crate::AnchorConfig::new(key, ctx_iss))
            .collect();
        let policy = crate::EndorsementPolicy::Required(crate::AnchorSet::new(
            &anchors,
            presentation_limit,
        )?);
        Ok(Self(crate::ModeratorConfig::new(
            endpoint,
            public_key(key)?,
            context,
            initial_balance,
            policy,
            retention,
        )?))
    }

    /// The Moderator endpoint URL.
    #[wasm_bindgen(getter)]
    pub fn endpoint(&self) -> String {
        self.0.endpoint().to_string()
    }

    /// The Moderator's ASCII-serialized origin.
    #[wasm_bindgen(getter)]
    pub fn origin(&self) -> String {
        self.0.origin().to_owned()
    }

    /// Initial balance published for new Credentials under this key.
    #[wasm_bindgen(getter, js_name = initialBalance)]
    pub fn initial_balance(&self) -> u64 {
        self.0.initial_balance()
    }

    /// Starts credential issuance for a Moderator whose policy is `NotRequired`.
    #[wasm_bindgen(js_name = requestCredential)]
    pub fn request_credential(&self) -> Result<PendingIssuance, JsValue> {
        with_scrub(|| {
            let (request, pending) = self.0.request_credential()?;
            Ok(PendingIssuance {
                config: self.0.clone(),
                request,
                pending: Some(pending.to_storage_bytes()),
            })
        })
    }
}

#[wasm_bindgen]
pub struct PendingEndorsement {
    config: crate::AnchorConfig,
    request: protocol::EndorsementRequest,
    pending: Option<Zeroizing<Vec<u8>>>,
}

#[wasm_bindgen]
impl PendingEndorsement {
    /// The request body; send it with `endorsementRequestType()`.
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> Vec<u8> {
        self.request.to_bytes()
    }

    /// A wrong `Content-Type` or malformed body retains this pending state; an
    /// invalid cryptographic response consumes it.
    pub fn finalize(
        &mut self,
        response: &[u8],
        content_type: &str,
    ) -> Result<Endorsement, JsValue> {
        with_scrub(|| {
            http::check_content_type(content_type, http::ENDORSEMENT_RESPONSE)?;
            let response = protocol::EndorsementResponse::from_bytes(response)?;
            let bytes = self
                .pending
                .take()
                .ok_or_else(|| consumed("endorsement issuance"))?;
            let pending = crate::PendingEndorsement::from_storage_bytes(&bytes, &self.config)?;
            Ok(Endorsement(Some(pending.finalize(&response)?)))
        })
    }

    #[wasm_bindgen(js_name = toStorageBytes)]
    pub fn to_storage_bytes(&self) -> Result<Uint8Array, JsValue> {
        let bytes = self
            .pending
            .as_ref()
            .ok_or_else(|| consumed("endorsement issuance"))?;
        Ok(Uint8Array::from(bytes.as_slice()))
    }

    #[wasm_bindgen(js_name = fromStorageBytes)]
    pub fn from_storage_bytes(
        bytes: Vec<u8>,
        original_request: &[u8],
        configuration: &AnchorConfig,
    ) -> Result<PendingEndorsement, JsValue> {
        with_scrub(|| {
            let bytes = secret(bytes);
            let request = protocol::EndorsementRequest::from_bytes(original_request)?;
            let pending = crate::PendingEndorsement::from_storage_bytes(&bytes, &configuration.0)?;
            Ok(Self {
                config: configuration.0.clone(),
                request,
                pending: Some(pending.to_storage_bytes()),
            })
        })
    }
}

/// Multi-use endorsement; `present` updates its per-Moderator show counter in place.
#[wasm_bindgen]
pub struct Endorsement(Option<crate::Endorsement>);

impl Endorsement {
    fn endorsement(&self) -> Result<&crate::Endorsement, JsValue> {
        self.0.as_ref().ok_or_else(|| consumed("endorsement"))
    }

    fn endorsement_mut(&mut self) -> Result<&mut crate::Endorsement, JsValue> {
        self.0.as_mut().ok_or_else(|| consumed("endorsement"))
    }
}

#[wasm_bindgen]
impl Endorsement {
    /// How many more times this endorsement may be presented to `configuration`.
    #[wasm_bindgen(js_name = remainingPresentations)]
    pub fn remaining_presentations(&self, configuration: &ModeratorConfig) -> Result<u16, JsValue> {
        Ok(self
            .endorsement()?
            .remaining_presentations(&configuration.0))
    }

    /// Presents this endorsement to `configuration` (1-RTT, non-interactive).
    /// Advances its show counter only on success and keeps the endorsement usable
    /// for remaining shows.
    pub fn present(&mut self, configuration: &ModeratorConfig) -> Result<PendingIssuance, JsValue> {
        with_scrub(|| {
            let (request, pending) = self.endorsement_mut()?.present(&configuration.0)?;
            Ok(PendingIssuance {
                config: configuration.0.clone(),
                request,
                pending: Some(pending.to_storage_bytes()),
            })
        })
    }

    #[wasm_bindgen(js_name = toStorageBytes)]
    pub fn to_storage_bytes(&self) -> Result<Uint8Array, JsValue> {
        with_scrub(|| {
            let bytes = self.endorsement()?.to_storage_bytes();
            Ok(Uint8Array::from(bytes.as_slice()))
        })
    }

    #[wasm_bindgen(js_name = fromStorageBytes)]
    pub fn from_storage_bytes(
        bytes: Vec<u8>,
        configuration: &AnchorConfig,
    ) -> Result<Endorsement, JsValue> {
        with_scrub(|| {
            let bytes = secret(bytes);
            Ok(Self(Some(crate::Endorsement::from_storage_bytes(
                &bytes,
                &configuration.0,
            )?)))
        })
    }
}

/// Emptied by `finalize` once the response header and body framing validate.
#[wasm_bindgen]
pub struct PendingIssuance {
    config: crate::ModeratorConfig,
    request: protocol::CredentialRequest,
    pending: Option<Zeroizing<Vec<u8>>>,
}

#[wasm_bindgen]
impl PendingIssuance {
    /// Binary `CredentialRequest` bytes (used with `fromStorageBytes`).
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> Vec<u8> {
        self.request.to_bytes()
    }

    /// JSON `/issue` request body; send it with `issuanceRequestType()`.
    #[wasm_bindgen(getter, js_name = requestJson)]
    pub fn request_json(&self) -> String {
        format!(
            "{{\"token\":\"{}\",\"issuance_request\":\"{}\"}}",
            http::encode_base64url(self.request.token()),
            http::encode_base64url(self.request.issuance()),
        )
    }

    /// A wrong `Content-Type` or malformed body retains this pending state; an
    /// invalid cryptographic response consumes it.
    pub fn finalize(&mut self, response: &[u8], content_type: &str) -> Result<Credential, JsValue> {
        with_scrub(|| {
            http::check_content_type(content_type, http::ISSUANCE_RESPONSE)?;
            let response = protocol::CredentialResponse::from_bytes(response)?;
            let bytes = self.pending.take().ok_or_else(|| consumed("issuance"))?;
            let pending = crate::PendingIssuance::from_storage_bytes(&bytes, &self.config)?;
            Ok(Credential(Some(pending.finalize(&response)?)))
        })
    }

    #[wasm_bindgen(js_name = toStorageBytes)]
    pub fn to_storage_bytes(&self) -> Result<Uint8Array, JsValue> {
        let bytes = self.pending.as_ref().ok_or_else(|| consumed("issuance"))?;
        Ok(Uint8Array::from(bytes.as_slice()))
    }

    #[wasm_bindgen(js_name = fromStorageBytes)]
    pub fn from_storage_bytes(
        bytes: Vec<u8>,
        original_request: &[u8],
        configuration: &ModeratorConfig,
    ) -> Result<PendingIssuance, JsValue> {
        with_scrub(|| {
            let bytes = secret(bytes);
            let request = protocol::CredentialRequest::from_bytes(original_request)?;
            let pending = crate::PendingIssuance::from_storage_bytes(&bytes, &configuration.0)?;
            if !pending.binds(&request) {
                return Err(Error::Mismatch.into());
            }
            Ok(Self {
                config: configuration.0.clone(),
                request,
                pending: Some(pending.to_storage_bytes()),
            })
        })
    }
}

/// Emptied only by a successful `present` or `presentChallenge`.
#[wasm_bindgen]
pub struct Credential(Option<crate::Credential>);

impl Credential {
    fn credential(&self) -> Result<&crate::Credential, JsValue> {
        self.0.as_ref().ok_or_else(|| consumed("credential"))
    }

    fn present_with(
        &mut self,
        challenge: &protocol::CredentialChallenge,
    ) -> Result<PendingPresentation, JsValue> {
        with_scrub(|| {
            let credential = self.0.take().ok_or_else(|| consumed("credential"))?;
            let config = credential.configuration().clone();
            match credential.present(challenge) {
                Ok(pending) => Ok(PendingPresentation::new(config, pending)),
                Err(failure) => {
                    self.0 = Some(failure.credential);
                    Err(failure.error.into())
                }
            }
        })
    }
}

#[wasm_bindgen]
impl Credential {
    #[wasm_bindgen(getter)]
    pub fn balance(&self) -> Result<u64, JsValue> {
        Ok(self.credential()?.balance())
    }

    /// Answers a `Mole-Spend-Challenge` header value. Consumes this credential
    /// only on success; on error it stays usable.
    pub fn present(
        &mut self,
        mole_spend_challenge: &str,
        origin_base: Option<String>,
    ) -> Result<PendingPresentation, JsValue> {
        let base = origin_base
            .as_deref()
            .map(url::Url::parse)
            .transpose()
            .map_err(|_| Error::Malformed)?;
        let spend_challenge = http::SpendChallenge::parse(mole_spend_challenge, base.as_ref())?;
        let challenge =
            spend_challenge.to_credential_challenge(self.credential()?.configuration())?;
        self.present_with(&challenge)
    }

    /// Answers a raw binary `CredentialChallenge`. Consumes this credential
    /// only on success; on error it stays usable.
    #[wasm_bindgen(js_name = presentChallenge)]
    pub fn present_challenge(
        &mut self,
        challenge_bytes: &[u8],
    ) -> Result<PendingPresentation, JsValue> {
        let challenge = protocol::CredentialChallenge::from_bytes(challenge_bytes)?;
        self.present_with(&challenge)
    }

    #[wasm_bindgen(js_name = toStorageBytes)]
    pub fn to_storage_bytes(&self) -> Result<Uint8Array, JsValue> {
        with_scrub(|| {
            let bytes = self.credential()?.to_storage_bytes();
            Ok(Uint8Array::from(bytes.as_slice()))
        })
    }

    #[wasm_bindgen(js_name = fromStorageBytes)]
    pub fn from_storage_bytes(
        bytes: Vec<u8>,
        configuration: &ModeratorConfig,
    ) -> Result<Credential, JsValue> {
        with_scrub(|| {
            let bytes = secret(bytes);
            Ok(Self(Some(crate::Credential::from_storage_bytes(
                &bytes,
                &configuration.0,
            )?)))
        })
    }
}

#[wasm_bindgen]
pub struct PendingPresentation {
    config: crate::ModeratorConfig,
    pending: Option<Zeroizing<Vec<u8>>>,
    presentation: Vec<u8>,
    spend: u64,
    max_top_up: u64,
    recovery_handle: Vec<u8>,
}

impl PendingPresentation {
    fn new(config: crate::ModeratorConfig, pending: crate::PendingPresentation) -> Self {
        let storage = pending.to_storage_bytes();
        let presentation = pending.presentation().to_bytes();
        let spend = pending.spend();
        let max_top_up = pending.max_top_up();
        let recovery_handle = pending.recovery_handle().to_bytes();
        Self {
            config,
            pending: Some(storage),
            presentation,
            spend,
            max_top_up,
            recovery_handle,
        }
    }

    fn storage(&self) -> Result<&Zeroizing<Vec<u8>>, JsValue> {
        self.pending
            .as_ref()
            .ok_or_else(|| consumed("presentation"))
    }
}

#[wasm_bindgen]
impl PendingPresentation {
    /// Raw `CredentialPresentation` bytes.
    #[wasm_bindgen(getter)]
    pub fn presentation(&self) -> Result<Vec<u8>, JsValue> {
        self.storage()?;
        Ok(self.presentation.clone())
    }

    /// Unpadded base64url encoding of `presentation`, for JSON `/present` bodies.
    #[wasm_bindgen(getter, js_name = presentationBase64Url)]
    pub fn presentation_base64url(&self) -> Result<String, JsValue> {
        self.storage()?;
        Ok(http::encode_base64url(&self.presentation))
    }

    #[wasm_bindgen(getter)]
    pub fn spend(&self) -> Result<u64, JsValue> {
        self.storage()?;
        Ok(self.spend)
    }

    #[wasm_bindgen(getter, js_name = maxTopUp)]
    pub fn max_top_up(&self) -> Result<u64, JsValue> {
        self.storage()?;
        Ok(self.max_top_up)
    }

    /// Raw `RecoveryHandle` bytes for recovering the recorded update.
    #[wasm_bindgen(getter, js_name = recoveryHandle)]
    pub fn recovery_handle(&self) -> Result<Vec<u8>, JsValue> {
        self.storage()?;
        Ok(self.recovery_handle.clone())
    }

    /// Finalizes the presentation with the update body. Success consumes this
    /// pending state; failure, including a missing update, retains it.
    #[wasm_bindgen(unchecked_return_type = "PresentationOutcome")]
    pub fn finalize(
        &mut self,
        update: Option<Vec<u8>>,
        content_type: Option<String>,
    ) -> Result<JsValue, JsValue> {
        with_scrub(|| {
            let Some(bytes) = update else {
                return Err(js_error(
                    "response carries no credential update; pending state retained",
                    "missing",
                ));
            };
            if let Some(ct) = content_type.as_deref() {
                http::check_content_type(ct, http::UPDATE)?;
            }
            let update = protocol::CredentialUpdate::from_bytes(&bytes)?;
            let storage = self
                .pending
                .take()
                .ok_or_else(|| consumed("presentation"))?;
            let pending = crate::PendingPresentation::from_storage_bytes(&storage, &self.config)?;
            match pending.finalize(&update) {
                Ok(crate::CredentialOutcome::Replaced(credential)) => Ok(outcome(
                    "replaced",
                    Some(("credential", Credential(Some(credential)).into())),
                )),
                Ok(crate::CredentialOutcome::Consumed) => Ok(outcome("consumed", None)),
                Err(error) => {
                    self.pending = Some(storage);
                    Err(error.error.into())
                }
            }
        })
    }

    #[wasm_bindgen(js_name = toStorageBytes)]
    pub fn to_storage_bytes(&self) -> Result<Uint8Array, JsValue> {
        let bytes = self.storage()?;
        Ok(Uint8Array::from(bytes.as_slice()))
    }

    #[wasm_bindgen(js_name = fromStorageBytes)]
    pub fn from_storage_bytes(
        bytes: Vec<u8>,
        configuration: &ModeratorConfig,
    ) -> Result<PendingPresentation, JsValue> {
        with_scrub(|| {
            let bytes = secret(bytes);
            let pending = crate::PendingPresentation::from_storage_bytes(&bytes, &configuration.0)?;
            Ok(Self::new(configuration.0.clone(), pending))
        })
    }
}
