#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod anchor;
#[cfg(feature = "browser")]
pub mod browser;
mod client;
mod config;
mod error;
pub mod http;
mod moderator;
pub mod protocol;
pub mod storage;

#[cfg(feature = "browser")]
pub use {js_sys, wasm_bindgen};
pub use {url, vole_mole, zeroize};

pub use anchor::Anchor;
pub use client::{
    Credential, CredentialOutcome, Endorsement, PendingEndorsement, PendingIssuance,
    PendingPresentation, PresentError, UpdateError,
};
pub use config::{AnchorConfig, AnchorSet, EndorsementPolicy, ModeratorConfig};
pub use error::Error;
pub use moderator::{
    Acceptance, Issuance, IssuanceOutcome, Moderator, PresentationOutcome, UpdatePolicy,
    VerifiedPresentation, Verifier,
};
pub use protocol::{CredentialNullifier, EndorsementNullifier, RedemptionChallenge};
