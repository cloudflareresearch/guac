use thiserror::Error;

/// Failures at configuration, message, cryptographic, or storage boundaries.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    Configuration(&'static str),
    #[error("malformed message")]
    Malformed,
    #[error("unsupported protocol type {0:#06x}")]
    Unsupported(u16),
    #[error("configuration or challenge mismatch")]
    Mismatch,
    #[error("unknown or expired challenge")]
    Challenge,
    #[error("already consumed or recovery expired")]
    Replay,
    #[error("key or credential context retired")]
    Retired,
    #[error("invalid credit amount")]
    Amount,
    #[error("unknown or expired grant session")]
    Session,
    #[error("storage failure: {0}")]
    Storage(String),
    #[error("entropy unavailable")]
    Entropy,
    #[error("endorsement cryptography failed: {0}")]
    Endorsement(String),
    #[error("credential cryptography failed: {0}")]
    Credential(String),
}

// Upstream variants that need distinct caller action keep their own variant;
// the rest are cryptographic failures carried as text.
impl From<vole_mole::ihat::Error> for Error {
    fn from(error: vole_mole::ihat::Error) -> Self {
        match error {
            vole_mole::ihat::Error::ShowIndexOutOfRange => Self::Replay,
            vole_mole::ihat::Error::InvalidAnchorSet => Self::Configuration("invalid Anchor set"),
            vole_mole::ihat::Error::ZeroMaxShows => {
                Self::Configuration("invalid presentation limit")
            }
            vole_mole::ihat::Error::InvalidEncoding => Self::Malformed,
            other => Self::Endorsement(other.to_string()),
        }
    }
}

impl From<vole_mole::act::Error> for Error {
    fn from(error: vole_mole::act::Error) -> Self {
        match error {
            vole_mole::act::Error::InsufficientBalance | vole_mole::act::Error::ChangeOverflow => {
                Self::Amount
            }
            vole_mole::act::Error::WrongModerator => Self::Mismatch,
            vole_mole::act::Error::InvalidEncoding => Self::Malformed,
            other => Self::Credential(other.to_string()),
        }
    }
}
