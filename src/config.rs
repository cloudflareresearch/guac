use std::{collections::HashSet, num::NonZeroU16, sync::Arc};

use url::Url;

use crate::{
    Error,
    protocol::{NO_ENDORSEMENT, VOLE_IHAT, digest, put_vector},
};

/// Authenticated Anchor key and its 16-octet VOLE-IHAT issuance context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorConfig {
    pub(crate) key: Arc<vole_mole::ihat::VerifyKey>,
    pub(crate) key_id: [u8; 32],
    pub(crate) issuance_context: vole_mole::ihat::Context,
}

impl AnchorConfig {
    /// Constructs an Anchor configuration for a VOLE-IHAT verification key and
    /// 16-octet issuance context.
    pub fn new(
        public_key: &[u8; vole_mole::ihat::VERIFY_KEY_BYTES],
        issuance_context: vole_mole::ihat::Context,
    ) -> Self {
        Self {
            key: Arc::new(vole_mole::ihat::VerifyKey::new(public_key)),
            key_id: digest(public_key),
            issuance_context,
        }
    }

    pub fn public_key(&self) -> &[u8; vole_mole::ihat::VERIFY_KEY_BYTES] {
        self.key.as_bytes()
    }

    /// `SHA-256(public_key)` (`token_key_id` per Privacy Pass / MOLE Endorsement).
    pub fn key_id(&self) -> [u8; 32] {
        self.key_id
    }

    /// Least-significant octet of `key_id` (`truncated_token_key_id`).
    pub fn truncated_key_id(&self) -> u8 {
        self.key_id[31]
    }

    pub fn issuance_context(&self) -> &vole_mole::ihat::Context {
        &self.issuance_context
    }
}

/// An ordered, nonempty set of distinct Anchor keys sharing an issuance context
/// and per-Moderator presentation limit.
#[derive(Clone, Debug)]
pub struct AnchorSet {
    pub(crate) keys: Arc<[Arc<vole_mole::ihat::VerifyKey>]>,
    pub(crate) issuance_context: vole_mole::ihat::Context,
    pub(crate) presentation_limit: NonZeroU16,
}

impl AnchorSet {
    pub fn new(anchors: &[AnchorConfig], presentation_limit: NonZeroU16) -> Result<Self, Error> {
        let first = anchors
            .first()
            .ok_or(Error::Configuration("empty Anchor set"))?;
        if anchors.len() > usize::from(u16::MAX) {
            return Err(Error::Configuration("Anchor set too large"));
        }
        let mut keys = Vec::with_capacity(anchors.len());
        let mut seen = HashSet::with_capacity(anchors.len());
        for anchor in anchors {
            if anchor.issuance_context != first.issuance_context
                || !seen.insert(anchor.public_key())
            {
                return Err(Error::Configuration(
                    "mixed issuance contexts or duplicate Anchor keys",
                ));
            }
            keys.push(Arc::clone(&anchor.key));
        }
        // Also ensure vole-mole's UOV key digests are distinct.
        vole_mole::ihat::AnchorSet::new(keys.iter().map(Arc::as_ref))?;
        Ok(Self {
            keys: keys.into(),
            issuance_context: first.issuance_context,
            presentation_limit,
        })
    }

    pub fn issuance_context(&self) -> &vole_mole::ihat::Context {
        &self.issuance_context
    }

    pub fn presentation_limit(&self) -> NonZeroU16 {
        self.presentation_limit
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub(crate) fn ihat_anchors(&self) -> vole_mole::ihat::AnchorSet<'_> {
        vole_mole::ihat::AnchorSet::new(self.keys.iter().map(Arc::as_ref))
            .expect("validated in AnchorSet::new")
    }
}

/// The endorsement requirement for this Moderator configuration.
#[derive(Clone, Debug)]
pub enum EndorsementPolicy {
    Required(AnchorSet),
    NotRequired,
}

impl EndorsementPolicy {
    pub(crate) fn protocol_type(&self) -> u16 {
        match self {
            Self::Required(_) => VOLE_IHAT,
            Self::NotRequired => NO_ENDORSEMENT,
        }
    }
}

/// Authenticated public configuration for one Moderator key and context.
#[derive(Clone, Debug)]
pub struct ModeratorConfig {
    pub(crate) endpoint: Url,
    pub(crate) origin: String,
    pub(crate) key: Arc<vole_mole::act::VerifyKey>,
    pub(crate) key_id: [u8; 32],
    pub(crate) context: Vec<u8>,
    pub(crate) initial_balance: u64,
    pub(crate) endorsements: EndorsementPolicy,
    pub(crate) retention: u64,
}

impl ModeratorConfig {
    pub fn new(
        endpoint: &str,
        public_key: &[u8; vole_mole::act::VERIFY_KEY_BYTES],
        context: Vec<u8>,
        initial_balance: u64,
        endorsements: EndorsementPolicy,
        result_retention_seconds: u64,
    ) -> Result<Self, Error> {
        if endpoint.len() > usize::from(u16::MAX) {
            return Err(Error::Configuration("Moderator endpoint length"));
        }
        let endpoint =
            Url::parse(endpoint).map_err(|_| Error::Configuration("Moderator endpoint"))?;
        // Loopback HTTP is potentially trustworthy (W3C Secure Contexts §3.2)
        // and lets clients reach local development Moderators.
        let loopback = match endpoint.host() {
            Some(url::Host::Domain(host)) => host == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        if !(endpoint.scheme() == "https" || endpoint.scheme() == "http" && loopback)
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
            || endpoint.query().is_some()
        {
            return Err(Error::Configuration(
                "Moderator endpoint must be an HTTPS or loopback HTTP URL",
            ));
        }
        let origin = endpoint.origin().ascii_serialization();
        if origin == "null" || u16::try_from(origin.len()).is_err() {
            return Err(Error::Configuration(
                "Moderator endpoint must have a tuple origin",
            ));
        }
        if context.len() > usize::from(u16::MAX) - 1 || result_retention_seconds == 0 {
            return Err(Error::Configuration("context length or result retention"));
        }
        Ok(Self {
            endpoint,
            origin,
            key: Arc::new(vole_mole::act::VerifyKey::new(public_key)),
            key_id: digest(public_key),
            context,
            initial_balance,
            endorsements,
            retention: result_retention_seconds,
        })
    }

    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn public_key(&self) -> &[u8; vole_mole::act::VERIFY_KEY_BYTES] {
        self.key.as_bytes()
    }

    pub fn key_id(&self) -> [u8; 32] {
        self.key_id
    }

    pub fn credential_context(&self) -> &[u8] {
        &self.context
    }

    /// Initial credit balance published for every new Credential issued under this key.
    pub fn initial_balance(&self) -> u64 {
        self.initial_balance
    }

    pub fn endorsements(&self) -> &EndorsementPolicy {
        &self.endorsements
    }

    pub fn result_retention_seconds(&self) -> u64 {
        self.retention
    }

    /// `DeriveRedemptionContext(moderator_origin)` per MOLE Moderator Protocol §6.
    pub(crate) fn redemption_context(&self) -> vole_mole::ihat::Context {
        let len = u16::try_from(self.origin.len()).expect("validated in ModeratorConfig::new");
        let mut input = Vec::with_capacity(39 + 2 + self.origin.len());
        input.extend_from_slice(b"MOLE-Endorsement-Redemption-Context-v1\x00");
        input.extend_from_slice(&len.to_be_bytes());
        input.extend_from_slice(self.origin.as_bytes());
        digest(&input)[..vole_mole::ihat::CTX_BYTES]
            .try_into()
            .expect("SHA-256 is 32 bytes")
    }

    pub(crate) fn act_context(&self) -> vole_mole::act::Context {
        let mut input = b"guac-vole-act-ctx-iss-v1".to_vec();
        input.extend_from_slice(&self.key_id);
        put_vector(&mut input, &self.context);
        digest(&input)[..vole_mole::act::CTX_BYTES]
            .try_into()
            .expect("SHA-256 is 32 bytes")
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        let mut out = self.key_id.to_vec();
        put_vector(&mut out, self.endpoint.as_str().as_bytes());
        put_vector(&mut out, &self.context);
        out.extend_from_slice(&self.initial_balance.to_be_bytes());
        digest(&out)
    }
}
