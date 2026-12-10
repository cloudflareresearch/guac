//! Anchor and Moderator configurations: discovery, validation, and snapshots.
//!
//! JSON per MOLE protocols, Key Rotation and Discovery. Unknown members are
//! ignored; entries of unknown types or ciphersuites are skipped.

use std::num::NonZeroU16;

use anyhow::{Context, Result, bail};
use guac::{AnchorConfig, AnchorSet, EndorsementPolicy, ModeratorConfig, vole_mole};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::http::{self, Access};

const NO_ENDORSEMENT: u64 = 0x0001;
const VOLE_IHAT: u64 = 0x7014;
const VOLE_ACT: u64 = 0x7015;
const CIPHERSUITE: &str = "FAEST-EM-128F-UOV-IP";
const MAX_ANCHORS: usize = 64;
const DEFAULT_RETENTION: u64 = 300;

/// Base64url serde for byte fields in stored JSON.
pub(crate) mod b64 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::http::encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        crate::http::decode(&String::deserialize(d)?)
            .ok_or_else(|| D::Error::custom("invalid base64url"))
    }
}

/// Base64url serde for optional byte fields in stored JSON.
pub(crate) mod b64_opt {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => s.serialize_some(&crate::http::encode(bytes)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|text| {
                crate::http::decode(&text).ok_or_else(|| D::Error::custom("invalid base64url"))
            })
            .transpose()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorKey {
    #[serde(with = "b64")]
    pub key: Vec<u8>,
    #[serde(with = "b64")]
    pub epoch: Vec<u8>,
}

impl AnchorKey {
    pub fn config(&self) -> Result<AnchorConfig> {
        let key: &[u8; vole_mole::ihat::PUBLIC_KEY_BYTES] = self
            .key
            .as_slice()
            .try_into()
            .context("Anchor key length")?;
        Ok(AnchorConfig::new(key, self.epoch.clone())?)
    }
}

/// Public Anchor configuration, as fetched from its directory URL.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnchorDirectory {
    pub url: Url,
    pub access: Access,
    pub grant_uri: Url,
    /// Present when grants need browser approval first.
    pub authorization_uri: Option<Url>,
    pub anchor: AnchorKey,
}

/// One accepted endorsement entry from Moderator configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Accepted {
    /// Type 0x0001: issuance without an endorsement.
    NoEndorsement,
    /// Type 0x7014: one Anchor set sharing an epoch and presentation limit.
    VoleIhat {
        anchors: Vec<AnchorKey>,
        presentation_limit: NonZeroU16,
    },
}

/// Public Moderator configuration for one credential key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModeratorDirectory {
    pub url: Url,
    pub access: Access,
    pub issuance_uri: Url,
    pub present_uri: Url,
    pub finalize_uri: Option<Url>,
    #[serde(with = "b64")]
    pub key: Vec<u8>,
    #[serde(with = "b64")]
    pub context: Vec<u8>,
    pub retention: u64,
    /// Supported entries, in published order.
    pub endorsements: Vec<Accepted>,
}

impl ModeratorDirectory {
    /// For credentials and presentations, which the endorsement policy does
    /// not affect.
    pub fn config(&self) -> Result<ModeratorConfig> {
        self.config_for(&Accepted::NoEndorsement)
    }

    /// For Redeem & Issue under one accepted entry.
    pub fn config_for(&self, accepted: &Accepted) -> Result<ModeratorConfig> {
        let key: &[u8; vole_mole::act::PUBLIC_KEY_BYTES] = self
            .key
            .as_slice()
            .try_into()
            .context("credential key length")?;
        let policy = match accepted {
            Accepted::NoEndorsement => EndorsementPolicy::NotRequired,
            Accepted::VoleIhat {
                anchors,
                presentation_limit,
            } => {
                let anchors = anchors
                    .iter()
                    .map(AnchorKey::config)
                    .collect::<Result<Vec<_>>>()?;
                EndorsementPolicy::Required(AnchorSet::new(&anchors, *presentation_limit)?)
            }
        };
        Ok(ModeratorConfig::new(
            self.issuance_uri.as_str(),
            key,
            self.context.clone(),
            policy,
            self.retention,
        )?)
    }
}

fn get(url: &Url, access: Access) -> Result<Value> {
    let response = http::request(
        "GET",
        url,
        access,
        &["Accept: application/json".into()],
        None,
    )?;
    if response.head.status != 200 {
        bail!("{url} returned HTTP {}", response.head.status);
    }
    serde_json::from_slice(&response.body).with_context(|| format!("{url} is not a JSON directory"))
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value> {
    value
        .get(name)
        .with_context(|| format!("directory lacks `{name}`"))
}

fn field_any<'a>(value: &'a Value, names: &[&'a str]) -> Result<(&'a str, &'a Value)> {
    for &name in names {
        if let Some(found) = value.get(name) {
            return Ok((name, found));
        }
    }
    bail!("directory lacks `{}`", names[0])
}

fn bytes(value: &Value, name: &str) -> Result<Vec<u8>> {
    field(value, name)?
        .as_str()
        .and_then(http::decode)
        .with_context(|| format!("`{name}` is not canonical base64url"))
}

fn bytes_any(value: &Value, names: &[&str]) -> Result<Vec<u8>> {
    let (name, found) = field_any(value, names)?;
    found
        .as_str()
        .and_then(http::decode)
        .with_context(|| format!("`{name}` is not canonical base64url"))
}

fn link(base: &Url, value: &Value, name: &str) -> Result<Url> {
    let text = field(value, name)?
        .as_str()
        .with_context(|| format!("`{name}` is not a string"))?;
    let url = base
        .join(text)
        .with_context(|| format!("`{name}` is not a URL"))?;
    http::check_url(&url)?;
    Ok(url)
}

fn link_any(base: &Url, value: &Value, names: &[&str]) -> Result<Url> {
    let (name, found) = field_any(value, names)?;
    let text = found
        .as_str()
        .with_context(|| format!("`{name}` is not a string"))?;
    let url = base
        .join(text)
        .with_context(|| format!("`{name}` is not a URL"))?;
    http::check_url(&url)?;
    Ok(url)
}

fn optional_link_any(base: &Url, value: &Value, names: &[&str]) -> Result<Option<Url>> {
    for &name in names {
        match value.get(name) {
            None | Some(Value::Null) => continue,
            Some(_) => return Ok(Some(link(base, value, name)?)),
        }
    }
    Ok(None)
}

/// Whether `entry` has type `kind` and either omits `ciphersuite` or names our
/// ciphersuite. Entries of other types or ciphersuites are skipped.
fn supported(entry: &Value, type_field: &str, kind: u64) -> bool {
    entry.get(type_field).and_then(Value::as_u64) == Some(kind)
        && match entry.get("ciphersuite") {
            None | Some(Value::Null) => true,
            Some(Value::String(suite)) => suite == CIPHERSUITE,
            Some(_) => false,
        }
}

fn parse_presentation_limit(entry: &Value) -> Result<NonZeroU16> {
    let raw = entry
        .get("presentation-limit")
        .or_else(|| entry.get("presentation_limit"));
    match raw {
        None | Some(Value::Null) => Ok(NonZeroU16::MIN),
        Some(value) => {
            let n = value
                .as_u64()
                .context("`presentation-limit` is not an integer")?;
            let n = u16::try_from(n).context("`presentation-limit` out of range")?;
            NonZeroU16::new(n).context("`presentation-limit` must be at least 1")
        }
    }
}

fn accepted(entry: &Value) -> Result<Option<Accepted>> {
    if entry.get("endorsement-type").and_then(Value::as_u64) == Some(NO_ENDORSEMENT) {
        return Ok(Some(Accepted::NoEndorsement));
    }
    if !supported(entry, "endorsement-type", VOLE_IHAT) {
        return Ok(None);
    }
    let epoch = bytes(entry, "issuance-epoch")?;
    let keys = field(entry, "anchor-set")?
        .as_array()
        .context("`anchor-set` is not a list")?;
    if keys.len() > MAX_ANCHORS || epoch.len() > usize::from(u16::MAX) {
        bail!("Anchor configuration too large");
    }
    let presentation_limit = parse_presentation_limit(entry)?;
    let anchors = keys
        .iter()
        .map(|key| {
            let key = AnchorKey {
                key: key
                    .as_str()
                    .and_then(http::decode)
                    .context("`anchor-set` entry is not canonical base64url")?,
                epoch: epoch.clone(),
            };
            key.config()?;
            Ok(key)
        })
        .collect::<Result<Vec<_>>>()?;
    AnchorSet::new(
        &anchors
            .iter()
            .map(AnchorKey::config)
            .collect::<Result<Vec<_>>>()?,
        presentation_limit,
    )?;
    Ok(Some(Accepted::VoleIhat {
        anchors,
        presentation_limit,
    }))
}

pub fn fetch_anchor(url: &Url, access: Access) -> Result<AnchorDirectory> {
    http::check_url(url)?;
    let value = get(url, access)?;
    if !supported(&value, "endorsement-type", VOLE_IHAT) {
        bail!("Anchor configuration uses an unsupported endorsement type or ciphersuite");
    }
    let anchor = AnchorKey {
        key: bytes(&value, "anchor-key")?,
        epoch: bytes(&value, "issuance-epoch")?,
    };
    anchor.config()?;
    let authorization_uri = match value.get("authorization-uri") {
        None | Some(Value::Null) => None,
        Some(_) => Some(link(url, &value, "authorization-uri")?),
    };
    Ok(AnchorDirectory {
        url: url.clone(),
        access,
        grant_uri: link(url, &value, "grant-uri")?,
        authorization_uri,
        anchor,
    })
}

pub fn fetch_moderator(url: &Url, access: Access) -> Result<ModeratorDirectory> {
    http::check_url(url)?;
    let value = get(url, access)?;
    let entry = field(&value, "credential-keys")?
        .as_array()
        .context("`credential-keys` is not a list")?
        .iter()
        .find(|entry| supported(entry, "credential-type", VOLE_ACT))
        .context("Moderator configuration has no supported credential key")?;
    let retention = match entry
        .get("result-retention")
        .or_else(|| entry.get("result_retention"))
    {
        None | Some(Value::Null) => DEFAULT_RETENTION,
        Some(v) => v.as_u64().context("`result-retention` is not an integer")?,
    };
    let endorsements = field(&value, "endorsements")?
        .as_array()
        .context("`endorsements` is not a list")?
        .iter()
        .filter_map(|entry| accepted(entry).transpose())
        .collect::<Result<Vec<_>>>()?;
    if endorsements.is_empty() {
        bail!("Moderator configuration accepts no supported endorsement type");
    }
    let directory = ModeratorDirectory {
        url: url.clone(),
        access,
        issuance_uri: link_any(url, &value, &["issuance-uri", "issue_url"])?,
        present_uri: link_any(url, &value, &["present-uri", "present_url"])?,
        finalize_uri: optional_link_any(url, &value, &["finalize-uri", "finalize_url"])?,
        key: bytes_any(entry, &["credential-key", "public_key"])?,
        context: bytes_any(entry, &["credential-context", "credential_context"])?,
        retention,
        endorsements,
    };
    directory.config()?;
    Ok(directory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_anchor_config_and_invalid_keys() {
        let anchor = guac::Anchor::generate(vec![1]).unwrap();
        let key = http::encode(anchor.configuration().public_key());

        // Epoch exceeding u16::MAX.
        let big_epoch = serde_json::json!({
            "endorsement-type": VOLE_IHAT,
            "ciphersuite": CIPHERSUITE,
            "issuance-epoch": http::encode(&vec![0; usize::from(u16::MAX) + 1]),
            "anchor-set": [key],
        });
        assert_eq!(
            accepted(&big_epoch).unwrap_err().to_string(),
            "Anchor configuration too large"
        );

        // Anchor set exceeding MAX_ANCHORS.
        let many_keys = serde_json::json!({
            "endorsement-type": VOLE_IHAT,
            "issuance-epoch": http::encode(&[1]),
            "anchor-set": vec![key.clone(); MAX_ANCHORS + 1],
        });
        assert_eq!(
            accepted(&many_keys).unwrap_err().to_string(),
            "Anchor configuration too large"
        );

        // Wrong key length.
        let bad_key = serde_json::json!({
            "endorsement-type": VOLE_IHAT,
            "issuance-epoch": http::encode(&[1]),
            "anchor-set": [http::encode(&[0u8; 33])],
        });
        assert!(accepted(&bad_key).is_err());

        // Invalid presentation-limit (0 and > u16::MAX).
        let zero_limit = serde_json::json!({
            "endorsement-type": VOLE_IHAT,
            "issuance-epoch": http::encode(&[1]),
            "anchor-set": [key.clone()],
            "presentation-limit": 0,
        });
        assert!(accepted(&zero_limit).is_err());

        let huge_limit = serde_json::json!({
            "endorsement-type": VOLE_IHAT,
            "issuance-epoch": http::encode(&[1]),
            "anchor-set": [key.clone()],
            "presentation_limit": u64::from(u16::MAX) + 1,
        });
        assert!(accepted(&huge_limit).is_err());

        // Omitted ciphersuite and presentation-limit default cleanly; wrong ciphersuite is skipped.
        let default_ok = serde_json::json!({
            "endorsement-type": VOLE_IHAT,
            "issuance-epoch": http::encode(&[1]),
            "anchor-set": [key.clone()],
        });
        assert!(matches!(
            accepted(&default_ok).unwrap(),
            Some(Accepted::VoleIhat { presentation_limit, .. }) if presentation_limit.get() == 1
        ));

        let other_suite = serde_json::json!({
            "endorsement-type": VOLE_IHAT,
            "ciphersuite": "OTHER-SUITE",
            "issuance-epoch": http::encode(&[1]),
            "anchor-set": [key],
        });
        assert_eq!(accepted(&other_suite).unwrap(), None);
    }
}
