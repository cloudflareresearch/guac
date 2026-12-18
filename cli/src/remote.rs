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
const MAX_CREDENTIAL_KEYS: usize = 8;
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorKey {
    #[serde(with = "b64")]
    pub key: Vec<u8>,
    #[serde(with = "b64")]
    pub issuance_context: Vec<u8>,
}

impl AnchorKey {
    pub fn config(&self) -> Result<AnchorConfig> {
        let key: &[u8; vole_mole::ihat::VERIFY_KEY_BYTES] = self
            .key
            .as_slice()
            .try_into()
            .context("Anchor key length")?;
        let ctx: vole_mole::ihat::Context = self
            .issuance_context
            .as_slice()
            .try_into()
            .context("Anchor issuance_context must be 32 bytes")?;
        Ok(AnchorConfig::new(key, ctx))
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
    /// Type 0x7014: one Anchor set sharing an issuance context and presentation limit.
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
    pub initial_balance: u64,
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
        let key: &[u8; vole_mole::act::VERIFY_KEY_BYTES] = self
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
            self.initial_balance,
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
        &[format!(
            "Accept: {}, application/json",
            guac::http::MODERATOR_CONFIGURATION
        )],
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
fn supported(entry: &Value, type_fields: &[&str], kind: u64) -> bool {
    type_fields
        .iter()
        .find_map(|field| entry.get(*field))
        .and_then(Value::as_u64)
        == Some(kind)
        && match entry.get("ciphersuite") {
            None | Some(Value::Null) => true,
            Some(Value::String(suite)) => suite == CIPHERSUITE,
            Some(_) => false,
        }
}

fn is_issuance_enabled(entry: &Value) -> Result<bool> {
    match entry.get("issuance") {
        None => Ok(true),
        Some(Value::Bool(enabled)) => Ok(*enabled),
        Some(_) => bail!("`issuance` must be a boolean"),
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

fn accepted(base: &Url, entry: &Value) -> Result<Option<Accepted>> {
    if ["type", "endorsement_type", "endorsement-type"]
        .iter()
        .find_map(|f| entry.get(*f))
        .and_then(Value::as_u64)
        == Some(NO_ENDORSEMENT)
    {
        return Ok(Some(Accepted::NoEndorsement));
    }
    if !supported(
        entry,
        &["type", "endorsement_type", "endorsement-type"],
        VOLE_IHAT,
    ) {
        return Ok(None);
    }
    let issuance_context = bytes_any(entry, &["issuance_context", "issuance-epoch"])?;
    if issuance_context.len() != vole_mole::ihat::CTX_BYTES {
        bail!("`issuance_context` must be 32 bytes");
    }
    let (anchors_name, anchors_val) = field_any(entry, &["anchors", "anchor-set"])?;
    let keys = anchors_val
        .as_array()
        .with_context(|| format!("`{anchors_name}` is not a list"))?;
    if keys.len() > MAX_ANCHORS {
        bail!("Anchor configuration too large");
    }
    let presentation_limit = parse_presentation_limit(entry)?;
    let anchors = keys
        .iter()
        .map(|item| {
            let key_bytes = if let Some(obj) = item.as_object() {
                let _ = link(base, item, "grant_url")?;
                obj.get("public_key")
                    .and_then(Value::as_str)
                    .and_then(http::decode)
                    .context("`anchors[].public_key` is not canonical base64url")?
            } else {
                item.as_str()
                    .and_then(http::decode)
                    .context("`anchor-set` entry is not canonical base64url")?
            };
            let key = AnchorKey {
                key: key_bytes,
                issuance_context: issuance_context.clone(),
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
    if !supported(
        &value,
        &["type", "endorsement_type", "endorsement-type"],
        VOLE_IHAT,
    ) {
        bail!("Anchor configuration uses an unsupported endorsement type or ciphersuite");
    }
    let anchor = AnchorKey {
        key: bytes_any(&value, &["public_key", "anchor-key"])?,
        issuance_context: bytes_any(&value, &["issuance_context", "issuance-epoch"])?,
    };
    anchor.config()?;
    let authorization_uri =
        optional_link_any(url, &value, &["authorization_uri", "authorization-uri"])?;
    Ok(AnchorDirectory {
        url: url.clone(),
        access,
        grant_uri: link_any(url, &value, &["grant_url", "grant-uri"])?,
        authorization_uri,
        anchor,
    })
}

pub fn fetch_moderator(url: &Url, access: Access) -> Result<ModeratorDirectory> {
    http::check_url(url)?;
    let value = get(url, access)?;
    parse_moderator(url, access, &value)
}

fn parse_moderator(url: &Url, access: Access, value: &Value) -> Result<ModeratorDirectory> {
    let (keys_name, keys_val) = field_any(value, &["credential_keys", "credential-keys"])?;
    let keys = keys_val
        .as_array()
        .with_context(|| format!("`{keys_name}` is not a list"))?;
    if keys.len() > MAX_CREDENTIAL_KEYS {
        bail!("Moderator configuration has more than {MAX_CREDENTIAL_KEYS} credential keys");
    }
    let mut active = None;
    for entry in keys {
        if !supported(entry, &["credential_type", "credential-type"], VOLE_ACT) {
            continue;
        }
        if !is_issuance_enabled(entry)? {
            continue;
        }
        if active.replace(entry).is_some() {
            bail!(
                "Moderator configuration has multiple credential keys with issuance enabled for the same type and ciphersuite"
            );
        }
    }
    let entry = active
        .context("Moderator configuration has no supported credential key with issuance enabled")?;
    let initial_balance = field(entry, "initial_balance")?
        .as_u64()
        .context("`initial_balance` is not an integer")?;
    let retention = match entry
        .get("result_retention")
        .or_else(|| entry.get("result-retention"))
    {
        None | Some(Value::Null) => DEFAULT_RETENTION,
        Some(v) => v.as_u64().context("`result_retention` is not an integer")?,
    };
    let endorsements = field(value, "endorsements")?
        .as_array()
        .context("`endorsements` is not a list")?
        .iter()
        .filter_map(|entry| accepted(url, entry).transpose())
        .collect::<Result<Vec<_>>>()?;
    if endorsements.is_empty() {
        bail!("Moderator configuration accepts no supported endorsement type");
    }
    let directory = ModeratorDirectory {
        url: url.clone(),
        access,
        issuance_uri: link_any(url, value, &["issue_url", "issuance-uri"])?,
        present_uri: link_any(url, value, &["present_url", "present-uri"])?,
        finalize_uri: optional_link_any(url, value, &["finalize_url", "finalize-uri"])?,
        key: bytes_any(entry, &["public_key", "credential-key"])?,
        context: bytes_any(entry, &["credential_context", "credential-context"])?,
        initial_balance,
        retention,
        endorsements,
    };
    directory.config()?;
    Ok(directory)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX_ISS: vole_mole::ihat::Context = *b"epoch 2026-10-06                ";

    #[test]
    fn rejects_oversized_anchor_config_and_invalid_keys() {
        let base =
            Url::parse("https://mod.example/.well-known/mole-moderator-configuration").unwrap();
        let anchor = guac::Anchor::generate(CTX_ISS).unwrap();
        let key = http::encode(anchor.configuration().public_key());
        let ctx_b64 = http::encode(&CTX_ISS);
        let entry = serde_json::json!({
            "public_key": key,
            "grant_url": "https://anchor.example/request",
        });

        // Wrong issuance_context length.
        let bad_ctx = serde_json::json!({
            "type": VOLE_IHAT,
            "issuance_context": http::encode(&[1, 2, 3]),
            "anchors": [entry],
        });
        assert!(accepted(&base, &bad_ctx).is_err());

        // Anchor set exceeding MAX_ANCHORS.
        let many_keys = serde_json::json!({
            "type": VOLE_IHAT,
            "issuance_context": ctx_b64,
            "anchors": vec![entry.clone(); MAX_ANCHORS + 1],
        });
        assert_eq!(
            accepted(&base, &many_keys).unwrap_err().to_string(),
            "Anchor configuration too large"
        );

        // Wrong key length.
        let bad_key = serde_json::json!({
            "type": VOLE_IHAT,
            "issuance_context": ctx_b64,
            "anchors": [{ "public_key": http::encode(&[0u8; 33]), "grant_url": "https://anchor.example/request" }],
        });
        assert!(accepted(&base, &bad_key).is_err());

        // Invalid presentation_limit (0 and > u16::MAX).
        let zero_limit = serde_json::json!({
            "type": VOLE_IHAT,
            "issuance_context": ctx_b64,
            "anchors": [entry.clone()],
            "presentation_limit": 0,
        });
        assert!(accepted(&base, &zero_limit).is_err());

        let huge_limit = serde_json::json!({
            "type": VOLE_IHAT,
            "issuance_context": ctx_b64,
            "anchors": [entry.clone()],
            "presentation_limit": u64::from(u16::MAX) + 1,
        });
        assert!(accepted(&base, &huge_limit).is_err());

        // Omitted ciphersuite and presentation_limit default cleanly; wrong ciphersuite is skipped.
        let default_ok = serde_json::json!({
            "type": VOLE_IHAT,
            "issuance_context": ctx_b64,
            "anchors": [entry.clone()],
        });
        assert!(matches!(
            accepted(&base, &default_ok).unwrap(),
            Some(Accepted::VoleIhat { presentation_limit, .. }) if presentation_limit.get() == 1
        ));

        let other_suite = serde_json::json!({
            "type": VOLE_IHAT,
            "ciphersuite": "OTHER-SUITE",
            "issuance_context": ctx_b64,
            "anchors": [entry],
        });
        assert_eq!(accepted(&base, &other_suite).unwrap(), None);
    }

    #[test]
    fn moderator_credential_keys_invariants() {
        let base =
            Url::parse("https://mod.example/.well-known/mole-moderator-configuration").unwrap();
        let retiring = guac::Moderator::from_secret(
            &[1; vole_mole::act::ISSUE_KEY_BYTES],
            "https://mod.example/issue",
            b"old-ctx".to_vec(),
            100,
            EndorsementPolicy::NotRequired,
            60,
        )
        .unwrap();
        let active = guac::Moderator::from_secret(
            &[2; vole_mole::act::ISSUE_KEY_BYTES],
            "https://mod.example/issue",
            b"new-ctx".to_vec(),
            100,
            EndorsementPolicy::NotRequired,
            120,
        )
        .unwrap();
        let key_entry = |m: &guac::Moderator, issuance: bool| {
            serde_json::json!({
                "credential_type": VOLE_ACT,
                "ciphersuite": CIPHERSUITE,
                "public_key": http::encode(m.configuration().public_key()),
                "credential_context": http::encode(m.configuration().credential_context()),
                "initial_balance": m.configuration().initial_balance(),
                "result_retention": 120,
                "issuance": issuance,
            })
        };
        let doc = |keys: Vec<Value>| {
            serde_json::json!({
                "issue_url": "/issue",
                "present_url": "/present",
                "finalize_url": "/finalize",
                "credential_keys": keys,
                "endorsements": [{ "type": NO_ENDORSEMENT }],
            })
        };

        // Skips retiring ("issuance": false) key and selects the active ("issuance": true) key.
        let dir = parse_moderator(
            &base,
            Access::None,
            &doc(vec![key_entry(&retiring, false), key_entry(&active, true)]),
        )
        .unwrap();
        assert_eq!(dir.key, active.configuration().public_key());
        assert_eq!(dir.context, b"new-ctx");
        assert_eq!(dir.initial_balance, 100);
        assert_eq!(dir.retention, 120);
        assert_eq!(dir.issuance_uri.as_str(), "https://mod.example/issue");
        assert_eq!(dir.present_uri.as_str(), "https://mod.example/present");
        assert_eq!(
            dir.finalize_uri.as_ref().map(Url::as_str),
            Some("https://mod.example/finalize")
        );

        // Rejects duplicate "issuance": true entries for the same (type, ciphersuite).
        let dup = parse_moderator(
            &base,
            Access::None,
            &doc(vec![key_entry(&retiring, true), key_entry(&active, true)]),
        );
        assert!(dup.is_err());

        // Rejects > 8 credential_keys.
        let mut too_many = vec![key_entry(&retiring, false); MAX_CREDENTIAL_KEYS];
        too_many.push(key_entry(&active, true));
        assert!(parse_moderator(&base, Access::None, &doc(too_many)).is_err());

        // Rejects when all supported keys have "issuance": false.
        assert!(
            parse_moderator(&base, Access::None, &doc(vec![key_entry(&retiring, false)])).is_err()
        );
    }
}
