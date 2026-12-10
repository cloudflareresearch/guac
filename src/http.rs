//! HTTP carriage for MOLE (`Mole-Spend-Challenge`, `Mole-Spend-Receipt`,
//! `Mole-Update`, and body media types).
//!
//! Header values are produced with `Display` using RFC 9651 byte sequences
//! (`:base64:`). Parsers also accept canonical quoted unpadded base64url.

use std::{collections::HashSet, fmt};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use url::Url;

use crate::{
    Error, ModeratorConfig,
    protocol::{CredentialChallenge, MAX_MESSAGE_BYTES},
};

/// Well-known path for Moderator configuration discovery.
pub const WELL_KNOWN_MODERATOR_CONFIGURATION: &str = "/.well-known/mole-moderator-configuration";
/// `Content-Type` of Moderator configuration documents.
pub const MODERATOR_CONFIGURATION: &str = "application/mole-moderator-configuration+json";
/// `Content-Type` of VOLE-IHAT (0x7014) endorsement requests.
pub const ENDORSEMENT_REQUEST: &str = "application/mole-endorsement-request; type=7014";
/// `Content-Type` of VOLE-IHAT (0x7014) endorsement responses.
pub const ENDORSEMENT_RESPONSE: &str = "application/mole-endorsement-response; type=7014";
/// `Content-Type` of Moderator `/issue` requests.
pub const ISSUANCE_REQUEST: &str = "application/json";
/// `Content-Type` of Moderator `/issue` responses.
pub const ISSUANCE_RESPONSE: &str = "application/mole-issuance-response";
/// `Content-Type` of Moderator `/present` requests.
pub const PRESENTATION_AND_UPDATE: &str = "application/mole-presentation-and-update";
/// `Content-Type` of Moderator `/present` responses.
pub const RECEIPT_AND_UPDATE: &str = "application/mole-receipt-and-update";
/// `Content-Type` of Moderator `/finalize` requests.
pub const FINALIZE: &str = "application/mole-finalize";
/// `Content-Type` of Moderator `/finalize` update responses.
pub const UPDATE: &str = "application/mole-update";

/// Base64 grows payloads by a third; quoting and names add little.
const MAX_FIELD_BYTES: usize = 2 * MAX_MESSAGE_BYTES;

/// Canonical unpadded base64url encoding.
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Canonical unpadded base64url decoding (rejects non-canonical trailing bits
/// or padding).
pub fn decode_base64url(value: &str) -> Result<Vec<u8>, Error> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Error::Malformed)?;
    if encode_base64url(&bytes) != value {
        return Err(Error::Malformed);
    }
    Ok(bytes)
}

fn encode_sf_binary(bytes: &[u8]) -> String {
    format!(":{}:", STANDARD.encode(bytes))
}

fn decode_sf_binary_inner(inner: &str) -> Result<Vec<u8>, Error> {
    let bytes = STANDARD.decode(inner).map_err(|_| Error::Malformed)?;
    if STANDARD.encode(&bytes) != inner {
        return Err(Error::Malformed);
    }
    Ok(bytes)
}

enum ParamValue<'a> {
    Binary(Vec<u8>),
    Quoted(String),
    Token(&'a str),
}

impl ParamValue<'_> {
    fn into_bytes(self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Binary(bytes) => Ok(bytes),
            Self::Quoted(s) => decode_base64url(&s),
            Self::Token(_) => Err(Error::Malformed),
        }
    }

    fn into_string(self) -> Result<String, Error> {
        match self {
            Self::Quoted(s) => Ok(s),
            Self::Token(s) => Ok(s.to_string()),
            Self::Binary(_) => Err(Error::Malformed),
        }
    }

    fn into_u64(self) -> Result<u64, Error> {
        match self {
            Self::Token(s) => parse_u64_strict(s),
            Self::Quoted(s) => parse_u64_strict(&s),
            Self::Binary(_) => Err(Error::Malformed),
        }
    }
}

/// Parses comma- or semicolon-separated `key=value` dictionary parameters,
/// supporting RFC 9651 `:base64:`, quoted strings `"..."`, and tokens.
fn parse_params(field: &str) -> Result<Vec<(&str, ParamValue<'_>)>, Error> {
    if field.len() > MAX_FIELD_BYTES {
        return Err(Error::Malformed);
    }
    let mut rest = field.trim_matches([' ', '\t']);
    if rest.is_empty() {
        return Err(Error::Malformed);
    }

    let mut params = Vec::new();
    loop {
        let (name, tail) = rest.split_once('=').ok_or(Error::Malformed)?;
        let name = name.trim_matches([' ', '\t']);
        if !is_token(name) {
            return Err(Error::Malformed);
        }
        let tail = tail.trim_start_matches([' ', '\t']);
        let (value, after) = if let Some(after_colon) = tail.strip_prefix(':') {
            let (inner, after) = after_colon.split_once(':').ok_or(Error::Malformed)?;
            (ParamValue::Binary(decode_sf_binary_inner(inner)?), after)
        } else if let Some(quoted) = tail.strip_prefix('"') {
            let (raw, after) = quoted_string(quoted)?;
            (ParamValue::Quoted(unescape_quoted(raw)), after)
        } else {
            let end = tail.find([',', ';', ' ', '\t']).unwrap_or(tail.len());
            let (token, after) = tail.split_at(end);
            if !is_token(token) {
                return Err(Error::Malformed);
            }
            (ParamValue::Token(token), after)
        };

        params.push((name, value));

        let tail = after.trim_start_matches([' ', '\t']);
        if tail.is_empty() {
            break;
        }
        let next = tail
            .strip_prefix(',')
            .or_else(|| tail.strip_prefix(';'))
            .ok_or(Error::Malformed)?
            .trim_start_matches([' ', '\t']);
        if next.is_empty() {
            return Err(Error::Malformed);
        }
        rest = next;
    }

    Ok(params)
}

fn validate_url(url: &Url) -> Result<(), Error> {
    let loopback = match url.host() {
        Some(url::Host::Domain(host)) => host == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    if !(url.scheme() == "https" || url.scheme() == "http" && loopback)
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.origin().ascii_serialization() == "null"
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn parse_u64_strict(value: &str) -> Result<u64, Error> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Malformed);
    }
    value.parse::<u64>().map_err(|_| Error::Malformed)
}

/// A `Mole-Spend-Challenge` header value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendChallenge {
    moderator_url: Url,
    response_url: Url,
    spend: u64,
    max_top_up: u64,
    spend_context: Vec<u8>,
}

impl SpendChallenge {
    pub fn new(
        moderator_url: Url,
        response_url: Url,
        spend: u64,
        max_top_up: u64,
        spend_context: Vec<u8>,
    ) -> Result<Self, Error> {
        validate_url(&moderator_url)?;
        validate_url(&response_url)?;
        spend.checked_add(max_top_up).ok_or(Error::Amount)?;
        if spend_context.len() > MAX_MESSAGE_BYTES {
            return Err(Error::Malformed);
        }
        Ok(Self {
            moderator_url,
            response_url,
            spend,
            max_top_up,
            spend_context,
        })
    }

    /// Parses a `Mole-Spend-Challenge` header value.
    ///
    /// When `origin_base` is `Some`, relative `moderator_url` or `response_url`
    /// values are resolved against it.
    pub fn parse(field: &str, origin_base: Option<&Url>) -> Result<Self, Error> {
        let params = parse_params(field)?;

        let mut seen = HashSet::with_capacity(params.len());
        let mut moderator_url: Option<String> = None;
        let mut response_url: Option<String> = None;
        let mut spend: Option<u64> = None;
        let mut max_top_up: Option<u64> = None;
        let mut spend_context: Option<Vec<u8>> = None;

        for (name, value) in params {
            let lower = name.to_ascii_lowercase();
            let canonical = if lower == "max-top-up" {
                "max_top_up".to_string()
            } else {
                lower
            };
            if !seen.insert(canonical.clone()) {
                return Err(Error::Malformed);
            }
            match canonical.as_str() {
                "moderator_url" => moderator_url = Some(value.into_string()?),
                "response_url" => response_url = Some(value.into_string()?),
                "spend" => spend = Some(value.into_u64()?),
                "max_top_up" => max_top_up = Some(value.into_u64()?),
                "spend_context" => spend_context = Some(value.into_bytes()?),
                _ => {}
            }
        }

        let parse_url = |raw: &str| -> Result<Url, Error> {
            match origin_base {
                Some(base) => base.join(raw),
                None => Url::parse(raw),
            }
            .map_err(|_| Error::Malformed)
        };

        let moderator_url = parse_url(&moderator_url.ok_or(Error::Malformed)?)?;
        let response_url = parse_url(&response_url.ok_or(Error::Malformed)?)?;
        let spend = spend.ok_or(Error::Malformed)?;
        let max_top_up = max_top_up.ok_or(Error::Malformed)?;
        let spend_context = spend_context.ok_or(Error::Malformed)?;

        Self::new(
            moderator_url,
            response_url,
            spend,
            max_top_up,
            spend_context,
        )
    }

    pub fn moderator_url(&self) -> &Url {
        &self.moderator_url
    }

    pub fn response_url(&self) -> &Url {
        &self.response_url
    }

    pub fn spend(&self) -> u64 {
        self.spend
    }

    pub fn max_top_up(&self) -> u64 {
        self.max_top_up
    }

    pub fn spend_context(&self) -> &[u8] {
        &self.spend_context
    }

    /// Converts this HTTP challenge into a `CredentialChallenge` after verifying
    /// that `moderator_url` shares an origin with `moderator`.
    pub fn to_credential_challenge(
        &self,
        moderator: &ModeratorConfig,
    ) -> Result<CredentialChallenge, Error> {
        if self.moderator_url.origin() != moderator.endpoint().origin() {
            return Err(Error::Mismatch);
        }
        CredentialChallenge::new(
            self.spend,
            self.max_top_up,
            moderator.credential_context().to_vec(),
            self.spend_context.clone(),
        )
    }
}

impl fmt::Display for SpendChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "moderator_url=\"{}\", response_url=\"{}\", spend={}, max_top_up={}, spend_context={}",
            escape_quoted(self.moderator_url.as_str()),
            escape_quoted(self.response_url.as_str()),
            self.spend,
            self.max_top_up,
            encode_sf_binary(&self.spend_context),
        )
    }
}

/// A `Mole-Spend-Receipt` header value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendReceipt {
    receipt: Vec<u8>,
}

impl SpendReceipt {
    pub fn new(receipt: Vec<u8>) -> Result<Self, Error> {
        if receipt.is_empty() || receipt.len() > MAX_MESSAGE_BYTES {
            return Err(Error::Malformed);
        }
        Ok(Self { receipt })
    }

    /// Parses a `Mole-Spend-Receipt` header value (`receipt=:...:` or
    /// `receipt="..."`).
    pub fn parse(field: &str) -> Result<Self, Error> {
        let params = parse_params(field)?;
        let mut seen = HashSet::with_capacity(params.len());
        let mut receipt: Option<Vec<u8>> = None;

        for (name, value) in params {
            let lower = name.to_ascii_lowercase();
            if !seen.insert(lower.clone()) {
                return Err(Error::Malformed);
            }
            if lower == "receipt" {
                receipt = Some(value.into_bytes()?);
            }
        }

        Self::new(receipt.ok_or(Error::Malformed)?)
    }

    pub fn receipt(&self) -> &[u8] {
        &self.receipt
    }
}

impl fmt::Display for SpendReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "receipt={}", encode_sf_binary(&self.receipt))
    }
}

/// A `Mole-Update` response header value initiating delayed `/finalize`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoleUpdate {
    receipt: Vec<u8>,
    refund_context: Vec<u8>,
}

impl MoleUpdate {
    pub fn new(receipt: Vec<u8>, refund_context: Vec<u8>) -> Result<Self, Error> {
        if receipt.is_empty()
            || receipt.len() > MAX_MESSAGE_BYTES
            || refund_context.is_empty()
            || refund_context.len() > MAX_MESSAGE_BYTES
        {
            return Err(Error::Malformed);
        }
        Ok(Self {
            receipt,
            refund_context,
        })
    }

    /// Parses a `Mole-Update` header value (`receipt` and `refund_context`
    /// separated by `,` or `;`).
    pub fn parse(field: &str) -> Result<Self, Error> {
        let params = parse_params(field)?;
        let mut seen = HashSet::with_capacity(params.len());
        let mut receipt: Option<Vec<u8>> = None;
        let mut refund_context: Option<Vec<u8>> = None;

        for (name, value) in params {
            let lower = name.to_ascii_lowercase();
            if !seen.insert(lower.clone()) {
                return Err(Error::Malformed);
            }
            match lower.as_str() {
                "receipt" => receipt = Some(value.into_bytes()?),
                "refund_context" => refund_context = Some(value.into_bytes()?),
                _ => {}
            }
        }

        Self::new(
            receipt.ok_or(Error::Malformed)?,
            refund_context.ok_or(Error::Malformed)?,
        )
    }

    pub fn receipt(&self) -> &[u8] {
        &self.receipt
    }

    pub fn refund_context(&self) -> &[u8] {
        &self.refund_context
    }
}

impl fmt::Display for MoleUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "receipt={}, refund_context={}",
            encode_sf_binary(&self.receipt),
            encode_sf_binary(&self.refund_context),
        )
    }
}

/// Checks a `Content-Type` header value against one of the media-type constants
/// in this module, including any required `type` parameter.
pub fn check_content_type(value: &str, expected: &str) -> Result<(), Error> {
    let (expected_essence, expected_type) = parse_expected_media_type(expected);
    let (media, mut rest) = value.split_at(value.find(';').unwrap_or(value.len()));
    if !media.trim().eq_ignore_ascii_case(expected_essence) {
        return Err(Error::Mismatch);
    }
    let mut kind = None;
    // RFC 9110 Section 5.6.6: `*( OWS ";" OWS [ token "=" ( token / quoted-string ) ] )`.
    while let Some(tail) = rest.strip_prefix(';') {
        rest = tail.trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with(';') {
            continue;
        }
        let (name, tail) = rest.split_once('=').ok_or(Error::Malformed)?;
        let (value, tail) = match tail.strip_prefix('"') {
            Some(quoted) => quoted_string(quoted)?,
            None => {
                let end = tail.find([';', ' ', '\t']).unwrap_or(tail.len());
                let (value, tail) = tail.split_at(end);
                if !is_token(value) {
                    return Err(Error::Malformed);
                }
                (value, tail)
            }
        };
        if !is_token(name) {
            return Err(Error::Malformed);
        }
        if name.eq_ignore_ascii_case("type") && kind.replace(value).is_some() {
            return Err(Error::Mismatch);
        }
        rest = tail.trim_start_matches([' ', '\t']);
    }
    if !rest.is_empty() {
        return Err(Error::Malformed);
    }
    match (expected_type, kind) {
        (Some(expected_kind), Some(kind)) if kind.eq_ignore_ascii_case(expected_kind) => Ok(()),
        (None, _) => Ok(()),
        _ => Err(Error::Mismatch),
    }
}

fn parse_expected_media_type(expected: &str) -> (&str, Option<&str>) {
    let mut parts = expected.split(';');
    let essence = parts.next().unwrap_or(expected).trim();
    let kind = parts.find_map(|param| {
        let (name, val) = param.trim().split_once('=')?;
        name.trim().eq_ignore_ascii_case("type").then(|| val.trim())
    });
    (essence, kind)
}

/// Splits `content"rest` after an opening quote; escapes stay in `content`.
fn quoted_string(value: &str) -> Result<(&str, &str), Error> {
    let mut chars = value.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((&value[..i], &value[i + 1..])),
            '\\' => {
                chars.next().ok_or(Error::Malformed)?;
            }
            _ => {}
        }
    }
    Err(Error::Malformed)
}

fn escape_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '\\' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn unescape_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EndorsementPolicy, Moderator};

    #[test]
    fn spend_challenge_receipt_update_roundtrip_and_rejection() {
        let mod_url = Url::parse("https://mod.example/mole").unwrap();
        let resp_url = Url::parse("https://origin.example/respond?id=1").unwrap();
        let challenge =
            SpendChallenge::new(mod_url.clone(), resp_url.clone(), 5, 10, b"ctx".to_vec()).unwrap();
        let header = challenge.to_string();
        assert!(header.contains("max_top_up=10"));
        assert!(header.contains("spend_context=:Y3R4:"));
        assert_eq!(SpendChallenge::parse(&header, None).unwrap(), challenge);

        // Accepts hyphen variant `max-top-up`, quoted base64url, and relative URLs with base.
        let relative = format!(
            "moderator_url=\"https://mod.example/mole\", response_url=\"/respond?id=1\", spend=5, max-top-up=10, spend_context=\"{}\"",
            encode_base64url(b"ctx")
        );
        let base = Url::parse("https://origin.example/app/page").unwrap();
        assert_eq!(
            SpendChallenge::parse(&relative, Some(&base)).unwrap(),
            challenge
        );

        // Origin binding in `to_credential_challenge`.
        let moderator = Moderator::from_secret(
            &[1; vole_mole::act::SECRET_KEY_BYTES],
            "https://mod.example/other",
            b"c".to_vec(),
            EndorsementPolicy::NotRequired,
            60,
        )
        .unwrap();
        let cc = challenge
            .to_credential_challenge(moderator.configuration())
            .unwrap();
        assert_eq!(cc.spend(), 5);
        assert_eq!(cc.max_top_up(), 10);

        let wrong_mod = Moderator::from_secret(
            &[2; vole_mole::act::SECRET_KEY_BYTES],
            "https://other.example/mole",
            b"c".to_vec(),
            EndorsementPolicy::NotRequired,
            60,
        )
        .unwrap();
        assert!(matches!(
            challenge.to_credential_challenge(wrong_mod.configuration()),
            Err(Error::Mismatch)
        ));

        // Rejects duplicate max_top_up / max-top-up, overflow, non-HTTPS, unquoted bytes, non-canonical sf-binary.
        let dup = format!("{header}, max-top-up=1");
        assert!(matches!(
            SpendChallenge::parse(&dup, None),
            Err(Error::Malformed)
        ));
        let overflow = format!(
            "moderator_url=\"https://mod.example/\", response_url=\"https://mod.example/\", spend={}, max_top_up=1, spend_context=::",
            u64::MAX
        );
        assert!(matches!(
            SpendChallenge::parse(&overflow, None),
            Err(Error::Amount)
        ));
        let insecure = "moderator_url=\"http://mod.example/\", response_url=\"https://mod.example/\", spend=1, max_top_up=0, spend_context=::";
        assert!(matches!(
            SpendChallenge::parse(insecure, None),
            Err(Error::Malformed)
        ));
        let unquoted_ctx = "moderator_url=\"https://mod.example/\", response_url=\"https://mod.example/\", spend=1, max_top_up=0, spend_context=Y3R4";
        assert!(matches!(
            SpendChallenge::parse(unquoted_ctx, None),
            Err(Error::Malformed)
        ));
        // Non-canonical trailing bits in sf-binary (0x01 in last bit of 'B' vs 'A' for "AA==").
        let non_canonical = "moderator_url=\"https://mod.example/\", response_url=\"https://mod.example/\", spend=1, max_top_up=0, spend_context=:AB==:";
        assert!(matches!(
            SpendChallenge::parse(non_canonical, None),
            Err(Error::Malformed)
        ));

        // SpendReceipt roundtrip (sf-binary Display + quoted base64url compat).
        let receipt = SpendReceipt::new(b"receipt-bytes".to_vec()).unwrap();
        let receipt_hdr = receipt.to_string();
        assert!(receipt_hdr.starts_with("receipt=:"));
        assert_eq!(SpendReceipt::parse(&receipt_hdr).unwrap(), receipt);
        let quoted_receipt = format!("receipt=\"{}\"", encode_base64url(b"receipt-bytes"));
        assert_eq!(SpendReceipt::parse(&quoted_receipt).unwrap(), receipt);
        assert!(matches!(
            SpendReceipt::parse("receipt=::"),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            SpendReceipt::parse("receipt=AA"),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            SpendReceipt::parse("receipt=:AA==:, receipt=:AA==:"),
            Err(Error::Malformed)
        ));

        // MoleUpdate roundtrip with comma and semicolon separators and quoted base64url compat.
        let update = MoleUpdate::new(b"rcpt".to_vec(), b"rctx".to_vec()).unwrap();
        let update_hdr = update.to_string();
        assert_eq!(MoleUpdate::parse(&update_hdr).unwrap(), update);
        let semi = format!(
            "receipt=\"{}\"; refund_context=\"{}\"",
            encode_base64url(b"rcpt"),
            encode_base64url(b"rctx")
        );
        assert_eq!(MoleUpdate::parse(&semi).unwrap(), update);
        assert!(matches!(
            MoleUpdate::parse("receipt=:AA==:"),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            MoleUpdate::parse("receipt=::, refund_context=:AA==:"),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            MoleUpdate::parse("receipt=:AA==:, refund_context=:AA==:, receipt=:AA==:"),
            Err(Error::Malformed)
        ));

        // Content-Type checks across PR #206 media types.
        check_content_type(ENDORSEMENT_REQUEST, ENDORSEMENT_REQUEST).unwrap();
        check_content_type(ISSUANCE_RESPONSE, ISSUANCE_RESPONSE).unwrap();
        check_content_type(PRESENTATION_AND_UPDATE, PRESENTATION_AND_UPDATE).unwrap();
        check_content_type(RECEIPT_AND_UPDATE, RECEIPT_AND_UPDATE).unwrap();
        check_content_type(FINALIZE, FINALIZE).unwrap();
        check_content_type(UPDATE, UPDATE).unwrap();
        check_content_type(
            "application/mole-moderator-configuration+json; charset=utf-8",
            MODERATOR_CONFIGURATION,
        )
        .unwrap();
        assert!(matches!(
            check_content_type(ENDORSEMENT_REQUEST, ISSUANCE_RESPONSE),
            Err(Error::Mismatch)
        ));
    }
}
