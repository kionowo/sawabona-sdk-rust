//! Verifying an **offline licence token** with no network at all.
//!
//! The engine issues it to `POST /api/v1/licenses/{id}/offline-token` (an
//! operator) or `POST /api/v1/licenses/self/offline-token` (the holder, where
//! the plan allows): one JSON envelope,
//! `{schema_version, payload_b64, signature, kid}`, whose `signature` is
//! Ed25519 over the decoded bytes of `payload_b64`. The product owner's
//! registered key signs it, or the engine's catalogue key when the owner
//! registered none; `kid` names which.
//!
//! This module needs nothing but the bytes, the pinned keys and the time, and
//! compiles without the HTTP client: depend on the crate with
//! `default-features = false` and nothing that can open a connection is built.
//!
//! The keys are the caller's, passed in code ([`TrustedKeys`]). Never read
//! them from a file or the environment the holder controls, and never fetch
//! them: on a machine the holder owns, a key the program obtains at run time
//! is no anchor.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Verifier};
use serde::Deserialize;
use serde_json::Value;

use crate::entitlement::TrustedKeys;

/// Envelope and payload `schema_version` this SDK reads.
pub const OFFLINE_TOKEN_SCHEMA_VERSION: u64 = 1;
/// The payload's `token_type`.
pub const OFFLINE_TOKEN_TYPE: &str = "offline_license_token_v1";
/// How far `now` may be before `issued_at` and still be accepted: a machine
/// clock a few minutes behind the engine's must not refuse a fresh token.
pub const OFFLINE_CLOCK_SKEW_SECS: i64 = 300;
/// The largest envelope read. An engine envelope is under 2 KiB.
pub const OFFLINE_TOKEN_MAX_BYTES: usize = 64 * 1024;

/// Why a token was refused. [`OfflineRefusal::code`] is the stable machine
/// code; it is never reworded once published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfflineRefusal {
    /// Not an envelope this SDK can read: too large, not JSON, a field
    /// missing or of the wrong type, bad base64, a payload that is not a JSON
    /// object, or a timestamp that is not `YYYY-MM-DDTHH:MM:SSZ`.
    Unreadable,
    /// `kid` names no key the caller pinned.
    UnknownKey,
    /// The signature does not verify over the payload with that key.
    SignatureInvalid,
    /// A `schema_version` other than 1, or a `token_type` other than
    /// `offline_license_token_v1`: a different signed artefact, or a newer one.
    Unsupported,
    /// The token is for another product.
    WrongProduct,
    /// `now` is more than [`OFFLINE_CLOCK_SKEW_SECS`] before `issued_at`.
    NotYetValid,
    /// `now` is at or after `expires_at`.
    Expired,
}

impl OfflineRefusal {
    /// Every refusal, in the order the checks run.
    pub const ALL: [OfflineRefusal; 7] = [
        OfflineRefusal::Unreadable,
        OfflineRefusal::UnknownKey,
        OfflineRefusal::SignatureInvalid,
        OfflineRefusal::Unsupported,
        OfflineRefusal::WrongProduct,
        OfflineRefusal::NotYetValid,
        OfflineRefusal::Expired,
    ];

    /// The stable code: lowercase, underscores.
    pub fn code(self) -> &'static str {
        match self {
            OfflineRefusal::Unreadable => "offline_token_unreadable",
            OfflineRefusal::UnknownKey => "offline_token_unknown_key",
            OfflineRefusal::SignatureInvalid => "offline_token_signature_invalid",
            OfflineRefusal::Unsupported => "offline_token_unsupported",
            OfflineRefusal::WrongProduct => "offline_token_wrong_product",
            OfflineRefusal::NotYetValid => "offline_token_not_yet_valid",
            OfflineRefusal::Expired => "offline_token_expired",
        }
    }
}

/// A refused token: the code to branch on, and a sentence to show.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message} ({})", reason.code())]
pub struct OfflineTokenRefused {
    pub reason: OfflineRefusal,
    pub message: String,
}

fn refuse<T>(reason: OfflineRefusal, message: impl Into<String>) -> Result<T, OfflineTokenRefused> {
    Err(OfflineTokenRefused {
        reason,
        message: message.into(),
    })
}

/// The verified payload. Times are unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineLicence {
    /// The key that signed it.
    pub kid: String,
    pub license_id: String,
    /// SHA-256 hex of the licence key, for a product that also holds the key.
    pub license_key_hash: String,
    pub tenant_id: String,
    pub product_slug: String,
    pub plan_slug: String,
    pub tier: String,
    pub issued_at: i64,
    pub expires_at: i64,
    /// What of the product the licence covers, in the vendor's words. `None`
    /// means all of it; the product decides what a word opens.
    pub scope: Option<Vec<String>>,
    /// Facts about the licence in the vendor's words, such as the name of the
    /// application it is sold for. Empty when the licence has none.
    pub metadata: std::collections::BTreeMap<String, String>,
    /// How many of the vendor's unit were bought: committers, seats. `None`
    /// when the licence sells no quantity. The SDK counts nothing against it.
    pub quantity: Option<i32>,
    /// How many machines the licence may run on: the engine's "Max
    /// activations", signed for a licence that counts machines. `None` when
    /// the token states no ceiling, as every token issued before the field
    /// did. The SDK counts nothing against it; the product does.
    pub max_activations: Option<i32>,
}

#[derive(Deserialize)]
struct Envelope {
    schema_version: u64,
    payload_b64: String,
    signature: String,
    kid: String,
}

/// JSON in which no object writes a key twice. serde_json keeps the last of
/// two, so a token naming two `kid`s would be read by the second; walking the
/// document once refuses it instead. serde_json itself refuses an escaped lone
/// surrogate.
fn strict_json(bytes: &[u8]) -> bool {
    struct Strict;
    impl<'de> serde::Deserialize<'de> for Strict {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(StrictVisitor)
        }
    }
    struct StrictVisitor;
    impl<'de> serde::de::Visitor<'de> for StrictVisitor {
        type Value = Strict;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, _: bool) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_str<E>(self, _: &str) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_unit<E>(self) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
            while seq.next_element::<Strict>()?.is_some() {}
            Ok(Strict)
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key) {
                    return Err(serde::de::Error::custom("a key is written twice"));
                }
                map.next_value::<Strict>()?;
            }
            Ok(Strict)
        }
    }
    serde_json::from_slice::<Strict>(bytes).is_ok()
}

/// A payload field as a string, or `None`.
fn text(payload: &serde_json::Map<String, Value>, name: &str) -> Option<String> {
    payload
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// An optional field: absent and `null` are the same.
fn present<'a>(payload: &'a serde_json::Map<String, Value>, name: &str) -> Option<&'a Value> {
    payload.get(name).filter(|v| !v.is_null())
}

/// Standard base64, padded, and canonical: the bytes re-encode to the same
/// text. A decoder that ignored the unused trailing bits would accept two
/// spellings of one signature.
fn decode_canonical(text: &str) -> Option<Vec<u8>> {
    let bytes = B64.decode(text.as_bytes()).ok()?;
    (B64.encode(&bytes) == text).then_some(bytes)
}

/// Verify an offline token and return its payload.
///
/// `envelope` is the file's bytes. `product_slug` is the product this build
/// is. `now_unix` is the current time in unix seconds; the machine's clock is
/// the only one an air-gapped site has.
///
/// The checks run in this order and the first failure is returned: the
/// envelope is readable, `kid` is pinned, the signature verifies, the
/// versions and type are this SDK's, the payload is complete, the product
/// matches, and `now` is inside `[issued_at - 300 s, expires_at)`.
pub fn verify_offline_token(
    envelope: &[u8],
    keys: &TrustedKeys,
    product_slug: &str,
    now_unix: i64,
) -> Result<OfflineLicence, OfflineTokenRefused> {
    use OfflineRefusal::*;

    if envelope.len() > OFFLINE_TOKEN_MAX_BYTES {
        return refuse(
            Unreadable,
            format!(
                "the token is {} bytes, over the {OFFLINE_TOKEN_MAX_BYTES} read",
                envelope.len()
            ),
        );
    }
    if std::str::from_utf8(envelope).is_err() {
        return refuse(Unreadable, "the token is not UTF-8 text");
    }
    if !strict_json(envelope) {
        return refuse(Unreadable, "not an offline-token envelope: not strict JSON");
    }
    let env: Envelope = match serde_json::from_slice(envelope) {
        Ok(env) => env,
        Err(e) => return refuse(Unreadable, format!("not an offline-token envelope: {e}")),
    };

    let Some(payload_bytes) = decode_canonical(&env.payload_b64) else {
        return refuse(Unreadable, "payload_b64 is not canonical base64");
    };
    let signature =
        match decode_canonical(&env.signature).and_then(|s| <[u8; 64]>::try_from(s).ok()) {
            Some(bytes) => Signature::from_bytes(&bytes),
            None => return refuse(Unreadable, "signature is not 64 bytes of base64"),
        };

    let Some(key) = keys.get(&env.kid) else {
        return refuse(UnknownKey, format!("no pinned key for kid '{}'", env.kid));
    };
    if key.verify(&payload_bytes, &signature).is_err() {
        return refuse(
            SignatureInvalid,
            format!("the signature does not verify with key '{}'", env.kid),
        );
    }

    if !strict_json(&payload_bytes) {
        return refuse(Unreadable, "the signed payload is not strict JSON");
    }
    let payload = match serde_json::from_slice::<Value>(&payload_bytes) {
        Ok(Value::Object(map))
            if map.contains_key("schema_version") && map.contains_key("token_type") =>
        {
            map
        }
        Ok(_) => return refuse(Unreadable, "the signed payload is not a token"),
        Err(e) => {
            return refuse(
                Unreadable,
                format!("the signed payload is not a token: {e}"),
            )
        }
    };
    let version = &payload["schema_version"];
    if env.schema_version != OFFLINE_TOKEN_SCHEMA_VERSION
        || version.as_u64() != Some(OFFLINE_TOKEN_SCHEMA_VERSION)
    {
        return refuse(
            Unsupported,
            format!(
                "schema_version {} / {version} (this SDK reads {OFFLINE_TOKEN_SCHEMA_VERSION})",
                env.schema_version
            ),
        );
    }
    let token_type = &payload["token_type"];
    if token_type.as_str() != Some(OFFLINE_TOKEN_TYPE) {
        return refuse(
            Unsupported,
            format!("token_type {token_type} is not {OFFLINE_TOKEN_TYPE}"),
        );
    }

    let incomplete = |field: &str| {
        refuse(
            Unreadable,
            format!("the signed payload is incomplete: {field}"),
        )
    };
    let [Some(license_id), Some(license_key_hash), Some(tenant_id), Some(token_product), Some(plan_slug), Some(tier), Some(issued), Some(expires)] =
        [
            "license_id",
            "license_key_hash",
            "tenant_id",
            "product_slug",
            "plan_slug",
            "tier",
            "issued_at",
            "expires_at",
        ]
        .map(|f| text(&payload, f))
    else {
        return incomplete("a required field is missing or not a string");
    };
    let scope = match present(&payload, "scope") {
        None => None,
        Some(v) => match serde_json::from_value::<Vec<String>>(v.clone()) {
            Ok(words) => Some(words),
            Err(_) => return incomplete("scope is not a list of strings"),
        },
    };
    let metadata = match present(&payload, "metadata") {
        None => Default::default(),
        Some(v) => match serde_json::from_value(v.clone()) {
            Ok(facts) => facts,
            Err(_) => return incomplete("metadata is not an object of strings"),
        },
    };
    // Both counts read one way: absent or null is none, anything but a whole
    // number from 1 to i32::MAX is unreadable, never "no limit".
    let count = |name: &str| -> Result<Option<i32>, ()> {
        match present(&payload, name) {
            None => Ok(None),
            Some(v) => v
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .filter(|n| *n >= 1)
                .map(Some)
                .ok_or(()),
        }
    };
    let Ok(quantity) = count("quantity") else {
        return incomplete("quantity is not a whole number of at least 1");
    };
    let Ok(max_activations) = count("max_activations") else {
        return incomplete("max_activations is not a whole number of at least 1");
    };
    let Some(issued_at) = parse_utc(&issued) else {
        return refuse(
            Unreadable,
            format!("issued_at '{issued}' is not YYYY-MM-DDTHH:MM:SSZ"),
        );
    };
    let Some(expires_at) = parse_utc(&expires) else {
        return refuse(
            Unreadable,
            format!("expires_at '{expires}' is not YYYY-MM-DDTHH:MM:SSZ"),
        );
    };

    if token_product != product_slug {
        return refuse(
            WrongProduct,
            format!("the token is for '{token_product}', this is '{product_slug}'"),
        );
    }
    if now_unix < issued_at - OFFLINE_CLOCK_SKEW_SECS {
        return refuse(
            NotYetValid,
            format!("the token is valid from {issued}; check this machine's clock"),
        );
    }
    if now_unix >= expires_at {
        return refuse(Expired, format!("the token expired at {expires}"));
    }

    Ok(OfflineLicence {
        kid: env.kid,
        license_id,
        license_key_hash,
        tenant_id,
        product_slug: token_product,
        plan_slug,
        tier,
        issued_at,
        expires_at,
        scope,
        metadata,
        quantity,
        max_activations,
    })
}

/// `YYYY-MM-DDTHH:MM:SSZ`, the one form the engine writes, to unix seconds.
fn parse_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> {
        b[from..to].iter().try_fold(0i64, |acc, c| {
            c.is_ascii_digit().then(|| acc * 10 + i64::from(c - b'0'))
        })
    };
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hh, mm, ss) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if y < 1
        || !(1..=12).contains(&m)
        || d < 1
        || d > month_days[(m - 1) as usize]
        || hh > 23
        || mm > 59
        || ss > 59
    {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3_600 + mm * 60 + ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json_refuses_a_key_twice_and_a_lone_surrogate_only() {
        assert!(strict_json(br#"{"a":{"b":1},"c":["\ud83d\ude00"]}"#));
        assert!(!strict_json(br#"{"a":1,"a":2}"#));
        assert!(!strict_json(br#"{"m":{"x":"1","x":"2"}}"#));
        assert!(!strict_json(br#"{"a":"\ud800"}"#));
        assert!(!strict_json(br#"{"a":"\udc00x"}"#));
    }

    #[test]
    fn the_epoch_and_a_leap_day_parse() {
        assert_eq!(parse_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc("2024-02-29T12:00:00Z"), Some(1_709_208_000));
    }

    #[test]
    fn any_other_form_is_refused() {
        for s in [
            "2023-02-29T00:00:00Z",
            "2026-09-10 09:40:00",
            "2026-09-10T09:40:00+00:00",
            "2026-13-01T00:00:00Z",
            "2026-09-10T24:00:00Z",
        ] {
            assert_eq!(parse_utc(s), None, "{s}");
        }
    }
}
