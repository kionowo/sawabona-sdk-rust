//! Client-side verification of the Ed25519 **signed entitlement** envelope.
//!
//! The validation response carries two integrity artifacts:
//!
//! * `token` — an HS256 JWT. *Symmetric*: only the server (holding the
//!   secret) can verify it. This client has no secret and must never ship
//!   one, so it cannot cryptographically verify the JWT — online it trusts
//!   the server over TLS.
//! * `signed_entitlement` — an **Ed25519**-signed envelope. *Asymmetric*:
//!   this client verifies it against a **build-time-pinned public key**, no
//!   secret required. This is the real integrity anchor.
//!
//! Pin the publisher's public key(s) at build/init time via [`TrustedKeys`]
//! and the SDK will refuse any entitlement it can't verify. There is
//! deliberately no `alg` field on the envelope: the algorithm is fixed
//! Ed25519, which removes the JWT algorithm-confusion attack surface (a
//! public-key holder being coerced into an `HS256`/`none` verify).
//!
//! NOTE: this crate is a pure stateless HTTP client with **no local cache**,
//! so only the online check applies here. The other eight SDKs, which do keep
//! a cache, verify this same envelope again on cache load.

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;

use crate::error::SawabonaError;

/// Schema version of the signed entitlement payload this SDK understands.
pub const ENTITLEMENT_SCHEMA_VERSION: u32 = 1;
/// Fixed discriminator embedded in the signed payload.
pub const ENTITLEMENT_TOKEN_TYPE: &str = "entitlement_v1";

/// Domain separator for [`license_key_digest`] — the engine's and every SDK's.
///
/// A separator, and not a bare `sha256(key)`, so the digest is not the same
/// string as the `key_hash` the engine stores.
pub const LICENSE_KEY_BINDING_DOMAIN: &str = "sawabona-entitlement-key-binding:v1:";

/// The digest that binds a signed entitlement to the licence key presented:
/// lowercase hex SHA-256 over [`LICENSE_KEY_BINDING_DOMAIN`] followed by the
/// key. The engine signs it as `license_key_digest`; this client compares it
/// with the key it is configured with.
pub fn license_key_digest(license_key: &str) -> String {
    sawabona_proof::crypto::sha256_hex(
        format!("{LICENSE_KEY_BINDING_DOMAIN}{license_key}").as_bytes(),
    )
}

/// The signed claims (mirror of the engine's `EntitlementClaims`). Parsed
/// from the verified payload bytes — never trust these before
/// [`verify_entitlement`] returns them.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct EntitlementClaims {
    pub schema_version: u32,
    pub token_type: String,
    pub kid: String,
    pub license_id: String,
    pub tenant_id: String,
    pub product_slug: String,
    #[serde(default)]
    pub plan: Option<String>,
    /// Commercial LEVEL (`tier0`..`tier3`). `None` on envelopes signed before
    /// the field existed — absent means UNKNOWN, never a level guessed from
    /// the slug's spelling.
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub plan_name: Option<String>,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub entitlements: Option<serde_json::Value>,
    #[serde(default)]
    pub device_hash: Option<String>,
    #[serde(default)]
    pub challenge_nonce: Option<String>,
    /// Which licence KEY this entitlement was issued for — see
    /// [`license_key_digest`]. `None` only on envelopes signed by an engine
    /// older than the field.
    #[serde(default)]
    pub license_key_digest: Option<String>,
    pub jti: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
}

/// The Ed25519-signed envelope as returned by the server / cached offline.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct SignedEntitlement {
    pub schema_version: u32,
    pub kid: String,
    pub payload_b64: String,
    pub signature: String,
}

/// The hosts served by Sawabona's hosted engine. A client whose server URL
/// names one of them (exact match, case-insensitive) trusts
/// [`HOSTED_TRUST_ANCHORS`] in addition to anything pinned.
///
/// Canonical source: `docs/hosted-trust-anchors.json` in the engine
/// repository. Change it there first, then here and in every other SDK.
pub const HOSTED_HOSTS: &[&str] = &["api.sawabona.dev"];

/// One public key the hosted engine signs entitlements with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostedTrustAnchor {
    pub kid: &'static str,
    pub algorithm: &'static str,
    /// Standard base64 of the 32-byte Ed25519 public key.
    pub public_key_b64: &'static str,
}

/// The hosted engine's signing keys, embedded in the binary.
///
/// Embedded rather than fetched: a licence's adversary is the machine's own
/// user, who can install a CA and answer any https request, so a key fetched at
/// run time anchors nothing. A key compiled in does.
///
/// Canonical source: `docs/hosted-trust-anchors.json` in the engine
/// repository. Rotating: add the new key there and here, release, wait for
/// adoption, then remove the old one.
pub const HOSTED_TRUST_ANCHORS: &[HostedTrustAnchor] = &[HostedTrustAnchor {
    kid: "ed25519-catalog-1",
    algorithm: "Ed25519",
    public_key_b64: "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=",
}];

/// Whether `host` is one of [`HOSTED_HOSTS`]: exact, ASCII case-insensitive.
pub fn is_hosted_host(host: &str) -> bool {
    HOSTED_HOSTS.iter().any(|h| h.eq_ignore_ascii_case(host))
}

/// A set of pinned `{kid -> public key}` trust anchors.
///
/// Pin the publisher's key(s) at build time. Ship an array so the signer can
/// rotate: add the next kid to clients, wait for adoption, then switch the
/// signer. **Never** fetch the key from the server at runtime — when the
/// adversary is the client operator, a fetched key is no trust anchor.
#[derive(Debug, Clone, Default)]
pub struct TrustedKeys {
    keys: HashMap<String, VerifyingKey>,
}

impl TrustedKeys {
    /// Empty set — verification will deny everything (unknown kid).
    pub fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    /// Pin one base64 (standard, 32-byte) Ed25519 public key under `kid`.
    pub fn with_key(
        mut self,
        kid: impl Into<String>,
        public_key_b64: &str,
    ) -> Result<Self, SawabonaError> {
        let bytes = B64
            .decode(public_key_b64.as_bytes())
            .map_err(|e| SawabonaError::license_invalid(format!("bad pinned key base64: {e}")))?;
        let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            SawabonaError::license_invalid(format!(
                "pinned key must be 32 bytes, got {}",
                bytes.len()
            ))
        })?;
        let vk = VerifyingKey::from_bytes(&arr)
            .map_err(|e| SawabonaError::license_invalid(format!("invalid pinned key: {e}")))?;
        self.keys.insert(kid.into(), vk);
        Ok(self)
    }

    /// True when no keys are pinned (verification is unavailable).
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// True when a key is pinned under `kid`.
    pub fn contains(&self, kid: &str) -> bool {
        self.keys.contains_key(kid)
    }

    pub(crate) fn get(&self, kid: &str) -> Option<&VerifyingKey> {
        self.keys.get(kid)
    }
}

/// Verify a signed entitlement against the pinned keys and the wall clock.
///
/// Returns the parsed claims on success. **Every** failure is an
/// authoritative denial ([`SawabonaError::LicenseInvalid`]) — the caller
/// MUST NOT fall back to the unsigned body or a cached value on error.
///
/// `now_unix` is the current unix time in seconds (injected for testability).
pub fn verify_entitlement(
    envelope: &SignedEntitlement,
    keys: &TrustedKeys,
    now_unix: i64,
) -> Result<EntitlementClaims, SawabonaError> {
    if envelope.schema_version != ENTITLEMENT_SCHEMA_VERSION {
        return Err(SawabonaError::license_invalid(format!(
            "unsupported entitlement schema_version {} (this SDK speaks {})",
            envelope.schema_version, ENTITLEMENT_SCHEMA_VERSION
        )));
    }

    // Unknown kid -> denial (never "skip the check").
    let vk = keys.get(&envelope.kid).ok_or_else(|| {
        SawabonaError::license_invalid(format!("no pinned public key for kid '{}'", envelope.kid))
    })?;

    let sig_bytes = B64
        .decode(envelope.signature.as_bytes())
        .map_err(|e| SawabonaError::license_invalid(format!("bad signature base64: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
        SawabonaError::license_invalid(format!(
            "signature must be 64 bytes, got {}",
            sig_bytes.len()
        ))
    })?;
    let sig = Signature::from_bytes(&sig_arr);

    let payload_bytes = B64
        .decode(envelope.payload_b64.as_bytes())
        .map_err(|e| SawabonaError::license_invalid(format!("bad payload base64: {e}")))?;

    vk.verify(&payload_bytes, &sig).map_err(|_| {
        SawabonaError::license_invalid("entitlement signature verification failed".to_string())
    })?;

    let claims: EntitlementClaims = serde_json::from_slice(&payload_bytes).map_err(|e| {
        SawabonaError::license_invalid(format!("malformed entitlement payload: {e}"))
    })?;

    // The signed copies are authoritative — reject a swapped envelope.
    if claims.schema_version != envelope.schema_version {
        return Err(SawabonaError::license_invalid(
            "entitlement schema_version mismatch".to_string(),
        ));
    }
    if claims.kid != envelope.kid {
        return Err(SawabonaError::license_invalid(
            "entitlement kid mismatch between envelope and signed payload".to_string(),
        ));
    }
    if claims.token_type != ENTITLEMENT_TOKEN_TYPE {
        return Err(SawabonaError::license_invalid(format!(
            "unexpected entitlement token_type '{}'",
            claims.token_type
        )));
    }

    // Authenticity != currency: enforce the temporal window. An expired
    // entitlement is rejected even when a caller might otherwise honor an
    // offline grace period (the grace window replays a cached token; `exp` is
    // what bounds that replay).
    if now_unix < claims.nbf {
        return Err(SawabonaError::license_invalid(format!(
            "entitlement not yet valid (nbf={}, now={})",
            claims.nbf, now_unix
        )));
    }
    if now_unix >= claims.exp {
        return Err(SawabonaError::license_invalid(format!(
            "entitlement expired (exp={}, now={})",
            claims.exp, now_unix
        )));
    }

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cross-impl KAT — see ../../sawabona/docs/security/entitlement_kat.json.
    // This exact envelope, verified against this exact pinned pubkey, must
    // recover these claims; any mutation must be denied.
    const KAT_PUBKEY_B64: &str = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
    const KAT_KID: &str = "ed25519-catalog-1";
    const KAT_PAYLOAD_B64: &str = "eyJzY2hlbWFfdmVyc2lvbiI6MSwidG9rZW5fdHlwZSI6ImVudGl0bGVtZW50X3YxIiwia2lkIjoiZWQyNTUxOS1jYXRhbG9nLTEiLCJsaWNlbnNlX2lkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwidGVuYW50X2lkIjoidGVuYW50LWFiYyIsInByb2R1Y3Rfc2x1ZyI6IndpZGdldCIsInBsYW4iOiJoYXJtb255IiwicGxhbl9uYW1lIjoiSGFybW9ueSIsImZlYXR1cmVzIjpbImhhcm1vbnkiXSwiZGV2aWNlX2hhc2giOiJkZXZpY2UtaGFzaC14eXoiLCJjaGFsbGVuZ2Vfbm9uY2UiOiJjaGFsbGVuZ2UtMTIzIiwianRpIjoianRpLTAwMDEiLCJpYXQiOjE3ODEyNTg0MDAsIm5iZiI6MTc4MTI1ODQwMCwiZXhwIjoxNzgxNDMxMjAwfQ==";
    const KAT_SIGNATURE: &str =
        "DFLcY+1xz7AvafUgl4+L1b7FT4Fk4nSge4huX61HC7OTPzg9bbNIBVQiK4x2rv09KxtdHBs7ulPEQc8wAxfFBQ==";
    // A time inside [nbf, exp) for the KAT vector (iat=1781258400, +48h).
    const KAT_NOW: i64 = 1781258400 + 3600;

    fn kat_envelope() -> SignedEntitlement {
        SignedEntitlement {
            schema_version: 1,
            kid: KAT_KID.to_string(),
            payload_b64: KAT_PAYLOAD_B64.to_string(),
            signature: KAT_SIGNATURE.to_string(),
        }
    }

    fn kat_keys() -> TrustedKeys {
        TrustedKeys::new()
            .with_key(KAT_KID, KAT_PUBKEY_B64)
            .unwrap()
    }

    #[test]
    fn kat_verifies_and_recovers_claims() {
        let claims = verify_entitlement(&kat_envelope(), &kat_keys(), KAT_NOW).unwrap();
        assert_eq!(claims.license_id, "11111111-1111-1111-1111-111111111111");
        assert_eq!(claims.tenant_id, "tenant-abc");
        assert_eq!(claims.product_slug, "widget");
        assert_eq!(claims.plan.as_deref(), Some("harmony"));
        assert_eq!(claims.features, vec!["harmony".to_string()]);
        assert_eq!(claims.device_hash.as_deref(), Some("device-hash-xyz"));
    }

    #[test]
    fn kat_tampered_payload_is_denied() {
        let mut env = kat_envelope();
        // Flip one base64 char in the payload.
        let mut p = env.payload_b64.clone().into_bytes();
        p[10] = if p[10] == b'A' { b'B' } else { b'A' };
        env.payload_b64 = String::from_utf8(p).unwrap();
        assert!(verify_entitlement(&env, &kat_keys(), KAT_NOW).is_err());
    }

    #[test]
    fn kat_wrong_key_is_denied() {
        // Pin a different (but valid) key under the same kid.
        let other = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let keys = TrustedKeys::new().with_key(KAT_KID, other).unwrap();
        assert!(verify_entitlement(&kat_envelope(), &keys, KAT_NOW).is_err());
    }

    #[test]
    fn unknown_kid_is_denied() {
        let keys = TrustedKeys::new()
            .with_key("some-other-kid", KAT_PUBKEY_B64)
            .unwrap();
        assert!(verify_entitlement(&kat_envelope(), &keys, KAT_NOW).is_err());
    }

    #[test]
    fn empty_keyset_denies() {
        assert!(verify_entitlement(&kat_envelope(), &TrustedKeys::new(), KAT_NOW).is_err());
    }

    #[test]
    fn expired_is_denied() {
        // now past exp (iat + 48h)
        let after_exp = 1781258400 + 48 * 3600 + 1;
        assert!(verify_entitlement(&kat_envelope(), &kat_keys(), after_exp).is_err());
    }

    #[test]
    fn not_yet_valid_is_denied() {
        assert!(verify_entitlement(&kat_envelope(), &kat_keys(), 1781258400 - 1).is_err());
    }
}
