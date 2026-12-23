//! Public data types returned by the SDK.

use serde::{Deserialize, Serialize};
#[cfg(feature = "online")]
use std::collections::BTreeMap;

/// Result of a license validation call.
///
/// Plan and feature fields come from the verified signed entitlement, never
/// from the unsigned HTTP response body — see the README, "Trust and
/// production".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    /// `"success"` on valid license.
    pub status: String,
    /// JWT token for downstream use.
    pub token: String,
    /// Enabled feature flags, from the verified signed entitlement (from the
    /// JWT payload, not verifiable client-side, only under the development
    /// opt-in `allow_unsigned_fallback`).
    pub features: Vec<String>,
    /// Plan slug, from the same source as `features` — the product's plan
    /// identity (`pro_monthly`). Not the level: see [`Self::tier`].
    pub plan: Option<String>,
    /// Commercial LEVEL (`tier0`..`tier3`), from the same source. Every
    /// product's plan at a given rank shares one tier, so the level alone
    /// cannot identify a plan.
    pub tier: Option<String>,
    /// Human-readable plan name, from the same source.
    pub plan_name: Option<String>,
    /// Where the result came from: always `"online"` (this client keeps no
    /// cache).
    pub source: String,
    /// Current number of devices using this license.
    pub device_count: Option<u32>,
    /// Maximum devices allowed by the license.
    pub device_limit: Option<u32>,
}

impl ValidationResult {
    /// Returns `true` when the license passed validation.
    pub fn is_valid(&self) -> bool {
        self.status == "valid" || self.status == "success"
    }

    /// Check whether a specific feature is enabled.
    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }
}

/// Result of a usage-tracking call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageTrackingResult {
    pub status: String,
    pub message: String,
    pub current_usage: Option<u64>,
    pub usage_limit: Option<u64>,
}

// ------------------------------------------------------------------
// Internal protocol types (not exported)
// ------------------------------------------------------------------

#[cfg(feature = "online")]
fn default_proof_version() -> u8 {
    1
}

#[cfg(feature = "online")]
#[derive(Debug, Deserialize)]
pub(crate) struct ChallengeResponse {
    pub challenge_id: String,
    pub seed: u64,
    pub ops: Vec<GeometricOp>,
    #[allow(dead_code)]
    pub expires_at: String,
    /// Whether the server requires a GPV second factor for this challenge.
    #[serde(default)]
    pub require_gpv: bool,
    /// Proof protocol version the server issued. There is a single canonical
    /// protocol (1); the client rejects anything else.
    #[serde(default = "default_proof_version")]
    pub proof_version: u8,
    // No target_set. The challenge does not carry it: the figure family is derived from the bootstrap secret on both sides, so
    // nothing on the wire names it. A `#[serde(default)]` here would silently
    // supply a family the server did not choose, which is what the removed
    // `default_target_set` did: "greek", one of three, right a third of the time.
}

#[cfg(feature = "online")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GeometricOp {
    pub op_type: String,
    /// `BTreeMap` (not `HashMap`) so the serialized key order is deterministic
    /// and byte-identical to the server's canonical op serialization — the
    /// per-op HMAC depends on it.
    pub params: BTreeMap<String, serde_json::Value>,
}

#[cfg(feature = "online")]
#[derive(Debug, Serialize)]
pub(crate) struct ProofPayload {
    pub challenge_id: String,
    pub proof: String,
    /// Base64 GPV proof — present only when the challenge required it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpv_proof: Option<String>,
}

#[cfg(feature = "online")]
#[derive(Debug, Deserialize)]
pub(crate) struct ServerValidationResponse {
    pub token: String,
    /// Informational only — entitlement decisions MUST be derived from
    /// the signed JWT claims in ``token``.  Kept for diagnostic logging
    /// and protocol compatibility with the server response shape.
    #[allow(dead_code)]
    pub features: Vec<String>,
    #[allow(dead_code)]
    pub expires_at: String,
    #[allow(dead_code)]
    pub permit: Option<String>,
    #[allow(dead_code)]
    pub quota: Option<u64>,
    pub device_count: Option<u32>,
    pub device_limit: Option<u32>,
    /// Ed25519-signed, client-verifiable entitlement. Present when the
    /// server has a catalog signing key configured. Verified against a
    /// build-pinned public key — this is the real integrity anchor (the
    /// `token` JWT is HS256 and cannot be verified client-side).
    #[serde(default)]
    pub signed_entitlement: Option<crate::entitlement::SignedEntitlement>,
}
