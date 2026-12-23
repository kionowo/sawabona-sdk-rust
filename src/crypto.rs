//! Geometric-proof computation, backed by the shared `sawabona-proof` kernel.
//!
//! The SDK does not reimplement the proof pipeline: it calls the exact same
//! crate the server uses (`sawabona-proof`), so the proof is byte-identical by
//! construction — there is no cross-language/cross-impl drift to keep in sync.

use base64::{engine::general_purpose, Engine};
use zeroize::Zeroize;

use sawabona_proof::crypto::{derive_key, hmac_sha256};
use sawabona_proof::proof::{
    build_tile, compute_gpv, compute_proof as compute_gpv_proof, derive_figure_index,
    derive_geo_params, derive_proof_key, derive_target_set, figure_descriptor,
};
use sawabona_proof::targets::resolve_collection;

use crate::error::SawabonaError;
use crate::types::{GeometricOp, ProofPayload};

/// SHA-256 hash → hex string, the kernel's.
pub(crate) use sawabona_proof::crypto::sha256_hex;

/// Convert a client-facing `GeometricOp` (`{op_type, params}`) into the engine
/// format (`{type, ...params}`) the tile builder expects. Mirrors the server's
/// `geometric_op_to_engine_op`.
fn op_to_engine_value(op: &GeometricOp) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "type".to_string(),
        serde_json::Value::String(op.op_type.clone()),
    );
    for (k, v) in &op.params {
        map.insert(k.clone(), v.clone());
    }
    serde_json::Value::Object(map)
}

/// Compute the geometric proof for a challenge, driving the single canonical
/// protocol via the shared kernel:
///
/// 1. derive the bootstrap secret (HKDF over `device_hash:code_hash:challenge_id`),
/// 2. select the figure (`derive_figure_index`) and fold its descriptor into the
///    final proof key (`derive_proof_key`),
/// 3. HMAC the operations under that descriptor-bound key, and
/// 4. when the challenge requires it, build the seeded single-figure tile and
///    sign its canonical GPV.
///
/// `proof_version` must be 1 (the only canonical protocol); anything else is
/// rejected before any cryptographic work.
pub(crate) fn compute_proof(
    license_key: &str,
    device_hash: &str,
    challenge_id: &str,
    seed: u64,
    ops: &[GeometricOp],
    proof_version: u8,
    require_gpv: bool,
) -> Result<ProofPayload, SawabonaError> {
    if proof_version != 1 {
        return Err(SawabonaError::Crypto(format!(
            "unsupported proof protocol version: {proof_version}. Please upgrade your client."
        )));
    }

    // 1. Bootstrap secret — identical derivation to the server.
    let code_hash = sha256_hex(b"geometric_proof_core");
    let info = format!("{device_hash}:{code_hash}:{challenge_id}");
    let mut bootstrap = derive_key(license_key.as_bytes(), info.as_bytes(), 32)
        .map_err(|e| SawabonaError::Crypto(format!("HKDF derivation failed: {e}")))?;

    // 2. Resolve the collection, select the figure, and fold its descriptor into
    //    the final proof key.
    //
    // The family is DERIVED from the bootstrap secret, not taken from the
    // challenge. The server does not announce it, so that an observer reading
    // the traffic learns neither the family nor the figure;
    // both sides derive the same one from the same secret. Reading it off the
    // response defaulted to one of three families and the engine refused the
    // other two.
    let target_set = derive_target_set(&bootstrap, challenge_id);
    let collection = resolve_collection(target_set)
        .ok_or_else(|| SawabonaError::Crypto(format!("unknown target set: {target_set}")))?;
    let figure_index = derive_figure_index(&bootstrap, challenge_id, collection.count());
    let descriptor = figure_descriptor(collection.as_ref(), figure_index).ok_or_else(|| {
        SawabonaError::Crypto(format!(
            "figure index {figure_index} out of bounds for target set {target_set}"
        ))
    })?;
    let mut proof_key = derive_proof_key(&bootstrap, challenge_id, &descriptor);
    bootstrap.zeroize();

    // 3. HMAC proof under the descriptor-bound key.
    let mut proof_data: Vec<u8> = Vec::new();
    proof_data.extend_from_slice(&seed.to_le_bytes());
    proof_data.extend_from_slice(challenge_id.as_bytes());
    for op in ops {
        let op_json = serde_json::to_string(op)
            .map_err(|e| SawabonaError::Crypto(format!("JSON serialization failed: {e}")))?;
        let op_sig = hmac_sha256(&proof_key, op_json.as_bytes());
        proof_data.extend_from_slice(&op_sig);
    }
    let final_proof = hmac_sha256(&proof_key, &proof_data);
    let proof_b64 = general_purpose::STANDARD.encode(&final_proof);

    // 4. GPV second factor — only when the challenge requires it. The figure
    //    selection and proof key are already computed, so here we only build the
    //    seeded single-figure tile and sign its canonical GPV under the same key.
    let gpv_proof = if require_gpv {
        let engine_ops: Vec<serde_json::Value> = ops.iter().map(op_to_engine_value).collect();
        let geo_params = derive_geo_params(&proof_key, challenge_id);
        let tile = build_tile(
            seed,
            collection.as_ref(),
            &engine_ops,
            figure_index,
            &geo_params,
        )
        .map_err(|e| SawabonaError::Crypto(format!("tile build failed: {e}")))?;
        let gpv = compute_gpv(&tile);
        let gpv_bytes = compute_gpv_proof(&gpv, challenge_id, &proof_key)
            .map_err(|e| SawabonaError::Crypto(format!("GPV proof failed: {e}")))?;
        Some(general_purpose::STANDARD.encode(&gpv_bytes))
    } else {
        None
    };

    proof_key.zeroize();

    Ok(ProofPayload {
        challenge_id: challenge_id.to_string(),
        proof: proof_b64,
        gpv_proof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ops_translate() -> Vec<GeometricOp> {
        let mut params = BTreeMap::new();
        params.insert("x".to_string(), serde_json::json!(10));
        vec![GeometricOp {
            op_type: "translate".to_string(),
            params,
        }]
    }

    #[test]
    fn proof_is_deterministic() {
        let ops = ops_translate();
        let p1 = compute_proof("key", "dev", "ch1", 42, &ops, 1, false).unwrap();
        let p2 = compute_proof("key", "dev", "ch1", 42, &ops, 1, false).unwrap();
        assert_eq!(p1.proof, p2.proof);
        assert!(
            p1.gpv_proof.is_none(),
            "no GPV proof when require_gpv = false"
        );
    }

    #[test]
    fn different_challenges_produce_different_proofs() {
        let p1 = compute_proof("key", "dev", "ch1", 1, &[], 1, false).unwrap();
        let p2 = compute_proof("key", "dev", "ch2", 1, &[], 1, false).unwrap();
        assert_ne!(p1.proof, p2.proof);
    }

    #[test]
    fn proof_is_valid_base64() {
        let proof = compute_proof("key", "dev", "ch", 0, &[], 1, false).unwrap();
        let decoded = general_purpose::STANDARD.decode(&proof.proof);
        assert!(decoded.is_ok());
        assert_eq!(decoded.unwrap().len(), 32); // HMAC-SHA256 → 32 bytes
    }

    #[test]
    fn gpv_proof_present_and_valid_when_required() {
        let ops = ops_translate();
        let p = compute_proof("key", "dev", "ch1", 42, &ops, 1, true).unwrap();
        let gpv = p.gpv_proof.expect("GPV proof required");
        let decoded = general_purpose::STANDARD
            .decode(&gpv)
            .expect("valid base64");
        assert_eq!(decoded.len(), 32);
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let err = compute_proof("key", "dev", "ch", 0, &[], 2, false);
        assert!(err.is_err(), "proof_version != 1 must be rejected");
    }
}
