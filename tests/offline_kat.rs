//! The offline-token Known-Answer Test, shared with every SDK and checked
//! against the engine's signer: `sawabona/docs/security/offline_token_kat.json`.
//! It runs without the HTTP client, as an air-gapped product builds this crate.

use std::path::PathBuf;

use sawabona_sdk::{verify_offline_token, OfflineRefusal, TrustedKeys};

fn kat() -> serde_json::Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../sawabona/docs/security/offline_token_kat.json");
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "the offline-token KAT is not at {}: {e}. It is the engine's; check \
             out kionowo/sawabona beside this repository.",
            path.display()
        )
    });
    serde_json::from_str(&raw).expect("the KAT is not valid JSON")
}

fn keys(kat: &serde_json::Value) -> TrustedKeys {
    TrustedKeys::new()
        .with_key(
            kat["kid"].as_str().unwrap(),
            kat["pubkey_b64"].as_str().unwrap(),
        )
        .unwrap()
}

fn envelope_bytes(case: &serde_json::Value) -> Vec<u8> {
    use base64::Engine;
    if let Some(text) = case.get("envelope_text") {
        return text.as_str().unwrap().as_bytes().to_vec();
    }
    if let Some(b64) = case.get("envelope_b64") {
        return base64::engine::general_purpose::STANDARD
            .decode(b64.as_str().unwrap())
            .unwrap();
    }
    serde_json::to_vec(&case["envelope"]).unwrap()
}

fn run(
    case: &serde_json::Value,
    keys: &TrustedKeys,
) -> Result<sawabona_sdk::OfflineLicence, sawabona_sdk::OfflineTokenRefused> {
    verify_offline_token(
        &envelope_bytes(case),
        keys,
        case["product_slug"].as_str().unwrap(),
        case["now"].as_i64().unwrap(),
    )
}

#[test]
fn every_accepted_case_recovers_its_payload() {
    let kat = kat();
    let keys = keys(&kat);
    for case in kat["accepted"].as_array().unwrap() {
        let licence = run(case, &keys).unwrap_or_else(|e| panic!("{}: refused {e}", case["name"]));
        let p = &case["payload"];
        assert_eq!(licence.kid, kat["kid"].as_str().unwrap());
        assert_eq!(licence.license_id, p["license_id"].as_str().unwrap());
        assert_eq!(
            licence.license_key_hash,
            p["license_key_hash"].as_str().unwrap()
        );
        assert_eq!(licence.tenant_id, p["tenant_id"].as_str().unwrap());
        assert_eq!(licence.product_slug, p["product_slug"].as_str().unwrap());
        assert_eq!(licence.plan_slug, p["plan_slug"].as_str().unwrap());
        assert_eq!(licence.tier, p["tier"].as_str().unwrap());
        let scope: Option<Vec<String>> = p
            .get("scope")
            .map(|s| serde_json::from_value(s.clone()).unwrap());
        assert_eq!(licence.scope, scope, "{}", case["name"]);
        let metadata: std::collections::BTreeMap<String, String> = p
            .get("metadata")
            .map(|m| serde_json::from_value(m.clone()).unwrap())
            .unwrap_or_default();
        assert_eq!(licence.metadata, metadata, "{}", case["name"]);
        let quantity = p.get("quantity").map(|q| q.as_i64().unwrap() as i32);
        assert_eq!(licence.quantity, quantity, "{}", case["name"]);
        let max_activations = p.get("max_activations").map(|q| q.as_i64().unwrap() as i32);
        assert_eq!(licence.max_activations, max_activations, "{}", case["name"]);
    }
}

#[test]
fn every_refused_case_is_refused_with_its_code() {
    let kat = kat();
    let keys = keys(&kat);
    for case in kat["refused"].as_array().unwrap() {
        let refused = run(case, &keys).expect_err(&format!("{} was accepted", case["name"]));
        assert_eq!(
            refused.reason.code(),
            case["reason"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn the_kat_exercises_every_code() {
    let kat = kat();
    let used: Vec<&str> = kat["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["reason"].as_str().unwrap())
        .collect();
    for refusal in OfflineRefusal::ALL {
        assert!(
            used.contains(&refusal.code()),
            "no KAT case for {}",
            refusal.code()
        );
    }
}

#[test]
fn an_envelope_over_64_kib_is_unreadable() {
    let kat = kat();
    let big = vec![b' '; sawabona_sdk::OFFLINE_TOKEN_MAX_BYTES + 1];
    let refused = verify_offline_token(&big, &keys(&kat), "kat-product", 0).unwrap_err();
    assert_eq!(refused.reason, OfflineRefusal::Unreadable);
}

#[test]
fn with_no_key_pinned_every_token_is_refused() {
    let kat = kat();
    let case = &kat["accepted"][0];
    let refused = run(case, &TrustedKeys::new()).unwrap_err();
    assert_eq!(refused.reason, OfflineRefusal::UnknownKey);
}

#[test]
fn the_readme_publishes_every_code() {
    let readme =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("README.md"))
            .unwrap();
    for refusal in OfflineRefusal::ALL {
        assert!(
            readme.contains(&format!("`{}`", refusal.code())),
            "README.md does not list {}",
            refusal.code()
        );
    }
}
