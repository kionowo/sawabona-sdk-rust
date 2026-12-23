//! The shared conformance vectors, run against this SDK.
//!
//! Every Sawabona SDK runs the same file — the engine's
//! `tests/conformance/sawabona-sdk/vectors.json`, read and not copied, because a
//! copy passes after the contract moves. `SAWABONA_VECTORS` points at it for a
//! CI job that lays the repositories out differently.
//!
//! **The entitlement-transplant case, in the part that is this SDK's.** It is
//! about a cache refusing an envelope issued for another licence key; this SDK
//! keeps no cache, so there is no fallback to refuse. What it does share is the
//! key binding itself: it compares the signed `license_key_digest` online, and
//! the digest it computes must be the one every other SDK computes, from the
//! same domain and the same key. That much is checked here; the online refusal
//! is in `tests/integration.rs`.
//!
//! What it also owes:
//!
//! * the proof version the challenge advertises reaches the proof, or is named
//!   as the reason for refusing — never answered silently in the version the
//!   client was built with;
//! * the engine's refusal code reaches the public error, and absent stays absent.

#![cfg(feature = "online")]

use std::fs;
use std::path::PathBuf;

use sawabona_sdk::{LicenseClient, SawabonaError};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The vectors, or a panic saying where they were looked for.
///
/// Not a skip: a conformance test that passes because it could not find its
/// input is the shape this file replaces.
fn vectors() -> serde_json::Value {
    let path = std::env::var("SAWABONA_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../sawabona/tests/conformance/sawabona-sdk/vectors.json")
        });
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "the shared conformance vectors are not at {}: {e}. They live in the \
             workspace repository; set SAWABONA_VECTORS to point at them.",
            path.display()
        )
    });
    serde_json::from_str(&raw).expect("the vectors are not valid JSON")
}

/// The challenge says which version of the exchange is running.
///
/// Two shapes are correct — answer in that version, or refuse BECAUSE of it.
/// This SDK's kernel pins one version, so it takes the second. The third shape,
/// answering silently in the version the client was built with, is a protocol
/// upgrade reported to the customer as an invalid licence.
#[tokio::test]
async fn the_advertised_proof_version_reaches_the_proof_or_is_why_it_refused() {
    let v = vectors();
    let case = &v["cases"]["proof_version_reaches_the_proof"];
    let challenge = case["challenge"].clone();

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge))
        .mount(&server)
        .await;
    // If a proof is submitted at all, this is what answers it — so the test can
    // tell "answered in the advertised version" from "refused before asking".
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "message": "stop here",
            "reason": "license_expired",
        })))
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "CONFORMANCE", "conformance")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    let err = client
        .validate()
        .await
        .expect_err("a challenge advertising an unsupported version must not succeed");

    let rendered = err.to_string();
    let advertised = case["expect"]["proof_version_used"].as_u64().unwrap();
    assert!(
        rendered.contains("proof protocol version") || rendered.contains("upgrade"),
        "the challenge advertised {advertised} and the client neither answered in \
         it nor said that is why it refused: {rendered}"
    );
}

/// `license_expired`, `license_revoked` and `license_pending_activation` share
/// HTTP 400 and call for three different actions. An SDK that drops the code
/// leaves one sentence for all three; one that invents "unknown" gives a client
/// a branch the engine never reaches.
#[tokio::test]
async fn every_engine_refusal_code_reaches_the_public_error() {
    let v = vectors();
    let responses = v["cases"]["the_engine_refusal_code_reaches_the_public_error"]["responses"]
        .as_array()
        .expect("the vectors carry no refusal responses")
        .clone();
    assert!(!responses.is_empty());

    for response in responses {
        let status = response["status"].as_u64().unwrap() as u16;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/geometric-proof/challenge"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge_id": "c",
                "seed": 1,
                "ops": [],
                "proof_version": 1,
                "expires_at": "2099-01-01T00:00:00Z",
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/licenses/validate"))
            .respond_with(ResponseTemplate::new(status).set_body_json(response["body"].clone()))
            .mount(&server)
            .await;

        let mut client = LicenseClient::builder(server.uri(), "CONFORMANCE", "conformance")
            .allow_insecure_http(true)
            .allow_unsigned_fallback(true)
            .build();
        let err = client
            .validate()
            .await
            .expect_err("a refusal must not succeed");

        let expected = response["expect"]["reason"].as_str().map(str::to_string);
        match err {
            SawabonaError::LicenseInvalid { reason, .. } => assert_eq!(
                reason, expected,
                "the engine answered reason={:?} and the public error carries {:?}",
                response["body"]["reason"], reason
            ),
            other => panic!("status {status}: got {other:?}, want SawabonaError::LicenseInvalid"),
        }
    }
}

/// The digest this SDK binds an entitlement to is the shared one: the vectors'
/// "our key" digest is ours, and "their key" is not.
#[test]
fn the_key_binding_digest_is_the_one_every_sdk_computes() {
    let v = vectors();
    assert_eq!(
        v["license_key_binding_domain"],
        sawabona_sdk::LICENSE_KEY_BINDING_DOMAIN,
        "the domain separator drifted from the shared vectors"
    );
    let case = &v["cases"]["an_entitlement_for_another_key_is_refused"];
    let ours = case["configured_license_key"]
        .as_str()
        .expect("configured key");
    let digest = sawabona_sdk::license_key_digest(ours);
    assert_eq!(
        v["claims_template"]["our_key"]["license_key_digest"],
        digest
    );
    assert_ne!(
        v["claims_template"]["their_key"]["license_key_digest"],
        digest
    );
}
