//! Integration tests for sawabona-sdk using wiremock.

#![cfg(feature = "online")]

use std::collections::HashMap;

use base64::{engine::general_purpose, Engine};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sawabona_sdk::{LicenseClient, SawabonaError, UsageEvent, ValidationResult};
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn challenge_json() -> serde_json::Value {
    serde_json::json!({
        "challenge_id": "ch-test-001",
        "seed": 42,
        "ops": [{"op_type": "translate", "params": {"x": 10}}],
        "expires_at": "2099-01-01T00:00:00Z"
    })
}

/// Encode a fake JWT with the given claims.  Signature is a fixed
/// dummy — the SDK decodes the payload without verifying the signature
/// (the server already signed it; transport TLS is the trust boundary).
fn fake_jwt(claims: serde_json::Value) -> String {
    let header = general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    format!("{}.{}.signature", header, payload)
}

fn test_token() -> String {
    fake_jwt(serde_json::json!({
        "features": ["pro", "export"],
        "plan": "pro",
        "plan_name": "Pro"
    }))
}

fn validation_json() -> serde_json::Value {
    serde_json::json!({
        "token": test_token(),
        // Body features are intentionally different from JWT claims —
        // the SDK MUST ignore the body and read claims from the token.
        "features": ["body-only-should-be-ignored"],
        "expires_at": "2099-01-01T00:00:00Z",
        "device_count": 1,
        "device_limit": 5
    })
}

/// Answer the challenge and the validation, so a client can hold a token.
async fn mount_validation(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(validation_json()))
        .mount(server)
        .await;
}

#[tokio::test]
async fn successful_validation() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(validation_json()))
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    let result = client.validate().await.unwrap();

    assert!(result.is_valid());
    assert_eq!(result.token, test_token());
    // Features come from the JWT, not the response body.
    assert_eq!(result.features, vec!["pro", "export"]);
    assert_eq!(result.plan.as_deref(), Some("pro"));
    assert_eq!(result.plan_name.as_deref(), Some("Pro"));
    assert_eq!(result.device_count, Some(1));
    assert_eq!(result.device_limit, Some(5));
}

#[tokio::test]
async fn feature_gating_after_validate() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(validation_json()))
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    client.validate().await.unwrap();

    assert!(client.has_feature("pro"));
    assert!(client.has_feature("export"));
    assert!(!client.has_feature("nonexistent"));
    assert_eq!(client.features().len(), 2);
}

#[tokio::test]
async fn no_features_before_validate() {
    let server = MockServer::start().await;
    let client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();

    assert!(client.features().is_empty());
    assert!(!client.has_feature("anything"));
}

/// Regression: features must come from the SIGNED JWT claims, never
/// from the unsigned response body — a tampered body must not grant
/// entitlements the issuer did not sign for.
#[tokio::test]
async fn features_sourced_from_signed_jwt_not_body() {
    let server = MockServer::start().await;

    // JWT claims signed by the (mock) server: only "real" feature.
    let token = fake_jwt(serde_json::json!({"features": ["real"]}));
    // Body claims a privileged feature the JWT does NOT grant.
    let body = serde_json::json!({
        "token": token,
        "features": ["real", "privileged-not-in-jwt"],
        "expires_at": "2099-01-01T00:00:00Z",
        "device_count": null,
        "device_limit": null,
    });

    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    let result = client.validate().await.unwrap();

    assert_eq!(result.features, vec!["real"]);
    assert!(!client.has_feature("privileged-not-in-jwt"));
}

#[tokio::test]
async fn challenge_failure_returns_error() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .retry_attempts(1)
        .build();

    let err = client.validate().await.unwrap_err();
    assert!(matches!(err, SawabonaError::RetryExhausted { .. }));
}

#[tokio::test]
async fn license_invalid_401() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(401).set_body_string("invalid key"))
        .mount(&server)
        .await;

    // Retry more than once: an authoritative 401 must still return immediately
    // as LicenseInvalid (no retry, no RetryExhausted wrapper).
    let mut client = LicenseClient::builder(server.uri(), "bad-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .retry_attempts(3)
        .build();

    let err = client.validate().await.unwrap_err();
    assert!(
        matches!(err, SawabonaError::LicenseInvalid { .. }),
        "got {err:?}"
    );
}

#[tokio::test]
async fn successful_usage_tracking() {
    let server = MockServer::start().await;

    // Keyless usage endpoint: the plaintext key is NOT in the URL. The client
    // authenticates with the validate-issued Bearer JWT and posts the keyless
    // body {units, event_type} (no metadata). Validate first to obtain the token.
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(validation_json()))
        .mount(&server)
        .await;

    let bearer = format!("Bearer {}", test_token());
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/usage"))
        .and(header("authorization", bearer.as_str()))
        .and(body_partial_json(serde_json::json!({
            "units": 1,
            "event_type": "api_call"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "ok",
            "message": "tracked",
            "current_usage": 10,
            "usage_limit": 100
        })))
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    client.validate().await.unwrap();
    let result = client.track_usage("api_call", 1, None).await.unwrap();

    assert_eq!(result.status, "ok");
    assert_eq!(result.current_usage, Some(10));
    assert_eq!(result.usage_limit, Some(100));
}

#[tokio::test]
async fn usage_tracking_with_metadata() {
    let server = MockServer::start().await;

    // Keyless route: /api/v1/licenses/usage. `metadata` is accepted by the
    // call but dropped from the wire body ({units, event_type} only).
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/usage"))
        .and(body_partial_json(serde_json::json!({
            "units": 1,
            "event_type": "api_call"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "ok",
            "message": "tracked"
        })))
        .mount(&server)
        .await;

    mount_validation(&server).await;
    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    client.validate().await.unwrap();
    let mut meta = HashMap::new();
    meta.insert("source".to_string(), "test".to_string());

    let result = client.track_usage("api_call", 1, Some(meta)).await.unwrap();
    assert_eq!(result.status, "ok");
}

#[tokio::test]
async fn usage_tracking_server_error() {
    let server = MockServer::start().await;

    // Keyless route: /api/v1/licenses/usage
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/usage"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    mount_validation(&server).await;
    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    client.validate().await.unwrap();
    let err = client.track_usage("api_call", 1, None).await.unwrap_err();
    assert!(matches!(err, SawabonaError::ServerError { .. }));
}

#[tokio::test]
async fn validation_result_helpers() {
    let r = ValidationResult {
        status: "success".to_string(),
        token: "t".to_string(),
        features: vec!["a".to_string(), "b".to_string()],
        plan: Some("pro".to_string()),
        tier: Some("tier2".to_string()),
        plan_name: Some("Pro".to_string()),
        source: "online".to_string(),
        device_count: None,
        device_limit: None,
    };
    assert!(r.is_valid());
    assert!(r.has_feature("a"));
    assert!(!r.has_feature("c"));

    let r2 = ValidationResult {
        status: "failed".to_string(),
        token: String::new(),
        features: vec![],
        plan: None,
        tier: None,
        plan_name: None,
        source: "online".to_string(),
        device_count: None,
        device_limit: None,
    };
    assert!(!r2.is_valid());
}

const KAT_PUBKEY: &str = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";

async fn mock_validate_without_entitlement() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        // Response carries NO `signed_entitlement` (downgrade / engine not signing).
        .respond_with(ResponseTemplate::new(200).set_body_json(validation_json()))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn pinned_key_denies_unsigned_response_by_default() {
    let server = mock_validate_without_entitlement().await;
    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .trusted_key("ed25519-catalog-1", KAT_PUBKEY)
        .retry_attempts(1)
        .build();
    // A pinned key + no signed entitlement must fail closed (downgrade protection).
    let err = client.validate().await.unwrap_err();
    matches!(
        err,
        SawabonaError::RetryExhausted { .. } | SawabonaError::LicenseInvalid { .. }
    );
    let msg = err.to_string();
    assert!(
        msg.contains("downgrade") || msg.contains("no signed entitlement"),
        "got: {msg}"
    );
}

#[tokio::test]
async fn allow_unsigned_fallback_opts_back_in() {
    let server = mock_validate_without_entitlement().await;
    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .trusted_key("ed25519-catalog-1", KAT_PUBKEY)
        .allow_unsigned_fallback(true)
        .build();
    // Escape hatch: tolerate the unsigned response, fall back to JWT claims.
    let result = client.validate().await.unwrap();
    assert!(result.is_valid());
    assert_eq!(result.features, vec!["pro", "export"]);
}

#[tokio::test]
async fn no_anchor_with_the_development_opt_in_falls_back_to_tls_trust() {
    let server = mock_validate_without_entitlement().await;
    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    // No anchor, development opt-in → TLS-trust, JWT claims used, no denial.
    let result = client.validate().await.unwrap();
    assert!(result.is_valid());
    assert_eq!(result.features, vec!["pro", "export"]);
}

// ---------------------------------------------------------------------------
// A refusal keeps the engine's status, sentence and reason code. `validate`
// rebuilt the error from its message and dropped the other three.
// ---------------------------------------------------------------------------

fn refusal_envelope(status: u16, message: &str, reason: &str) -> serde_json::Value {
    serde_json::json!({"error": "refused", "message": message, "status": status, "reason": reason})
}

fn assert_refusal(err: SawabonaError, status: u16, message: &str, reason: &str) {
    match err {
        SawabonaError::LicenseInvalid {
            status: s,
            detail,
            reason: r,
            ..
        } => {
            assert_eq!(s, Some(status));
            assert_eq!(detail.as_deref(), Some(message));
            assert_eq!(r.as_deref(), Some(reason));
        }
        other => panic!("expected LicenseInvalid, got {other:?}"),
    }
}

/// The engine moves from `{error: sentence, reason}` to `{error: code,
/// message: sentence, status, reason}`. Either way, at either stage, the
/// sentence reaches `detail` and the code `reason`; "bad_request" neither.
#[tokio::test]
async fn both_refusal_envelopes_read_the_same_way() {
    let sentence = "This licence has been revoked.";
    let shapes = [
        serde_json::json!({"error": sentence, "reason": "license_revoked"}),
        serde_json::json!({
            "error": "bad_request", "message": sentence, "status": 400,
            "reason": "license_revoked"
        }),
    ];
    for body in shapes {
        for at_validate in [false, true] {
            let server = MockServer::start().await;
            if at_validate {
                Mock::given(method("POST"))
                    .and(path("/api/v1/geometric-proof/challenge"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
                    .mount(&server)
                    .await;
            }
            let refused_at = if at_validate {
                "/api/v1/licenses/validate"
            } else {
                "/api/v1/geometric-proof/challenge"
            };
            Mock::given(method("POST"))
                .and(path(refused_at))
                .respond_with(ResponseTemplate::new(400).set_body_json(body.clone()))
                .mount(&server)
                .await;

            let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
                .allow_insecure_http(true)
                .allow_unsigned_fallback(true)
                .build();
            let err = client.validate().await.unwrap_err();
            assert_refusal(err, 400, sentence, "license_revoked");
        }
    }
}

#[tokio::test]
async fn a_challenge_refusal_keeps_status_detail_and_reason() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(403).set_body_json(refusal_envelope(
            403,
            "This licence was revoked.",
            "license_revoked",
        )))
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    let err = client.validate().await.unwrap_err();

    assert_refusal(err, 403, "This licence was revoked.", "license_revoked");
}

#[tokio::test]
async fn a_validate_refusal_keeps_status_detail_and_reason() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(401).set_body_json(refusal_envelope(
            401,
            "Activation limit reached (3/3). Deactivate a device first.",
            "activation_limit_reached",
        )))
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    let err = client.validate().await.unwrap_err();

    assert_refusal(
        err,
        401,
        "Activation limit reached (3/3). Deactivate a device first.",
        "activation_limit_reached",
    );
}

// ---------------------------------------------------------------------------
// A retried usage event is counted once. The server commits the first request,
// the answer is lost, and the retry carries the same idempotency key.
// ---------------------------------------------------------------------------

/// A usage endpoint that commits each key once, and loses the first answer.
#[derive(Clone, Default)]
struct CommitsOnceLosesFirstAnswer {
    committed: Arc<Mutex<Vec<String>>>,
    keys_seen: Arc<Mutex<Vec<String>>>,
}

impl wiremock::Respond for CommitsOnceLosesFirstAnswer {
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let key = body["idempotency_key"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        self.keys_seen.lock().unwrap().push(key.clone());

        let mut committed = self.committed.lock().unwrap();
        if committed.contains(&key) {
            return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "ok", "message": "duplicate", "current_usage": committed.len()
            }));
        }
        committed.push(key);
        // Committed — and the answer arrives after the client has given up.
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({"status": "ok", "message": "tracked"}))
            .set_delay(Duration::from_secs(3))
    }
}

#[tokio::test]
async fn a_retried_usage_event_is_counted_once() {
    let server = MockServer::start().await;
    let engine = CommitsOnceLosesFirstAnswer::default();
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/usage"))
        .respond_with(engine.clone())
        .mount(&server)
        .await;
    mount_validation(&server).await;
    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .timeout_seconds(1)
        .build();
    client.validate().await.unwrap();

    let event = UsageEvent::new("api_call", 1);
    let lost = client.track(&event).await;
    assert!(
        matches!(lost, Err(SawabonaError::Http(_))),
        "the first answer should be lost: {lost:?}"
    );
    let retried = client.track(&event).await.expect("the retry is answered");

    assert_eq!(retried.message, "duplicate");
    let seen = engine.keys_seen.lock().unwrap().clone();
    assert_eq!(seen, vec![event.idempotency_key().to_string(); 2]);
    assert_eq!(
        engine.committed.lock().unwrap().len(),
        1,
        "the retry was counted again"
    );
}

#[tokio::test]
async fn two_track_usage_calls_are_two_events() {
    let server = MockServer::start().await;
    let engine = CommitsOnceLosesFirstAnswer::default();
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/usage"))
        .respond_with(engine.clone())
        .mount(&server)
        .await;
    mount_validation(&server).await;
    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .timeout_seconds(1)
        .build();
    client.validate().await.unwrap();

    let _ = client.track_usage("api_call", 1, None).await;
    let _ = client.track_usage("api_call", 1, None).await;

    let seen = engine.keys_seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_ne!(seen[0], seen[1], "each call must be its own event");
}

#[tokio::test]
async fn a_stored_key_rebuilds_the_same_event() {
    let original = UsageEvent::new("api_call", 3);
    let restored = UsageEvent::with_idempotency_key("api_call", 3, original.idempotency_key());
    assert_eq!(original, restored);
}

// ---------------------------------------------------------------------------
// The engine's feature contract: `features` is the plan's feature list.
//
// The engine used to put only the plan's TIER in the top-level `features` of
// the JWT and the signed entitlement — the field this SDK reads — so a plan
// granting `export` answered no to `has_feature("export")`. The plan below has
// a tier (`tier2`) unlike any of its features, the way the engine's own
// contract test (`hosted_plan_contract_tests.rs`) sets it up, and the claims
// carry every field the engine signs.
// ---------------------------------------------------------------------------

const KID: &str = "ed25519-contract-1";

fn signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
}

fn pinned_public_key() -> String {
    general_purpose::STANDARD.encode(signing_key().verifying_key().to_bytes())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The claims the engine signs for a plan `widget_harmony` at `tier2` granting
/// `export` and `sso`, bound to the device and challenge of this exchange.
fn engine_claims(device_hash: &str, challenge_id: &str) -> serde_json::Value {
    engine_claims_for_key("test-key", device_hash, challenge_id)
}

/// The same claims, issued for whichever licence key the engine was sent.
fn engine_claims_for_key(
    license_key: &str,
    device_hash: &str,
    challenge_id: &str,
) -> serde_json::Value {
    let iat = now();
    serde_json::json!({
        "schema_version": 1,
        "token_type": "entitlement_v1",
        "kid": KID,
        "license_id": "0b7c2f4e-1111-4222-8333-944455556666",
        "tenant_id": "tenant-contract",
        "product_slug": "test-product",
        "plan": "widget_harmony",
        "tier": "tier2",
        "plan_name": "Widget HARMONY",
        "features": ["export", "sso"],
        "entitlements": {
            "features": ["export", "sso"],
            "limits": {"devices": 3, "api_calls_month": null}
        },
        "device_hash": device_hash,
        "challenge_nonce": challenge_id,
        "license_key_digest": sawabona_sdk::license_key_digest(license_key),
        "jti": "jti-contract-1",
        "iat": iat,
        "nbf": iat - 300,
        "exp": iat + 3600
    })
}

/// The engine's validation answer, signed for the exchange in the request.
struct SignsLikeTheEngine;

impl wiremock::Respond for SignsLikeTheEngine {
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        signed_answer(engine_claims(
            body["device_fingerprint"].as_str().unwrap(),
            body["proof"]["challenge_id"].as_str().unwrap(),
        ))
    }
}

/// A genuine engine signature over ANOTHER licence key's entitlement, fitted to
/// this exchange: same product, this machine's device hash, this challenge.
/// What a party between the client and the engine can produce by validating a
/// cheaper key of the same product on the client's behalf.
struct AnswersWithAnotherKeysEntitlement;

impl wiremock::Respond for AnswersWithAnotherKeysEntitlement {
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        signed_answer(engine_claims_for_key(
            "saw_someone-elses-cheaper-key",
            body["device_fingerprint"].as_str().unwrap(),
            body["proof"]["challenge_id"].as_str().unwrap(),
        ))
    }
}

/// A validation answer carrying `claims`, signed with the pinned key.
fn signed_answer(claims: serde_json::Value) -> ResponseTemplate {
    use ed25519_dalek::Signer;
    let payload = serde_json::to_vec(&claims).unwrap();
    let signature = signing_key().sign(&payload);
    ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "token": fake_jwt(serde_json::json!({
            "features": ["export", "sso"], "plan": "widget_harmony", "tier": "tier2"
        })),
        "features": ["export", "sso"],
        "tier": "tier2",
        "plan": "widget_harmony",
        "expires_at": "2099-01-01T00:00:00Z",
        "environment": "live",
        "signed_entitlement": {
            "schema_version": 1,
            "kid": KID,
            "payload_b64": general_purpose::STANDARD.encode(&payload),
            "signature": general_purpose::STANDARD.encode(signature.to_bytes())
        }
    }))
}

#[tokio::test]
async fn an_entitlement_signed_for_another_licence_key_is_refused() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(AnswersWithAnotherKeysEntitlement)
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .trusted_key(KID, pinned_public_key())
        .build();
    let err = client
        .validate()
        .await
        .expect_err("a valid signature over another key's entitlement was accepted");
    assert!(
        matches!(err, SawabonaError::LicenseInvalid { .. }),
        "an authoritative denial, not a transport error: {err:?}"
    );
    assert!(format!("{err}").contains("another licence key"), "{err}");
    assert!(
        !client.has_feature("export"),
        "the replayed grant unlocked a feature"
    );
}

#[tokio::test]
async fn a_signed_entitlement_grants_the_plans_features_not_its_tier() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(SignsLikeTheEngine)
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .trusted_key(KID, pinned_public_key())
        .build();
    let result = client.validate().await.expect("the signed answer verifies");

    assert!(client.has_feature("export"));
    assert!(client.has_feature("sso"));
    assert!(
        !client.has_feature("tier2"),
        "the tier is a field of its own, not a feature"
    );
    assert_eq!(result.tier.as_deref(), Some("tier2"));
    assert_eq!(result.plan.as_deref(), Some("widget_harmony"));
}

#[tokio::test]
async fn the_jwt_fallback_grants_the_plans_features_too() {
    // No key pinned, development opt-in: the SDK reads the JWT. Same list,
    // same answers.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(SignsLikeTheEngine)
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    let result = client.validate().await.unwrap();

    assert!(client.has_feature("export"));
    assert!(client.has_feature("sso"));
    assert!(!client.has_feature("tier2"));
    assert_eq!(result.tier.as_deref(), Some("tier2"));
}

// ---------------------------------------------------------------------------
// No answer after every attempt: what an earlier success granted is dropped.
//
// This client keeps no cache, so there is no verified, expiry-bounded grant to
// continue on. Keeping the old features and token would let a licence revoked
// during an outage keep working for as long as the process runs. Usage made
// meanwhile is refused without a request — this SDK buffers nothing — and both
// come back with the next successful validation.
// ---------------------------------------------------------------------------

async fn exhausted_then_recovered(failure: ResponseTemplate, timeout_seconds: u64) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(challenge_json()))
        .mount(&server)
        .await;
    // Every validation after the first fails...
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(failure)
        .mount(&server)
        .await;
    // ...and the first succeeds.
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(validation_json()))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    let bearer = format!("Bearer {}", test_token());
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/usage"))
        .and(header("authorization", bearer.as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"status": "ok", "message": "tracked"})),
        )
        .mount(&server)
        .await;

    let mut client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .retry_attempts(2)
        .timeout_seconds(timeout_seconds)
        .build();

    // 1. Granted.
    client.validate().await.expect("first validation succeeds");
    assert!(client.has_feature("pro"));
    client
        .track_usage("api_call", 1, None)
        .await
        .expect("usage while validated");

    // 2. No answer in either attempt.
    let err = client.validate().await.unwrap_err();
    assert!(
        matches!(err, SawabonaError::RetryExhausted { attempts: 2, .. }),
        "got {err:?}"
    );
    assert!(!client.has_feature("pro"), "a feature outlived the outage");
    assert!(client.features().is_empty());

    // 3. Usage is refused here, and nothing reaches the engine.
    let usage_path = |r: &&wiremock::Request| r.url.path() == "/api/v1/licenses/usage";
    let before = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(usage_path)
        .count();
    let refused = client.track(&UsageEvent::new("api_call", 1)).await;
    assert!(
        matches!(refused, Err(SawabonaError::NotValidated)),
        "got {refused:?}"
    );
    let after = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(usage_path)
        .count();
    assert_eq!(
        before, after,
        "the retained token was used after the outage"
    );

    // 4. The next success restores both.
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(validation_json()))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    client.validate().await.expect("validation succeeds again");
    assert!(client.has_feature("pro"));
    client
        .track_usage("api_call", 1, None)
        .await
        .expect("usage resumes once validated");
}

#[tokio::test]
async fn retries_exhausted_on_transport_errors_drop_features_and_token() {
    // The answer arrives after the client has given up: a transport error.
    exhausted_then_recovered(
        ResponseTemplate::new(200)
            .set_body_json(validation_json())
            .set_delay(Duration::from_secs(3)),
        1,
    )
    .await;
}

#[tokio::test]
async fn retries_exhausted_on_server_errors_drop_features_and_token() {
    exhausted_then_recovered(ResponseTemplate::new(503), 10).await;
}

#[tokio::test]
async fn usage_before_any_validation_is_refused_without_a_request() {
    let server = MockServer::start().await;
    let client = LicenseClient::builder(server.uri(), "test-key", "test-product")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .build();
    let err = client.track_usage("api_call", 1, None).await.unwrap_err();
    assert!(matches!(err, SawabonaError::NotValidated), "got {err:?}");
    assert!(server.received_requests().await.unwrap().is_empty());
}
