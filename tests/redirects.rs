//! A redirect must not choose where the licence key goes.
//!
//! Every request this SDK makes carries the key — in the body of the challenge
//! and the validate, in the `Authorization` header of the usage call. HTTP 307
//! and 308 re-send the body unchanged to wherever they point, so a server that
//! answers one hands the key to a host that passed none of the checks in
//! `check_server_url`: another origin, or a plain-HTTP one.
//!
//! reqwest follows up to ten redirects by default. This client follows none.

#![cfg(feature = "online")]

use sawabona_sdk::LicenseClient;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A client pointed at `url`, with the loopback opt-in the mock server needs.
fn client(url: String) -> LicenseClient {
    LicenseClient::builder(url, "REDIRECT-TEST-KEY", "demo")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .retry_attempts(1)
        .try_build()
        .expect("the mock server is on loopback")
}

#[tokio::test]
async fn a_challenge_redirect_is_not_followed() {
    // Where the key must never arrive. Nothing is mounted on it, so reaching it
    // at all would be recorded as an unmatched request.
    let elsewhere = MockServer::start().await;
    let engine = MockServer::start().await;

    for status in [301u16, 302, 303, 307, 308] {
        Mock::given(method("POST"))
            .and(path("/api/v1/geometric-proof/challenge"))
            .respond_with(ResponseTemplate::new(status).insert_header(
                "location",
                format!("{}/api/v1/geometric-proof/challenge", elsewhere.uri()),
            ))
            .mount(&engine)
            .await;

        let mut c = client(engine.uri());
        // The redirect is an unexpected status, so validation fails — the point
        // is that it fails HERE rather than succeeding somewhere else.
        assert!(
            c.validate().await.is_err(),
            "status {status} must not be followed"
        );

        engine.reset().await;
    }

    assert!(
        elsewhere
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "the licence key reached the redirect target"
    );
}

#[tokio::test]
async fn an_https_to_http_redirect_is_not_followed() {
    // The mock server speaks plain HTTP, so "downgrade" is expressed as a
    // redirect to a second plain-HTTP origin: the shape is the same — a
    // response choosing a destination that passed no check.
    let downgraded = MockServer::start().await;
    let engine = MockServer::start().await;

    for status in [307u16, 308] {
        Mock::given(method("POST"))
            .and(path("/api/v1/geometric-proof/challenge"))
            .respond_with(ResponseTemplate::new(status).insert_header(
                "location",
                format!("{}/api/v1/geometric-proof/challenge", downgraded.uri()),
            ))
            .mount(&engine)
            .await;

        let mut c = client(engine.uri());
        assert!(
            c.validate().await.is_err(),
            "status {status} re-sends the body: refuse it"
        );

        engine.reset().await;
    }

    assert!(
        downgraded
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "the body — which carries the licence key — was re-sent after a redirect"
    );
}

#[tokio::test]
async fn a_usage_redirect_is_not_followed() {
    // The usage call carries the validate-issued token in `Authorization`, and
    // reqwest strips that only across origins it decides are different. Not
    // following at all removes the question.
    let elsewhere = MockServer::start().await;
    let engine = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/usage"))
        .respond_with(ResponseTemplate::new(307).insert_header(
            "location",
            format!("{}/api/v1/licenses/usage", elsewhere.uri()),
        ))
        .mount(&engine)
        .await;

    // Validated first: a client holding no token refuses usage without
    // sending anything, which would make this test pass for the wrong reason.
    Mock::given(method("POST"))
        .and(path("/api/v1/geometric-proof/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "challenge_id": "ch-redirect-1",
            "seed": 42,
            "ops": [{"op_type": "translate", "params": {"x": 10}}],
            "expires_at": "2099-01-01T00:00:00Z"
        })))
        .mount(&engine)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/licenses/validate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            // header {"alg":"HS256"} . payload {"features":[]} . signature
            "token": "eyJhbGciOiJIUzI1NiJ9.eyJmZWF0dXJlcyI6W119.sig",
            "features": [],
            "expires_at": "2099-01-01T00:00:00Z"
        })))
        .mount(&engine)
        .await;

    let mut c = client(engine.uri());
    c.validate().await.expect("validated before the usage call");
    let sent = c.track_usage("api_call", 1, None).await;
    assert!(
        !matches!(sent, Err(sawabona_sdk::SawabonaError::NotValidated)),
        "the usage call must actually be attempted"
    );

    assert!(
        elsewhere
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "the bearer token was re-sent to the redirect target"
    );
}
