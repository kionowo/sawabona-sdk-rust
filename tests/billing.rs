//! The server-side billing client: every endpoint, its refusals, its guards.
//!
//! The billing client holds an engine API key, which can act on every customer
//! of the account, so the guards matter as much as the happy paths: no client
//! is built without a key, and none sends it over plain HTTP to another
//! machine.

#![cfg(feature = "online")]

use sawabona_sdk::billing::{
    BillingClient, BillingInterval, PaymentCapabilities, PlanChange, RenewalChange, Subscription,
};
use sawabona_sdk::SawabonaError;
use serde_json::{json, Value};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const API_KEY: &str = "sk_live_billing_test";
const TENANT: &str = "tenant-42";
const PROVIDER: &str = "paddle";
const PERIOD_END: &str = "2027-01-13T00:00:00Z";

fn capabilities() -> Value {
    json!({
        "hosted_checkout": true,
        "one_off_checkout": true,
        "billing_portal": true,
        "states_period_end": true,
        "mobile_money": false,
        "owns_prices": true,
        "emails_receipt": true,
        "price_id_example": "pri_01h...",
        "changes_plan_in_place": true,
        "meters_usage": false,
        "bills_plan_change_now": true,
        "cancels_at_period_end": true,
        "resumes_cancellation": true,
    })
}

fn subscription() -> Value {
    json!({
        "provider": PROVIDER,
        "plan_slug": "pro_monthly",
        "plan_name": "Pro",
        "status": "active",
        "renews": true,
        "current_period_end": PERIOD_END,
        "can_cancel": true,
        "can_resume": false,
        "can_change_plan": true,
        "plan_change_billed_now": true,
        "billing_portal": true,
    })
}

/// The mock engine is on loopback over plain http, which the client accepts
/// outside production.
fn client(server: &MockServer) -> BillingClient {
    BillingClient::new(&server.uri(), API_KEY).expect("the mock server is on loopback")
}

/// Every billing call carries the API key; a mock mounted with this matcher
/// answers nothing to a request without it.
fn auth() -> wiremock::matchers::HeaderExactMatcher {
    header("Authorization", format!("ApiKey {API_KEY}").as_str())
}

// ---------------------------------------------------------------------------
// Every endpoint: what is sent, and what comes back
// ---------------------------------------------------------------------------

#[tokio::test]
async fn payment_capabilities() {
    let server = MockServer::start().await;
    let mut body = capabilities();
    // A field this SDK does not know is ignored, not an error.
    body["added_later"] = json!("ignored");
    Mock::given(method("GET"))
        .and(path("/api/v1/payment-capabilities"))
        .and(query_param("provider", PROVIDER))
        .and(query_param("tenant", TENANT))
        .and(auth())
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(&server)
        .await;

    let caps = client(&server)
        .payment_capabilities(PROVIDER, Some(TENANT))
        .await
        .unwrap();
    let expected: PaymentCapabilities = serde_json::from_value(capabilities()).unwrap();
    assert_eq!(caps, expected);
    assert!(caps.cancels_at_period_end && !caps.mobile_money);
    assert_eq!(caps.price_id_example, "pri_01h...");
}

#[tokio::test]
async fn payment_capabilities_without_a_tenant_sends_none() {
    let server = MockServer::start().await;
    Mock::given(path("/api/v1/payment-capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(capabilities()))
        .mount(&server)
        .await;

    client(&server)
        .payment_capabilities(PROVIDER, None)
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests[0].url.query(), Some("provider=paddle"));
}

#[tokio::test]
async fn subscription_is_read() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/subscription"))
        .and(query_param("tenant", TENANT))
        .and(query_param("provider", PROVIDER))
        .and(auth())
        .respond_with(ResponseTemplate::new(200).set_body_json(subscription()))
        .expect(1)
        .mount(&server)
        .await;

    let sub = client(&server)
        .subscription(TENANT, PROVIDER)
        .await
        .unwrap();
    assert_eq!(
        sub,
        Subscription {
            provider: PROVIDER.into(),
            plan_slug: Some("pro_monthly".into()),
            plan_name: Some("Pro".into()),
            status: "active".into(),
            renews: true,
            current_period_end: Some(PERIOD_END.into()),
            can_cancel: true,
            can_resume: false,
            can_change_plan: true,
            plan_change_billed_now: true,
            billing_portal: true,
        }
    );
}

#[tokio::test]
async fn a_subscription_with_no_plan_and_no_period_end() {
    let server = MockServer::start().await;
    let mut body = subscription();
    body["plan_slug"] = Value::Null;
    body["plan_name"] = Value::Null;
    body["status"] = json!("canceled");
    body["renews"] = json!(false);
    body["current_period_end"] = Value::Null;
    Mock::given(path("/api/v1/subscription"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;

    let sub = client(&server)
        .subscription(TENANT, PROVIDER)
        .await
        .unwrap();
    assert_eq!(
        (sub.plan_slug, sub.plan_name, sub.current_period_end),
        (None, None, None)
    );
    assert_eq!(sub.status, "canceled");
}

#[tokio::test]
async fn cancel_subscription() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/subscription/cancel"))
        .and(body_json(json!({"tenant": TENANT, "provider": PROVIDER})))
        .and(auth())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "canceling", "renews": false, "current_period_end": PERIOD_END
        })))
        .expect(1)
        .mount(&server)
        .await;

    let change = client(&server)
        .cancel_subscription(TENANT, PROVIDER)
        .await
        .unwrap();
    assert_eq!(
        change,
        RenewalChange {
            status: "canceling".into(),
            renews: false,
            current_period_end: Some(PERIOD_END.into()),
        }
    );
}

#[tokio::test]
async fn resume_subscription() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/subscription/resume"))
        .and(body_json(json!({"tenant": TENANT, "provider": PROVIDER})))
        .and(auth())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "active", "renews": true, "current_period_end": PERIOD_END
        })))
        .expect(1)
        .mount(&server)
        .await;

    let change = client(&server)
        .resume_subscription(TENANT, PROVIDER)
        .await
        .unwrap();
    assert_eq!(
        change,
        RenewalChange {
            status: "active".into(),
            renews: true,
            current_period_end: Some(PERIOD_END.into()),
        }
    );
}

#[tokio::test]
async fn change_plan() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/subscription/plan"))
        .and(body_json(json!({
            "tenant": TENANT,
            "plan_slug": "team_annual",
            "billing_interval": "annual",
            "provider": PROVIDER,
        })))
        .and(auth())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "from_plan": "pro_monthly",
            "to_plan": "team_annual",
            "effective": "at_renewal",
            "effective_at": PERIOD_END,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let change = client(&server)
        .change_plan(TENANT, "team_annual", BillingInterval::Annual, PROVIDER)
        .await
        .unwrap();
    assert_eq!(
        change,
        PlanChange {
            from_plan: Some("pro_monthly".into()),
            to_plan: "team_annual".into(),
            effective: "at_renewal".into(),
            effective_at: Some(PERIOD_END.into()),
        }
    );
}

#[tokio::test]
async fn billing_portal_url() {
    let server = MockServer::start().await;
    let portal = "https://billing.example.com/session/abc";
    Mock::given(method("POST"))
        .and(path("/api/v1/billing-portal"))
        .and(body_json(json!({
            "tenant": TENANT,
            "return_url": "https://app.example.com/account",
            "provider": PROVIDER,
        })))
        .and(auth())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "portal_url": portal })))
        .expect(1)
        .mount(&server)
        .await;

    let url = client(&server)
        .billing_portal_url(TENANT, "https://app.example.com/account", PROVIDER)
        .await
        .unwrap();
    assert_eq!(url.as_deref(), Some(portal));
}

#[tokio::test]
async fn no_subscription_to_manage_is_none_not_an_error() {
    let server = MockServer::start().await;
    Mock::given(path("/api/v1/billing-portal"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "error": "No subscription to manage", "reason": "no_subscription"
        })))
        .mount(&server)
        .await;

    let url = client(&server)
        .billing_portal_url(TENANT, "https://app.example.com", PROVIDER)
        .await
        .unwrap();
    assert_eq!(url, None);
}

// ---------------------------------------------------------------------------
// Refusals and failures
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_refusal_carries_its_status_reason_and_message() {
    // Both shapes the engine answers: the legacy one, where `error` is the
    // sentence, and the current one, where `error` is a generic code and the
    // sentence is `message`. The sentence shown is the sentence in both.
    let shapes = [
        json!({"error": "Nothing to resume", "reason": "not_canceling"}),
        json!({
            "error": "bad_request", "message": "Nothing to resume",
            "status": 400, "reason": "not_canceling"
        }),
    ];
    for (code, body) in [400u16, 402, 404, 409, 501, 502, 503]
        .into_iter()
        .flat_map(|c| shapes.iter().map(move |b| (c, b.clone())))
    {
        let server = MockServer::start().await;
        Mock::given(path("/api/v1/subscription/resume"))
            .respond_with(ResponseTemplate::new(code).set_body_json(body))
            .mount(&server)
            .await;

        match client(&server).resume_subscription(TENANT, PROVIDER).await {
            Err(SawabonaError::BillingRefused {
                status,
                reason,
                message,
            }) => {
                assert_eq!(status, code);
                assert_eq!(reason.as_deref(), Some("not_canceling"));
                assert_eq!(message, "Nothing to resume");
            }
            other => panic!("HTTP {code}: expected BillingRefused, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn an_authentication_refusal_reads_the_engines_sentence() {
    // The engine's auth layer answers {error: code, message: sentence, status}
    // and no reason: the sentence is the message, and no reason is invented.
    let server = MockServer::start().await;
    Mock::given(path("/api/v1/subscription"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "unauthorized",
            "message": "Unauthorized: Invalid API key",
            "status": 401,
        })))
        .mount(&server)
        .await;

    match client(&server).subscription(TENANT, PROVIDER).await {
        Err(SawabonaError::BillingRefused {
            status: 401,
            reason: None,
            message,
        }) => assert_eq!(message, "Unauthorized: Invalid API key"),
        other => panic!("expected BillingRefused, got {other:?}"),
    }
}

#[tokio::test]
async fn a_refusal_outside_the_envelope_names_the_status() {
    let server = MockServer::start().await;
    Mock::given(path("/api/v1/subscription"))
        .respond_with(ResponseTemplate::new(502).set_body_string("<html>Bad gateway</html>"))
        .mount(&server)
        .await;

    match client(&server).subscription(TENANT, PROVIDER).await {
        Err(SawabonaError::BillingRefused {
            status: 502,
            reason: None,
            message,
        }) => assert!(message.contains("HTTP 502"), "{message}"),
        other => panic!("expected BillingRefused, got {other:?}"),
    }
}

#[tokio::test]
async fn a_portal_refusal_other_than_404_is_returned() {
    let server = MockServer::start().await;
    Mock::given(path("/api/v1/billing-portal"))
        .respond_with(ResponseTemplate::new(501).set_body_json(json!({
            "error": "This provider has no billing portal", "reason": "unsupported"
        })))
        .mount(&server)
        .await;

    let err = client(&server)
        .billing_portal_url(TENANT, "https://app.example.com", PROVIDER)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, SawabonaError::BillingRefused { status: 501, reason: Some(r), .. } if r == "unsupported"),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_transport_failure_is_not_a_refusal() {
    // A port bound and released: nothing listens there, so the connection is
    // refused. (A dropped `MockServer` goes back to wiremock's pool and keeps
    // answering.)
    let uri = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let err = BillingClient::new(&uri, API_KEY)
        .unwrap()
        .cancel_subscription(TENANT, PROVIDER)
        .await
        .unwrap_err();
    assert!(matches!(err, SawabonaError::Http(_)), "{err:?}");
}

#[tokio::test]
async fn an_answer_of_the_wrong_shape_is_an_error() {
    let server = MockServer::start().await;
    let mut body = subscription();
    body["renews"] = json!("yes");
    Mock::given(path("/api/v1/subscription"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;

    let err = client(&server)
        .subscription(TENANT, PROVIDER)
        .await
        .unwrap_err();
    assert!(matches!(err, SawabonaError::Http(_)), "{err:?}");
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    // The API key is in the header: a response must not choose where it goes.
    let elsewhere = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(path("/api/v1/subscription"))
        .respond_with(ResponseTemplate::new(307).insert_header(
            "location",
            format!("{}/api/v1/subscription", elsewhere.uri()),
        ))
        .mount(&server)
        .await;

    let err = client(&server)
        .subscription(TENANT, PROVIDER)
        .await
        .unwrap_err();
    assert!(
        matches!(err, SawabonaError::BillingRefused { status: 307, .. }),
        "{err:?}"
    );
    assert!(elsewhere.received_requests().await.unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Guards
// ---------------------------------------------------------------------------

#[test]
fn an_empty_api_key_is_refused() {
    for key in ["", "   "] {
        let err = BillingClient::new("https://api.example.com", key).unwrap_err();
        assert!(err.to_string().contains("api_key is required"), "{err}");
    }
}

#[test]
fn plain_http_off_this_machine_is_refused() {
    for url in [
        "http://api.example.com",
        "http://192.168.1.10:8080",
        "http://localtest.me:8080",
    ] {
        let err = BillingClient::new(url, API_KEY).unwrap_err();
        assert!(
            matches!(&err, SawabonaError::Config(m) if m.contains("must use https")),
            "{url}: {err}"
        );
    }
}

#[test]
fn https_and_loopback_http_are_accepted() {
    for url in [
        "https://api.example.com",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
    ] {
        assert!(BillingClient::new(url, API_KEY).is_ok(), "{url}");
    }
}

#[test]
fn the_shared_url_checks_still_apply() {
    let err = BillingClient::new("https://user@api.example.com", API_KEY).unwrap_err();
    assert!(err.to_string().contains("user information"), "{err}");
}

#[tokio::test]
async fn provider_is_required() {
    let server = MockServer::start().await;
    let err = client(&server).subscription(TENANT, "").await.unwrap_err();
    assert!(err.to_string().contains("provider is required"), "{err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[test]
fn the_key_is_not_in_the_debug_output() {
    let c = BillingClient::new("https://api.example.com", API_KEY).unwrap();
    assert!(!format!("{c:?}").contains(API_KEY));
}
