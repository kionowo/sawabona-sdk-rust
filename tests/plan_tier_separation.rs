//! `plan` and `tier` are two different facts, on every path.
//!
//! Sawabona stores both on the plan row: `slug` identifies the PRODUCT's plan
//! (`widget_harmony`), `tier` is the commercial level (`tier2`) that every product
//! shares at that rank — `widget_harmony`, `litatoli_harmony` and
//! `pimatika_harmony` are all `tier2`. A consumer keyed by slug cannot work
//! from the level alone: it sees `tier2` and cannot tell which product's plan
//! the licence holds.
//!
//! This SDK is a stateless HTTP client, so it resolves a licence on TWO paths
//! (the Python and TypeScript SDKs add two more for their caches). The level
//! must appear on both; wiring one would produce a client whose tier depends on
//! whether the server signs its envelopes — harder to diagnose than no tier.
//!
//!   signed entitlement (preferred, Ed25519 envelope)
//!   JWT fallback (no pinned key / server not signing yet)

use sawabona_sdk::{EntitlementClaims, ValidationResult};

/// A claims payload with the fields every envelope carries.
fn payload(extra: &str) -> String {
    format!(
        r#"{{"schema_version":1,"token_type":"entitlement","kid":"k",
            "license_id":"lid","tenant_id":"tid","product_slug":"widget",
            "plan_name":"Widget HARMONY","features":["tier2"],
            "jti":"jti-1","iat":0,"nbf":0,"exp":4102444800{extra}}}"#
    )
}

#[test]
fn tier_is_parsed_from_the_envelope() {
    let claims: EntitlementClaims =
        serde_json::from_str(&payload(r#","plan":"widget_harmony","tier":"tier2""#)).unwrap();
    assert_eq!(claims.plan.as_deref(), Some("widget_harmony"));
    assert_eq!(claims.tier.as_deref(), Some("tier2"));
}

#[test]
fn envelope_signed_before_the_field_existed_still_parses() {
    // Old envelopes carry no `tier`. They must load with `None` — absent means
    // UNKNOWN, never a level guessed from how the slug is spelled.
    let claims: EntitlementClaims = serde_json::from_str(&payload(r#","plan":"tier2""#)).unwrap();
    assert_eq!(claims.tier, None);
    assert_eq!(claims.plan.as_deref(), Some("tier2"));
}

#[test]
fn validation_result_keeps_the_two_dimensions_apart() {
    let r = ValidationResult {
        status: "success".to_string(),
        token: "t".to_string(),
        features: vec![],
        plan: Some("widget_harmony".to_string()),
        tier: Some("tier2".to_string()),
        plan_name: None,
        source: "online".to_string(),
        device_count: None,
        device_limit: None,
    };
    assert_ne!(
        r.plan, r.tier,
        "collapsing the two loses the product dimension"
    );
}

/// Guard against wiring one path and forgetting the other.
#[test]
fn the_client_reads_the_tier_on_both_paths() {
    // Whitespace removed: rustfmt splits `claims\n.get("tier")` across lines.
    let src: String = include_str!("../src/client.rs")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert!(
        src.contains("claims.tier"),
        "the signed-entitlement path must carry the tier"
    );
    assert!(
        src.contains(r#"claims.get("tier")"#),
        "the JWT fallback path must carry the tier too — a client whose tier \
         appears only when the server signs is worse than one without it"
    );
}
