//! The billing client reads the environment: plain `http://` to a loopback
//! address is refused when `SAWABONA_ENVIRONMENT` says production or staging.
//!
//! Its own test binary, with a single test, because it sets process-wide
//! environment variables: anywhere else it would race the other tests.

#![cfg(feature = "online")]

use sawabona_sdk::billing::BillingClient;

const API_KEY: &str = "sk_live_billing_test";
const VARS: [&str; 2] = ["SAWABONA_ENVIRONMENT", "ENVIRONMENT"];

fn with_env(vars: &[(&str, &str)], check: impl FnOnce()) {
    for name in VARS {
        std::env::remove_var(name);
    }
    for (name, value) in vars {
        std::env::set_var(name, value);
    }
    check();
    for name in VARS {
        std::env::remove_var(name);
    }
}

fn refused(url: &str) -> String {
    match BillingClient::new(url, API_KEY) {
        Ok(_) => panic!("{url} was accepted"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn loopback_http_is_refused_in_production_and_staging() {
    for env in ["production", "prod", "staging", "Staging", " PRODUCTION "] {
        with_env(&[("SAWABONA_ENVIRONMENT", env)], || {
            let e = refused("http://127.0.0.1:8080");
            assert!(e.contains("development-only"), "{env}: {e}");
        });
    }
    // https is what production uses, and it is accepted there.
    with_env(&[("SAWABONA_ENVIRONMENT", "production")], || {
        BillingClient::new("https://api.example.com", API_KEY).expect("https in production");
    });
    // SAWABONA_ENVIRONMENT is the only variable read: ENVIRONMENT means
    // nothing, and an empty SAWABONA_ENVIRONMENT counts as unset.
    for vars in [
        &[("ENVIRONMENT", "production")][..],
        &[("SAWABONA_ENVIRONMENT", ""), ("ENVIRONMENT", "production")][..],
        &[("SAWABONA_ENVIRONMENT", "development")][..],
    ] {
        with_env(vars, || {
            BillingClient::new("http://127.0.0.1:8080", API_KEY)
                .unwrap_or_else(|e| panic!("{vars:?}: {e}"));
        });
    }
}
