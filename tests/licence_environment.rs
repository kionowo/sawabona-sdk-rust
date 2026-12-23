//! Every development opt-in of the licence client is refused in production.
//!
//! Production is `SAWABONA_ENVIRONMENT` = `production`, `prod` or `staging`,
//! trimmed and lower-cased; nothing else is read. Its own test binary, with a
//! single test, because it sets process-wide environment variables: anywhere
//! else it would race the other tests.

#![cfg(feature = "online")]

use sawabona_sdk::{LicenseClient, LicenseClientBuilder};

const VARS: [&str; 2] = ["SAWABONA_ENVIRONMENT", "ENVIRONMENT"];
const PIN_KID: &str = "ed25519-self-hosted-1";
const PIN_KEY: &str = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";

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

fn unsigned_fallback() -> LicenseClientBuilder {
    LicenseClient::builder("https://license.example.com", "k", "p").allow_unsigned_fallback(true)
}

fn insecure_http() -> LicenseClientBuilder {
    LicenseClient::builder("http://127.0.0.1:8080", "k", "p")
        .allow_insecure_http(true)
        .trusted_key(PIN_KID, PIN_KEY)
}

fn refusal(builder: LicenseClientBuilder) -> String {
    match builder.try_build() {
        Ok(_) => panic!("a development opt-in was accepted in production"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn development_opt_ins_are_refused_in_production_only() {
    for env in ["production", "prod", "staging", "Staging", "  PROD  "] {
        with_env(&[("SAWABONA_ENVIRONMENT", env)], || {
            let e = refusal(unsigned_fallback());
            assert!(e.contains("allow_unsigned_fallback"), "{env}: {e}");
            assert!(e.contains("development-only"), "{env}: {e}");
            // Even beside a pin: the opt-in itself is what production refuses.
            let e = refusal(unsigned_fallback().trusted_key(PIN_KID, PIN_KEY));
            assert!(e.contains("development-only"), "{env}: {e}");
            let e = refusal(insecure_http());
            assert!(e.contains("development-only"), "{env}: {e}");
            // Strict clients are what production runs.
            LicenseClient::builder("https://api.sawabona.dev", "k", "p")
                .try_build()
                .unwrap_or_else(|e| panic!("{env}: hosted: {e}"));
            LicenseClient::builder("https://license.example.com", "k", "p")
                .trusted_key(PIN_KID, PIN_KEY)
                .try_build()
                .unwrap_or_else(|e| panic!("{env}: pinned: {e}"));
        });
    }
    // Outside production the opt-ins work. ENVIRONMENT means nothing, and an
    // empty SAWABONA_ENVIRONMENT counts as unset.
    for vars in [
        &[][..],
        &[("SAWABONA_ENVIRONMENT", "development")][..],
        &[("SAWABONA_ENVIRONMENT", "")][..],
        &[("ENVIRONMENT", "production")][..],
        &[("SAWABONA_ENVIRONMENT", "  "), ("ENVIRONMENT", "prod")][..],
    ] {
        with_env(vars, || {
            unsigned_fallback()
                .try_build()
                .unwrap_or_else(|e| panic!("{vars:?}: {e}"));
            insecure_http()
                .try_build()
                .unwrap_or_else(|e| panic!("{vars:?}: {e}"));
        });
    }
}
