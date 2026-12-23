//! The licence key is not handed to a transport that does not protect it.
//!
//! The key travels in the body of every challenge and validate, so `http://`
//! publishes it to anyone on the path. It was accepted silently. `https://` is
//! now the only scheme a client is built on; a local engine during development
//! is reached through an opt-in that is named, is limited to loopback, and is
//! refused whenever `SAWABONA_ENVIRONMENT` says production or staging.

#![cfg(feature = "online")]

use sawabona_sdk::{check_server_url, LicenseClient};

/// The refusal, or `None` when the client built.
fn refusal(url: &str, allow_insecure_http: bool) -> Option<String> {
    LicenseClient::builder(url, "SERVER-URL-TEST-KEY", "demo")
        .allow_insecure_http(allow_insecure_http)
        // No trust anchor for these hosts: the URL is what is under test.
        .allow_unsigned_fallback(true)
        .try_build()
        .err()
        .map(|e| e.to_string())
}

#[test]
fn plain_http_is_refused() {
    let r = refusal("http://license.example.com", false).expect("http must be refused");
    assert!(r.contains("must use https"), "{r}");
}

#[test]
fn https_is_accepted() {
    assert!(refusal("https://license.example.com/", false).is_none());
}

#[test]
fn loopback_http_needs_the_development_opt_in() {
    for url in [
        "http://127.0.0.1:8080/",
        "http://localhost:8080",
        "http://[::1]:8080",
    ] {
        assert!(refusal(url, false).is_some(), "{url} must need the opt-in");
        assert!(
            refusal(url, true).is_none(),
            "{url} must be accepted with the opt-in"
        );
    }
}

#[test]
fn the_opt_in_does_not_reach_off_the_machine() {
    let r = refusal("http://192.168.1.10:8080", true).expect("a LAN address must be refused");
    assert!(r.contains("loopback"), "{r}");
}

#[test]
fn the_opt_in_is_refused_in_production() {
    // Production is read from the environment, so this asks the guard directly:
    // setting an env var would race every other test in this binary.
    let e = check_server_url("http://127.0.0.1:8080", true, true)
        .expect_err("the opt-in must be refused in production");
    assert!(e.to_string().contains("development-only"), "{e}");
}

#[test]
fn another_scheme_is_refused() {
    let r = refusal("ftp://license.example.com", false).expect("ftp must be refused");
    assert!(r.contains("scheme must be https"), "{r}");
}

#[test]
fn a_url_with_no_scheme_is_refused() {
    let r = refusal("license.example.com", false).expect("a bare host must be refused");
    assert!(r.contains("absolute URL"), "{r}");
}

#[test]
fn a_trailing_slash_is_stripped() {
    assert_eq!(
        check_server_url("https://license.example.com//", false, false).unwrap(),
        "https://license.example.com"
    );
}

#[test]
#[should_panic(expected = "must use https")]
fn build_panics_where_try_build_returns() {
    // `build` is the same call for a caller who treats a bad URL as a bug.
    let _ = LicenseClient::builder("http://license.example.com", "k", "demo").build();
}

// ---------------------------------------------------------------------------
// The shapes a hand-written parse reads the wrong half of
// ---------------------------------------------------------------------------

/// `a@b` means host `b` with user `a`, which is the opposite of how it reads.
/// Both orderings are refused, and so is a bare username, because the licence
/// key is the credential and it travels in the body.
#[test]
fn user_information_is_refused_whatever_the_scheme() {
    for url in [
        "https://127.0.0.1@evil.example/",
        "https://evil.example@127.0.0.1/",
        "http://127.0.0.1@evil.example/",
        "http://evil.example@127.0.0.1/",
        "https://user:password@license.example.com/",
        "https://user@license.example.com/",
    ] {
        let r = check_server_url(url, true, false).expect_err(&format!(
            "{url} carries user information and must be refused"
        ));
        assert!(r.to_string().contains("user information"), "{url}: {r}");
    }
}

/// The parser decides which host that is, and the loopback rule is applied to
/// the parser's answer — so the credential-shaped hostname cannot smuggle a
/// public host past a check that looked at the wrong substring.
#[test]
fn the_host_checked_is_the_host_the_client_would_reach() {
    use sawabona_sdk::check_server_url;
    // Without the userinfo refusal this would be host `evil.example`, which the
    // old split read as `127.0.0.1`.
    assert!(check_server_url("http://127.0.0.1@evil.example/", true, false).is_err());
}

/// A name that resolves to 127.0.0.1 is still a name. Accepting it makes the
/// policy depend on a resolver's answer — which the owner of the zone chooses,
/// and can change between this check and the connection.
#[test]
fn a_dns_name_pointing_at_loopback_is_still_refused() {
    for name in [
        "http://localtest.me:8080", // a real zone that answers 127.0.0.1
        "http://127.0.0.1.nip.io:8080",
        "http://loopback.example:8080",
    ] {
        let r = check_server_url(name, true, false)
            .expect_err(&format!("{name} is a name, not a loopback address"));
        assert!(r.to_string().contains("loopback"), "{name}: {r}");
    }
}

/// Only the literal name is allowed, and only as itself.
#[test]
fn localhost_is_the_one_name_accepted() {
    assert!(check_server_url("http://localhost:8080", true, false).is_ok());
    assert!(check_server_url("http://LOCALHOST:8080", true, false).is_ok());
    assert!(check_server_url("http://localhost.evil.example:8080", true, false).is_err());
    assert!(check_server_url("http://notlocalhost:8080", true, false).is_err());
}

/// The whole 127/8 block and `::1`, because the parser says what they are.
#[test]
fn every_loopback_address_is_accepted_and_nothing_else_is() {
    for ok in ["http://127.0.0.1:1", "http://127.9.9.9:1", "http://[::1]:1"] {
        assert!(check_server_url(ok, true, false).is_ok(), "{ok}");
    }
    for no in [
        "http://192.168.1.10:1",
        "http://10.0.0.1:1",
        "http://[::2]:1",
        "http://0.0.0.0:1",
    ] {
        assert!(check_server_url(no, true, false).is_err(), "{no}");
    }
}

/// The URL the client uses is the parser's, so a path is kept and a trailing
/// slash is not doubled by the paths this SDK appends.
#[test]
fn the_url_returned_is_the_parsers_own() {
    assert_eq!(
        check_server_url("https://license.example.com", false, false).unwrap(),
        "https://license.example.com"
    );
    assert_eq!(
        check_server_url("https://license.example.com/engine/", false, false).unwrap(),
        "https://license.example.com/engine"
    );
}
