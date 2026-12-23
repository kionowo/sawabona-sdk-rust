//! The development loopback mode must ignore a system proxy.
//!
//! `allow_insecure_http` says "this machine only", and a proxy quietly undoes
//! it: with `http_proxy` set, reqwest sends `GET http://127.0.0.1:9/x` to the
//! proxy — with no bypass list needing to be cleared first — so the licence key
//! leaves for whatever host the proxy runs on. The address being local says
//! nothing about the route taken to it.
//!
//! The proxy here is a real socket. What it must never see is a request: not
//! the challenge or the validate, whose bodies carry the key. The usage call,
//! whose `Authorization` header carries the token, is refused locally here: the
//! validate cannot succeed, so the client holds no token to send.
//!
//! One test in this file, deliberately: it sets a process-wide environment
//! variable, and a second test running beside it would read a variable the
//! first one is still changing.

#![cfg(feature = "online")]

use std::io::Read;
use std::net::TcpListener;
use std::time::Duration;

use sawabona_sdk::{LicenseClient, SawabonaError};

#[tokio::test]
async fn the_loopback_mode_ignores_a_system_proxy() {
    let proxy = TcpListener::bind("127.0.0.1:0").expect("bind a proxy socket");
    let port = proxy.local_addr().unwrap().port();

    // Both spellings, and the bypass list emptied: the SDK must not depend on a
    // list somebody else owns.
    for name in ["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"] {
        std::env::set_var(name, format!("http://127.0.0.1:{port}"));
    }
    std::env::set_var("no_proxy", "");
    std::env::set_var("NO_PROXY", "");

    let watcher = std::thread::spawn(move || {
        proxy.set_nonblocking(false).expect("blocking accept");
        // A short window: the client is pointed at a dead port, so if it is
        // going to reach the proxy it does so immediately.
        proxy.set_ttl(64).ok();
        match proxy.accept() {
            Ok((mut s, _)) => {
                s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let mut b = [0u8; 512];
                let n = s.read(&mut b).unwrap_or(0);
                Some(
                    String::from_utf8_lossy(&b[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string(),
                )
            }
            Err(_) => None,
        }
    });

    let dir = std::env::temp_dir().join(format!("sawabona-rs-proxy-{}", std::process::id()));
    let mut client = LicenseClient::builder("http://127.0.0.1:9", "TRANSPORT-GUARD-KEY", "demo")
        .allow_insecure_http(true)
        .allow_unsigned_fallback(true)
        .retry_attempts(1)
        .timeout_seconds(2)
        .try_build()
        .expect("loopback http is the development mode");
    let _ = dir;

    // Every validate outcome is fine; what is under test is where the bytes
    // went. The validate cannot succeed (nothing listens on port 9), so the
    // client holds no token and the usage call is refused before any request
    // is built — it has nothing to send to a proxy. Asserted, so that if a
    // usage call ever goes out without a token again, this file says so.
    let _ = client.validate().await;
    let usage = client.track_usage("api_call", 1, None).await;
    assert!(
        matches!(usage, Err(SawabonaError::NotValidated)),
        "usage without a validated licence must be refused locally: {usage:?}"
    );

    for name in [
        "http_proxy",
        "HTTP_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ] {
        std::env::remove_var(name);
    }

    // Nothing will connect now, so unblock the accept by connecting ourselves
    // and let the watcher report what it saw first.
    let _ = std::net::TcpStream::connect(format!("127.0.0.1:{port}"));
    let saw = watcher.join().expect("watcher thread");

    match saw {
        None => {}
        Some(line) if line.is_empty() => {} // our own unblocking connection
        Some(line) => panic!("the licence key was sent to the proxy: {line}"),
    }
}
