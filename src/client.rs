//! Async license client and builder.

use std::collections::HashMap;
use std::time::Duration;

use base64::{engine::general_purpose, Engine};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client as HttpClient, Url};
use serde_json::{json, Value};
use url::Host;
use zeroize::Zeroize;

use crate::crypto::{compute_proof, sha256_hex};
use crate::entitlement::{is_hosted_host, verify_entitlement, TrustedKeys, HOSTED_TRUST_ANCHORS};
use crate::error::SawabonaError;
use crate::types::*;

/// Maximum length for server error bodies included in error variants.
const MAX_ERROR_BODY_LEN: usize = 500;

/// Whether the URL parser's own host is this machine.
///
/// Asked of [`reqwest::Url`]'s parsed host and not of a substring, so the
/// answer is about the host the HTTP client will actually connect to. A
/// **name** is loopback only when it is the literal `localhost`: resolving
/// arbitrary DNS here would make the policy depend on what a resolver answers,
/// which an attacker who controls a zone chooses — and can change between this
/// check and the connection.
pub(crate) fn is_loopback_host(host: Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
        Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
    }
}

/// Whether the deployment is production: `SAWABONA_ENVIRONMENT`, trimmed and
/// lower-cased, is `production`, `prod` or `staging`. Empty counts as unset.
///
/// The one variable this crate reads, and the one reading of it, for the
/// licence client and the billing client alike. Every development opt-in is
/// refused when it says production.
pub(crate) fn is_production_env() -> bool {
    let env = std::env::var("SAWABONA_ENVIRONMENT")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    matches!(env.as_str(), "production" | "prod" | "staging")
}

/// Refuse a server URL the licence key must not be sent to.
///
/// The key travels in the body of every challenge and validate, so the
/// transport is what keeps it secret — and `http://` keeps nothing. It was
/// accepted silently, which also meant a client could be pointed at a plain
/// HTTP proxy and never notice it had stopped verifying anything.
///
/// `https://` is the only scheme accepted. `allow_insecure_http` is a
/// development-only opt-in, it reaches loopback addresses only, and it is
/// refused whenever the environment says production or staging.
///
/// **The URL is parsed by the same library that will fetch it.** It used to be
/// split on `://`, then on `/?#`, then on `:` — and what that finds is not
/// always what an HTTP client connects to. `http://evil.example@127.0.0.1/`
/// and `http://127.0.0.1@evil.example/` differ by one character and by which
/// host receives the licence key; a hand-written split reads the wrong half of
/// at least one of them. Asking the parser removes the question.
///
/// **A URL carrying user information is refused outright**, whatever its
/// scheme. It is the shape above — the part before `@` reads as the host to a
/// person and as credentials to a parser — and credentials in a URL also reach
/// logs, proxies and `Referer` headers. Nothing here needs them: the licence
/// key is the credential and it travels in the body.
///
/// Returns the parser's own URL, with any trailing slash removed so the paths
/// this client appends do not double it.
pub fn check_server_url(
    server_url: &str,
    allow_insecure_http: bool,
    production: bool,
) -> Result<String, SawabonaError> {
    let trimmed = server_url.trim();
    if trimmed.is_empty() {
        return Err(SawabonaError::Config("server_url is required".into()));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        SawabonaError::Config(format!(
            "server_url must be an absolute URL with a scheme and a host, got              {server_url} ({e})"
        ))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SawabonaError::Config(format!(
            "server_url must not carry user information, and {server_url} does. The              part before '@' is the host to a reader and credentials to a parser, so a              URL written that way reaches a different engine than it appears to — and              credentials in a URL travel into logs and proxies besides."
        )));
    }

    let host = parsed.host().ok_or_else(|| {
        SawabonaError::Config(format!(
            "server_url must be an absolute URL with a scheme and a host, got {server_url}"
        ))
    })?;

    let canonical = parsed.as_str().trim_end_matches('/').to_string();
    match parsed.scheme() {
        "https" => return Ok(canonical),
        "http" => {}
        other => {
            return Err(SawabonaError::Config(format!(
                "server_url scheme must be https, got {other} — the licence key travels in \
                 the request body and only TLS keeps it secret"
            )))
        }
    }
    if !allow_insecure_http {
        return Err(SawabonaError::Config(format!(
            "server_url must use https, got {canonical}. The licence key travels in the \
             request body, so plain HTTP hands it to anyone on the path. For a local engine \
             during development call allow_insecure_http(true)."
        )));
    }
    if production {
        return Err(SawabonaError::Config(
            "allow_insecure_http is a development-only option and is refused when the \
             environment is production or staging."
                .into(),
        ));
    }
    if !is_loopback_host(host.clone()) {
        return Err(SawabonaError::Config(format!(
            "allow_insecure_http reaches loopback addresses only, not {host} — anywhere \
             else the licence key crosses a network in the clear. A name other than \
             `localhost` is refused whatever it resolves to: the policy must not depend \
             on an answer somebody else controls."
        )));
    }
    Ok(canonical)
}

// -----------------------------------------------------------------------
// Builder
// -----------------------------------------------------------------------

/// Builder for [`LicenseClient`].
///
/// ```rust,no_run
/// # use sawabona_sdk::LicenseClient;
/// let client = LicenseClient::builder("https://api.sawabona.dev", "key", "product")
///     .timeout_seconds(15)
///     .retry_attempts(5)
///     .build();
/// ```
pub struct LicenseClientBuilder {
    server_url: String,
    license_key: String,
    product_slug: String,
    timeout_seconds: u64,
    retry_attempts: u32,
    /// Pinned `{kid -> base64 Ed25519 public key}` trust anchors, validated
    /// at [`build`](Self::build).
    pinned_keys: Vec<(String, String)>,
    allow_unsigned_fallback: bool,
    allow_insecure_http: bool,
}

impl LicenseClientBuilder {
    pub fn new(
        server_url: impl Into<String>,
        license_key: impl Into<String>,
        product_slug: impl Into<String>,
    ) -> Self {
        Self {
            server_url: server_url.into(),
            license_key: license_key.into(),
            product_slug: product_slug.into(),
            timeout_seconds: 10,
            retry_attempts: 3,
            pinned_keys: Vec::new(),
            allow_unsigned_fallback: false,
            allow_insecure_http: false,
        }
    }

    /// Override the HTTP timeout (default: 10 s).
    pub fn timeout_seconds(mut self, seconds: u64) -> Self {
        self.timeout_seconds = seconds;
        self
    }

    /// Override retry attempts (default: 3).
    pub fn retry_attempts(mut self, attempts: u32) -> Self {
        self.retry_attempts = attempts;
        self
    }

    /// Pin an engine's Ed25519 **public** key (base64, 32 bytes) under a
    /// `kid` so the client can verify the signed entitlement. Call once per
    /// trusted key (current + next, for rotation).
    ///
    /// Not needed for the hosted engine: for `api.sawabona.dev` the client
    /// already trusts [`HOSTED_TRUST_ANCHORS`](crate::HOSTED_TRUST_ANCHORS),
    /// and a pin is added to them. A self-hosted engine publishes its key at
    /// `GET /api/v1/catalog/public-key`; embed it in the build, never fetch it
    /// at run time. An invalid key is refused at [`try_build`](Self::try_build)
    /// — the pin is a build-time constant, so a bad one is a programming error.
    pub fn trusted_key(
        mut self,
        kid: impl Into<String>,
        public_key_b64: impl Into<String>,
    ) -> Self {
        self.pinned_keys.push((kid.into(), public_key_b64.into()));
        self
    }

    /// Development-only: accept an answer that carries **no**
    /// `signed_entitlement`, and build a client with no trust anchor at all.
    ///
    /// **Default `false`**: every answer must carry an entitlement that
    /// verifies against a trusted key, and a client with no trust anchor (not
    /// the hosted engine, nothing pinned) is refused at build time. With it, an
    /// unsigned answer falls back to the JWT payload, which only TLS protects.
    /// A signed entitlement that does not verify is refused either way.
    ///
    /// Refused at build time when `SAWABONA_ENVIRONMENT` is `production`,
    /// `prod` or `staging`.
    pub fn allow_unsigned_fallback(mut self, allow: bool) -> Self {
        self.allow_unsigned_fallback = allow;
        self
    }

    /// Development-only: accept an `http://` server URL.
    ///
    /// Accepted for loopback addresses only, and refused outright when
    /// `SAWABONA_ENVIRONMENT` is `production`, `prod` or `staging`. Without it an `http://` URL is
    /// refused at build time — the licence key travels in the request body, so
    /// plain HTTP hands it to anyone on the path.
    pub fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Build the client, or say why it cannot be built.
    ///
    /// The one failure that is not a programming error is the server URL: it
    /// usually comes from configuration, so it gets a `Result` rather than a
    /// panic. [`build`](Self::build) is the same call for a caller who treats a
    /// bad URL as a bug, and panics with the same sentence.
    pub fn try_build(self) -> Result<LicenseClient, SawabonaError> {
        let production = is_production_env();
        // Checked BEFORE the key is stored: it must not be assigned to a client
        // that would send it over a transport that does not protect it.
        let server_url = check_server_url(&self.server_url, self.allow_insecure_http, production)?;
        if self.allow_unsigned_fallback && production {
            return Err(SawabonaError::Config(
                "allow_unsigned_fallback is a development-only option and is refused when \
                 SAWABONA_ENVIRONMENT is production, prod or staging."
                    .into(),
            ));
        }

        // The insecure mode is "this machine only", and a system proxy quietly
        // undoes that: with `http_proxy` set, reqwest sends
        // `GET http://127.0.0.1:9/x` to the proxy — measured, not assumed — so
        // the licence key leaves for whatever host the proxy runs on. The
        // address being local says nothing about the route taken to it.
        //
        // Only the insecure path drops proxies. An https deployment behind a
        // corporate proxy is a normal thing to be, and TLS is what protects the
        // key there; taking the proxy away would break it for no gain.
        let direct_only = server_url.starts_with("http://");

        let mut builder = HttpClient::builder()
            .timeout(Duration::from_secs(self.timeout_seconds))
            // Every request this client makes carries the licence key, and a
            // 307 or a 308 re-sends the body to wherever it points. Following
            // one would hand the key to a host that passed no check here —
            // including a plain-HTTP one, which is the whole thing the URL
            // guard above exists to prevent. The engine does not redirect; if
            // it ever does, the answer is to point the client at the new
            // address, not to let a response choose where the key goes.
            .redirect(RedirectPolicy::none());
        if direct_only {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|e| SawabonaError::Config(format!("failed to build HTTP client: {e}")))?;

        let device_hash = sha256_hex(format!("{}:{}", self.product_slug, hostname()).as_bytes());

        // The hosted engine's keys are compiled in, and trusted for its hosts
        // only. The caller's pins are added after them, so a pin under the
        // same kid is the one used.
        let mut trusted_keys = TrustedKeys::new();
        let hosted = Url::parse(&server_url)
            .ok()
            .and_then(|u| u.host_str().map(is_hosted_host))
            .unwrap_or(false);
        if hosted {
            for anchor in HOSTED_TRUST_ANCHORS {
                trusted_keys = trusted_keys
                    .with_key(anchor.kid, anchor.public_key_b64)
                    .map_err(|e| {
                        SawabonaError::Config(format!("invalid hosted trust anchor: {e}"))
                    })?;
            }
        }
        for (kid, b64) in self.pinned_keys {
            trusted_keys = trusted_keys.with_key(kid, &b64).map_err(|e| {
                SawabonaError::Config(format!("invalid pinned Ed25519 public key: {e}"))
            })?;
        }
        if trusted_keys.is_empty() && !self.allow_unsigned_fallback {
            return Err(SawabonaError::Config(format!(
                "no trust anchor for {server_url}: the client could not verify a single \
                 answer, and unsigned answers are refused. Pin the engine's Ed25519 public \
                 key with trusted_key(kid, public_key_b64) — a self-hosted engine publishes \
                 it at GET /api/v1/catalog/public-key; embed it in the build, never fetch it \
                 at run time — or, during development only, call \
                 allow_unsigned_fallback(true)."
            )));
        }

        Ok(LicenseClient {
            server_url,
            license_key: self.license_key,
            product_slug: self.product_slug,
            retry_attempts: self.retry_attempts,
            http,
            device_hash,
            features: Vec::new(),
            token: None,
            trusted_keys,
            allow_unsigned_fallback: self.allow_unsigned_fallback,
        })
    }

    /// Build the client, panicking on a configuration it must refuse.
    ///
    /// # Panics
    ///
    /// On an invalid pinned key (a build-time constant, so a bad one is a
    /// programming error), on a server URL the licence key must not be sent
    /// to, on a client with no trust anchor and no development opt-in, and on
    /// a development opt-in in production. Use [`try_build`](Self::try_build)
    /// to handle them.
    pub fn build(self) -> LicenseClient {
        match self.try_build() {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        }
    }
}

// -----------------------------------------------------------------------
// Client
// -----------------------------------------------------------------------

/// Lightweight async license client.
///
/// A pure, stateless HTTP client: it keeps no local cache and no offline
/// usage buffer.
pub struct LicenseClient {
    server_url: String,
    /// Sensitive — zeroized on drop.
    license_key: String,
    product_slug: String,
    retry_attempts: u32,
    http: HttpClient,
    device_hash: String,
    features: Vec<String>,
    /// The validate-issued license JWT, retained after a successful
    /// [`validate`](Self::validate) so the keyless usage endpoint can
    /// authenticate via `Authorization: Bearer <token>`. `None` until the
    /// first successful validation.
    token: Option<String>,
    /// Trust anchors for verifying the signed entitlement: the hosted
    /// engine's for its hosts, plus every pin. Empty only with the
    /// development opt-in.
    trusted_keys: TrustedKeys,
    /// Development opt-in: tolerate an answer with no signed entitlement
    /// (default false → an unsigned answer is refused).
    allow_unsigned_fallback: bool,
}

impl LicenseClient {
    /// Create a builder.
    pub fn builder(
        server_url: impl Into<String>,
        license_key: impl Into<String>,
        product_slug: impl Into<String>,
    ) -> LicenseClientBuilder {
        LicenseClientBuilder::new(server_url, license_key, product_slug)
    }

    /// Validate the license against the Sawabona server.
    ///
    /// On success the plan's features and the usage token are held until the
    /// next call. On any error — a refusal ([`SawabonaError::LicenseInvalid`])
    /// or no answer after every attempt ([`SawabonaError::RetryExhausted`]) —
    /// both are dropped: [`has_feature`](Self::has_feature) answers `false` and
    /// [`track`](Self::track) refuses until a validation succeeds again.
    pub async fn validate(&mut self) -> Result<ValidationResult, SawabonaError> {
        let mut last_err: Option<SawabonaError> = None;

        for attempt in 1..=self.retry_attempts {
            match self.validate_once().await {
                Ok(result) => {
                    self.features = result.features.clone();
                    // Retain the issued JWT so keyless usage tracking can
                    // authenticate with it (no plaintext key in the URL).
                    self.token = Some(result.token.clone());
                    return Ok(result);
                }
                Err(err @ SawabonaError::LicenseInvalid { .. }) => {
                    // Authoritative denial — the server has spoken. Return
                    // IMMEDIATELY (retrying an invalid/expired/revoked licence
                    // only hammers the server) and CLEAR any previously-granted
                    // token/features first, so a revoked licence cannot keep
                    // operating on stale in-memory state.
                    //
                    // The error goes back AS IT CAME. It used to be rebuilt from
                    // its message, which dropped the status, the engine's
                    // sentence and the reason code a caller branches on.
                    self.token = None;
                    self.features.clear();
                    return Err(err);
                }
                Err(e) => {
                    // Transport failures and retryable server statuses (429/5xx)
                    // — back off and retry per the configured policy.
                    last_err = Some(e);
                    if attempt < self.retry_attempts {
                        let backoff =
                            Duration::from_millis((100 * 2u64.pow(attempt - 1)).min(30_000));
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }

        // No authoritative answer in any attempt. What an earlier success
        // granted is dropped, as on a denial: this client keeps no verified,
        // expiry-bounded cache to fall back on, so holding the old features and
        // token would let a licence revoked during an outage keep working for
        // as long as the process runs. Not a refusal — the next successful
        // `validate` restores both.
        self.token = None;
        self.features.clear();
        Err(SawabonaError::RetryExhausted {
            attempts: self.retry_attempts,
            reason: last_err.map(|e| e.to_string()).unwrap_or_default(),
        })
    }

    async fn validate_once(&self) -> Result<ValidationResult, SawabonaError> {
        // Step 1 — request challenge
        let challenge: ChallengeResponse = {
            let resp = self
                .http
                .post(format!(
                    "{}/api/v1/geometric-proof/challenge",
                    self.server_url
                ))
                .json(&json!({
                    "license_key": self.license_key,
                    "product_slug": self.product_slug,
                    "device_hash": self.device_hash,
                }))
                .send()
                .await?;

            let status = resp.status();
            if !status.is_success() {
                // A challenge-stage 400/401/403/404 is an authoritative
                // license denial (bad/unknown key, forbidden, not found) —
                // classify it as LicenseInvalid so `validate` returns
                // immediately and clears retained state. Everything else
                // (429/5xx/transport) stays a retryable Challenge error.
                if is_authoritative_denial(status.as_u16()) {
                    let body = truncate_body(&resp.text().await.unwrap_or_default());
                    return Err(SawabonaError::license_invalid_from_body(
                        status.as_u16(),
                        &body,
                    ));
                }
                return Err(SawabonaError::Challenge(format!(
                    "challenge request failed: HTTP {}",
                    status
                )));
            }
            resp.json().await?
        };

        // Step 2 — compute proof (canonical protocol: descriptor-bound key +
        // seeded GPV when the challenge requires it)
        let proof = compute_proof(
            &self.license_key,
            &self.device_hash,
            &challenge.challenge_id,
            challenge.seed,
            &challenge.ops,
            challenge.proof_version,
            challenge.require_gpv,
        )?;

        // Step 3 — submit proof
        let resp = self
            .http
            .post(format!("{}/api/v1/licenses/validate", self.server_url))
            .json(&json!({
                "license_key": self.license_key,
                "product_slug": self.product_slug,
                "client_id": self.device_hash,
                // The server binds the challenge to the device_hash sent at
                // challenge time and rejects a validate that does not carry
                // the matching fingerprint (anti-replay across devices).
                "device_fingerprint": self.device_hash,
                "proof": proof,
            }))
            .send()
            .await?;

        let status_code = resp.status();
        if !status_code.is_success() {
            let body = truncate_body(&resp.text().await.unwrap_or_default());
            if is_authoritative_denial(status_code.as_u16()) {
                return Err(SawabonaError::license_invalid_from_body(
                    status_code.as_u16(),
                    &body,
                ));
            }
            return Err(SawabonaError::ServerError {
                status: status_code.as_u16(),
                body,
            });
        }

        let data: ServerValidationResponse = resp.json().await?;

        // Prefer the Ed25519-signed entitlement — the only artifact this
        // client can cryptographically verify (against a build-pinned public
        // key). It supersedes both the HS256 JWT (symmetric, unverifiable
        // client-side) and the unsigned response body.
        let (features, plan, tier, plan_name) =
            match self.verify_signed_entitlement(&data, Some(challenge.challenge_id.as_str()))? {
                Some(claims) => (claims.features, claims.plan, claims.tier, claims.plan_name),
                None => {
                    // Reached only with the development opt-in: no trust anchor,
                    // or an answer with no signed entitlement. Fall back to the
                    // JWT-decoded claims, trusting TLS.
                    // NOTE: decode_jwt_payload does NOT verify the HS256 signature
                    // (no client secret) — this is defence-in-depth, not crypto.
                    let claims = decode_jwt_payload(&data.token)?;
                    let features = claims
                        .get("features")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let plan = claims
                        .get("plan")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let tier = claims
                        .get("tier")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let plan_name = claims
                        .get("plan_name")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    (features, plan, tier, plan_name)
                }
            };

        Ok(ValidationResult {
            status: "success".to_string(),
            token: data.token,
            features,
            plan,
            tier,
            plan_name,
            source: "online".to_string(),
            device_count: data.device_count,
            device_limit: data.device_limit,
        })
    }

    /// Refuse a validly-signed entitlement that is not THIS one.
    ///
    /// A signature says the engine issued the envelope — not that it issued it
    /// to this licence, for this product, to this machine, in answer to the
    /// exchange happening now. `device_hash` was compared only when present, so
    /// an envelope signed without one was usable on every machine at once.
    ///
    /// A claim that is missing is a denial: skipping a comparison that cannot
    /// be made accepts exactly the envelope an attacker can supply. This client
    /// keeps no cache, so there is no cached-envelope binding to make here.
    fn assert_entitlement_is_ours(
        &self,
        claims: &crate::entitlement::EntitlementClaims,
        challenge_nonce: Option<&str>,
    ) -> Result<(), SawabonaError> {
        for (name, value) in [
            ("license_id", &claims.license_id),
            ("tenant_id", &claims.tenant_id),
            ("product_slug", &claims.product_slug),
            ("jti", &claims.jti),
        ] {
            if value.is_empty() {
                return Err(SawabonaError::license_invalid(format!(
                    "entitlement carries no {name} — refusing an entitlement whose \
                     identity cannot be checked"
                )));
            }
        }
        if claims.product_slug != self.product_slug {
            return Err(SawabonaError::license_invalid(format!(
                "entitlement is for another product ({}, not {})",
                claims.product_slug, self.product_slug
            )));
        }
        // The licence KEY. Product, device and challenge all name things an
        // envelope issued to another key can share — a cheaper licence of the
        // same product, validated by whoever sits between this client and the
        // engine, on this machine's hash, answering the challenge it handed
        // us. Only the key digest names something that party does not hold.
        //
        // Absent is accepted, as the Python SDK accepts it online: an engine
        // older than the field signs none, and this client keeps no cache —
        // the case where Python refuses an envelope without it.
        if let Some(signed) = claims.license_key_digest.as_deref() {
            if signed != crate::entitlement::license_key_digest(&self.license_key) {
                return Err(SawabonaError::license_invalid(
                    "entitlement was issued for another licence key".to_string(),
                ));
            }
        }
        match claims.device_hash.as_deref() {
            None | Some("") => {
                return Err(SawabonaError::license_invalid(
                    "entitlement is not bound to a device".to_string(),
                ))
            }
            Some(bound) if bound != self.device_hash => {
                return Err(SawabonaError::license_invalid(
                    "entitlement is bound to a different device".to_string(),
                ))
            }
            Some(_) => {}
        }
        if let Some(expected) = challenge_nonce {
            // Anti-replay: the engine signs the challenge it consumed, so an
            // entitlement from an earlier exchange cannot answer this one.
            match claims.challenge_nonce.as_deref() {
                None | Some("") => {
                    return Err(SawabonaError::license_invalid(
                        "entitlement is not bound to a challenge".to_string(),
                    ))
                }
                Some(nonce) if nonce != expected => {
                    return Err(SawabonaError::license_invalid(
                        "entitlement answers a different challenge".to_string(),
                    ))
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Verify the response's Ed25519-signed entitlement against the trust
    /// anchors.
    ///
    /// Policy:
    /// - **Entitlement present, anchor held** → verify; a bad signature /
    ///   unknown kid / expired / device mismatch is an authoritative `Err`.
    /// - **Entitlement absent** → authoritative `Err`: an unsigned answer is
    ///   what an interceptor on this machine can produce. Only the development
    ///   opt-in `allow_unsigned_fallback` turns it into `Ok(None)`.
    /// - **No anchor at all** → `Ok(None)`. `try_build` allows that only with
    ///   the development opt-in; it is checked again here so the rule does not
    ///   rest on the builder alone.
    fn verify_signed_entitlement(
        &self,
        data: &ServerValidationResponse,
        challenge_nonce: Option<&str>,
    ) -> Result<Option<crate::entitlement::EntitlementClaims>, SawabonaError> {
        if self.trusted_keys.is_empty() {
            return if self.allow_unsigned_fallback {
                Ok(None)
            } else {
                Err(SawabonaError::license_invalid(
                    "no trust anchor to verify the entitlement with".to_string(),
                ))
            };
        }
        match &data.signed_entitlement {
            Some(envelope) => {
                let claims = verify_entitlement(envelope, &self.trusted_keys, now_unix())?;
                self.assert_entitlement_is_ours(&claims, challenge_nonce)?;
                Ok(Some(claims))
            }
            // No signed entitlement: a downgrade attempt, or an engine that
            // does not sign. Refused unless the development opt-in is set.
            None => {
                if self.allow_unsigned_fallback {
                    Ok(None)
                } else {
                    Err(SawabonaError::license_invalid(
                        "server returned no signed entitlement — refusing an unsigned \
                         answer (allow_unsigned_fallback is a development-only opt-in)"
                            .to_string(),
                    ))
                }
            }
        }
    }

    /// Check whether a feature flag is enabled in the last validation result.
    pub fn has_feature(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    /// Return the list of enabled features from the last validation.
    pub fn features(&self) -> &[String] {
        &self.features
    }

    /// Track a usage event.
    ///
    /// Uses the **keyless** usage endpoint: the licence is derived from the
    /// validate-issued Bearer JWT retained after [`validate`](Self::validate) —
    /// the plaintext key never appears in the URL. Call `validate` first so the
    /// token is available; without it the call is refused with
    /// [`SawabonaError::NotValidated`] and nothing is sent.
    ///
    /// **Every call is a new event** with a fresh idempotency key. Calling it
    /// again after an error can count the event twice: the server may have
    /// committed it and lost only the answer. To retry, build a
    /// [`UsageEvent`] once and send it with [`track`](Self::track) as many
    /// times as needed.
    ///
    /// `metadata` is retained for signature compatibility but is **not** part
    /// of the keyless contract, so it is not sent.
    pub async fn track_usage(
        &self,
        event_type: &str,
        quantity: u64,
        metadata: Option<HashMap<String, String>>,
    ) -> Result<UsageTrackingResult, SawabonaError> {
        let _ = metadata;
        self.track(&UsageEvent::new(event_type, quantity)).await
    }

    /// Send one usage event, with the idempotency key it carries.
    ///
    /// This is a pure, stateless HTTP client: it has NO local cache, no offline
    /// buffer and no retry of its own. On a transport failure or a server
    /// error the error is returned and retrying is the caller's decision.
    ///
    /// **Retry with the same `event`.** The engine counts the first request
    /// carrying a key and answers every later one with the original result
    /// without counting again, so a retry after a lost answer is safe. A new
    /// `UsageEvent` — or a second `track_usage` call — is a new key and a
    /// second charge. Any retry added inside this SDK must keep the key too.
    ///
    /// **Refused without a request** — [`SawabonaError::NotValidated`] — while
    /// this client holds no token: before the first successful `validate`, and
    /// after a `validate` that was refused or got no answer. Nothing is
    /// buffered; keep the `UsageEvent` and send it again once `validate`
    /// succeeds.
    pub async fn track(&self, event: &UsageEvent) -> Result<UsageTrackingResult, SawabonaError> {
        // Keyless auth: the validate-issued JWT is the only credential. Without
        // one the engine would refuse the request anyway, and sending it would
        // spend a round trip to learn what this client already knows.
        let Some(token) = self.token.as_deref() else {
            return Err(SawabonaError::NotValidated);
        };
        let req = self
            .http
            .post(format!("{}/api/v1/licenses/usage", self.server_url))
            .json(&json!({
                "units": event.quantity,
                "event_type": event.event_type,
                "idempotency_key": event.idempotency_key,
            }))
            .bearer_auth(token);
        let resp = req.send().await?;

        if !resp.status().is_success() {
            return Err(SawabonaError::ServerError {
                status: resp.status().as_u16(),
                body: truncate_body(&resp.text().await.unwrap_or_default()),
            });
        }

        Ok(resp.json().await?)
    }
}

/// One usage event, and the idempotency key it keeps for every attempt.
///
/// Build it once per thing that happened, then send that value with
/// [`LicenseClient::track`] until it is answered. To retry after a restart,
/// store [`idempotency_key`](Self::idempotency_key) with the event and rebuild
/// it with [`with_idempotency_key`](Self::with_idempotency_key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageEvent {
    event_type: String,
    quantity: u64,
    idempotency_key: String,
}

impl UsageEvent {
    /// A new event, with a new random idempotency key.
    pub fn new(event_type: impl Into<String>, quantity: u64) -> Self {
        Self::with_idempotency_key(event_type, quantity, uuid::Uuid::new_v4().to_string())
    }

    /// An event whose key was stored earlier — to retry it after a restart.
    pub fn with_idempotency_key(
        event_type: impl Into<String>,
        quantity: u64,
        idempotency_key: impl Into<String>,
    ) -> Self {
        Self {
            event_type: event_type.into(),
            quantity,
            idempotency_key: idempotency_key.into(),
        }
    }

    /// The key sent with every attempt.
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }
}

impl Drop for LicenseClient {
    fn drop(&mut self) {
        self.license_key.zeroize();
    }
}

// -----------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------

/// Whether an HTTP status is an authoritative license denial — the server has
/// definitively rejected this licence and retrying cannot change the outcome.
///
/// `400` (bad request / malformed proof), `401` (unauthenticated / invalid
/// key), `403` (forbidden / revoked), `404` (unknown licence). These map to
/// [`SawabonaError::LicenseInvalid`], which [`LicenseClient::validate`] returns
/// immediately (no retry) after clearing retained token/features. Every other
/// status (notably `429` and `5xx`) is treated as retryable.
fn is_authoritative_denial(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404)
}

/// Truncate an error body to avoid leaking large server responses.
fn truncate_body(body: &str) -> String {
    if body.len() <= MAX_ERROR_BODY_LEN {
        return body.to_string();
    }
    // Slicing a `str` at an arbitrary BYTE offset panics when the offset lands
    // inside a multi-byte character, and this one is applied to whatever the
    // server sent. A message quoting a product or place name with an accent,
    // or a typographic dash, produces exactly that: a valid message over 500 bytes
    // whose 500th byte is mid-character. The client then panicked while
    // building the error describing the failure.
    //
    // Walk the end DOWN to the nearest boundary. The byte cap is preserved
    // because the end only ever moves toward zero, and at worst three bytes
    // are dropped (the longest UTF-8 sequence is four).
    let mut end = MAX_ERROR_BODY_LEN;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = body[..end].to_string();
    truncated.push_str("...[truncated]");
    truncated
}

/// Current unix time in seconds (for entitlement nbf/exp checks).
fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Best-effort hostname; falls back to `"unknown"`.
fn hostname() -> String {
    hostname::get()
        .map(|h| h.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "unknown".to_string())
}

/// Decode the payload (claims) of a JWT.
///
/// ⚠️ SECURITY — NOT cryptographically verified client-side.
/// This function ONLY base64url-decodes the JWT payload segment; it does
/// **not** verify the signature. The validation JWT is signed HS256
/// (symmetric) with a server-side secret this client does not have and MUST
/// NOT have, so client-side signature verification is impossible. The
/// integrity of these claims rests entirely on TLS to the authoritative
/// Sawabona server. Do not treat a successfully-decoded payload as "verified".
///
/// We still prefer these claims over the unsigned HTTP response body so a
/// body-only tamper cannot influence entitlement decisions without also
/// forging the TLS-transported token — but that is defence-in-depth, not
/// cryptographic verification. Aligns with the Python and TypeScript SDKs.
///
/// This client is a pure stateless HTTP client with no local cache, so there
/// is no stale-cached-token path to guard with an `exp` check (cf. the Python
/// and TypeScript SDKs which DO guard their caches).
///
/// This JWT fallback only runs with the development opt-in
/// [`LicenseClientBuilder::allow_unsigned_fallback`]. By default every answer
/// must carry an Ed25519 entitlement that verifies against a trusted key —
/// see [`crate::entitlement`] and [`LicenseClient::validate`].
fn decode_jwt_payload(token: &str) -> Result<Value, SawabonaError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(SawabonaError::license_invalid(format!(
            "Malformed JWT: expected 3 parts, got {}",
            parts.len()
        )));
    }
    let payload_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| {
            SawabonaError::license_invalid(format!("Failed to decode JWT payload: {}", e))
        })?;
    serde_json::from_slice(&payload_bytes)
        .map_err(|e| SawabonaError::license_invalid(format!("Failed to parse JWT payload: {}", e)))
}

#[cfg(test)]
mod tests {
    //! Unit tests for the authoritative-denial policy. These live inside the
    //! crate (not `tests/`) so they can inspect the private `token`/`features`
    //! retained state that `validate` must clear on an authoritative denial.
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Claims with every identity field filled, so a test can spoil exactly one.
    fn claims_for(
        product: &str,
        device: Option<&str>,
        nonce: Option<&str>,
    ) -> crate::entitlement::EntitlementClaims {
        crate::entitlement::EntitlementClaims {
            schema_version: 1,
            token_type: "entitlement_v1".to_string(),
            kid: "ed25519-test-1".to_string(),
            license_id: "22222222-2222-2222-2222-222222222222".to_string(),
            tenant_id: "tenant-abc".to_string(),
            product_slug: product.to_string(),
            plan: None,
            tier: None,
            plan_name: None,
            features: vec![],
            entitlements: None,
            device_hash: device.map(String::from),
            challenge_nonce: nonce.map(String::from),
            license_key_digest: Some(crate::entitlement::license_key_digest("saw_key")),
            jti: "jti-test-1".to_string(),
            iat: 0,
            nbf: 0,
            exp: 0,
        }
    }

    /// A client whose product slug and device hash the tests compare against.
    fn identity_client() -> LicenseClient {
        LicenseClient::builder("https://api.sawabona.dev", "saw_key", "test-product").build()
    }

    // ── A valid signature is not an answer to "is this MY entitlement" ──────
    //
    // The engine signs who the entitlement is for. Only `device_hash` was
    // compared, and only when present, so an envelope signed without one was
    // usable on every machine at once and one issued for another product or an
    // earlier exchange was accepted here.

    #[test]
    fn our_own_entitlement_is_accepted() {
        let c = identity_client();
        let claims = claims_for(&c.product_slug, Some(&c.device_hash), Some("ch-unit-1"));
        assert!(c
            .assert_entitlement_is_ours(&claims, Some("ch-unit-1"))
            .is_ok());
    }

    #[test]
    fn another_products_entitlement_is_refused() {
        let c = identity_client();
        let claims = claims_for("someone-else", Some(&c.device_hash), Some("ch-unit-1"));
        let err = c
            .assert_entitlement_is_ours(&claims, Some("ch-unit-1"))
            .unwrap_err();
        assert!(format!("{err}").contains("another product"), "{err}");
    }

    #[test]
    fn another_machines_entitlement_is_refused() {
        let c = identity_client();
        let claims = claims_for(
            &c.product_slug,
            Some("somebody-elses-machine"),
            Some("ch-unit-1"),
        );
        let err = c
            .assert_entitlement_is_ours(&claims, Some("ch-unit-1"))
            .unwrap_err();
        assert!(format!("{err}").contains("different device"), "{err}");
    }

    #[test]
    fn an_entitlement_bound_to_no_machine_is_refused() {
        let c = identity_client();
        let claims = claims_for(&c.product_slug, None, Some("ch-unit-1"));
        let err = c
            .assert_entitlement_is_ours(&claims, Some("ch-unit-1"))
            .unwrap_err();
        assert!(format!("{err}").contains("not bound to a device"), "{err}");
    }

    #[test]
    fn an_entitlement_from_an_earlier_exchange_is_refused() {
        let c = identity_client();
        let claims = claims_for(&c.product_slug, Some(&c.device_hash), Some("ch-000-old"));
        let err = c
            .assert_entitlement_is_ours(&claims, Some("ch-unit-1"))
            .unwrap_err();
        assert!(format!("{err}").contains("different challenge"), "{err}");
    }

    #[test]
    fn an_entitlement_bound_to_no_challenge_is_refused_online() {
        let c = identity_client();
        let claims = claims_for(&c.product_slug, Some(&c.device_hash), None);
        let err = c
            .assert_entitlement_is_ours(&claims, Some("ch-unit-1"))
            .unwrap_err();
        assert!(
            format!("{err}").contains("not bound to a challenge"),
            "{err}"
        );
    }

    #[test]
    fn another_keys_entitlement_is_refused() {
        let c = identity_client();
        let mut claims = claims_for(&c.product_slug, Some(&c.device_hash), Some("ch-unit-1"));
        claims.license_key_digest = Some(crate::entitlement::license_key_digest("saw_other"));
        let err = c
            .assert_entitlement_is_ours(&claims, Some("ch-unit-1"))
            .unwrap_err();
        assert!(format!("{err}").contains("another licence key"), "{err}");
    }

    #[test]
    fn an_envelope_from_an_engine_older_than_the_digest_is_accepted() {
        let c = identity_client();
        let mut claims = claims_for(&c.product_slug, Some(&c.device_hash), Some("ch-unit-1"));
        claims.license_key_digest = None;
        assert!(c
            .assert_entitlement_is_ours(&claims, Some("ch-unit-1"))
            .is_ok());
    }

    #[test]
    fn an_entitlement_with_no_identity_is_refused() {
        let c = identity_client();
        let mut claims = claims_for(&c.product_slug, Some(&c.device_hash), Some("ch-unit-1"));
        claims.license_id = String::new();
        let err = c
            .assert_entitlement_is_ours(&claims, Some("ch-unit-1"))
            .unwrap_err();
        assert!(
            format!("{err}").contains("identity cannot be checked"),
            "{err}"
        );
    }

    fn challenge_body() -> Value {
        json!({
            "challenge_id": "ch-unit-1",
            "seed": 42,
            "ops": [{"op_type": "translate", "params": {"x": 10}}],
            "expires_at": "2099-01-01T00:00:00Z"
        })
    }

    fn jwt(features: &[&str]) -> String {
        let header = general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload =
            general_purpose::URL_SAFE_NO_PAD.encode(json!({ "features": features }).to_string());
        format!("{header}.{payload}.sig")
    }

    fn validation_body() -> Value {
        json!({
            "token": jwt(&["pro", "export"]),
            "features": ["ignored"],
            "expires_at": "2099-01-01T00:00:00Z",
            "device_count": 1,
            "device_limit": 5
        })
    }

    async fn count_path(server: &MockServer, p: &str) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == p)
            .count()
    }

    /// After a SUCCESSFUL validation, a REVOCATION (authoritative 401 at the
    /// validate stage) must return immediately — no retries despite
    /// `retry_attempts(3)` — and clear the retained token + features.
    #[tokio::test]
    async fn revocation_returns_immediately_and_clears_state() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/api/v1/geometric-proof/challenge"))
            .respond_with(ResponseTemplate::new(200).set_body_json(challenge_body()))
            .mount(&server)
            .await;

        // Lower-priority fallback: once the success mock is exhausted, every
        // subsequent validate is revoked (401).
        Mock::given(method("POST"))
            .and(path("/api/v1/licenses/validate"))
            .respond_with(ResponseTemplate::new(401).set_body_string("license revoked"))
            .mount(&server)
            .await;

        // Highest priority, single-shot: the first validate succeeds.
        Mock::given(method("POST"))
            .and(path("/api/v1/licenses/validate"))
            .respond_with(ResponseTemplate::new(200).set_body_json(validation_body()))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;

        let mut client = LicenseClient::builder(server.uri(), "k", "p")
            .allow_insecure_http(true)
            .allow_unsigned_fallback(true)
            .retry_attempts(3)
            .build();

        // 1) Success retains token + features.
        let ok = client.validate().await.unwrap();
        assert!(ok.is_valid());
        assert_eq!(client.features(), &["pro", "export"]);
        assert!(client.token.is_some(), "token retained after success");
        let after_success = count_path(&server, "/api/v1/licenses/validate").await;
        assert_eq!(after_success, 1);

        // 2) Revocation: authoritative denial returns immediately.
        let err = client.validate().await.unwrap_err();
        assert!(
            matches!(err, SawabonaError::LicenseInvalid { .. }),
            "got {err:?}"
        );

        // Exactly ONE extra validate request — no retry storm (retry_attempts=3).
        let after_revoke = count_path(&server, "/api/v1/licenses/validate").await;
        assert_eq!(
            after_revoke - after_success,
            1,
            "authoritative denial must NOT retry"
        );

        // Retained token + features are CLEARED after the denial.
        assert!(
            client.features().is_empty(),
            "features must be cleared after revocation"
        );
        assert!(
            client.token.is_none(),
            "token must be cleared after revocation"
        );
    }

    /// A challenge-stage 400/401/403/404 is authoritative: no retry, no
    /// retained state, classified as LicenseInvalid.
    async fn assert_challenge_status_is_authoritative(status: u16) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/geometric-proof/challenge"))
            .respond_with(ResponseTemplate::new(status).set_body_string("denied"))
            .mount(&server)
            .await;

        let mut client = LicenseClient::builder(server.uri(), "k", "p")
            .allow_insecure_http(true)
            .allow_unsigned_fallback(true)
            .retry_attempts(3)
            .build();

        let err = client.validate().await.unwrap_err();
        assert!(
            matches!(err, SawabonaError::LicenseInvalid { .. }),
            "challenge status {status} must be authoritative, got {err:?}"
        );
        // Exactly one challenge request despite retry_attempts=3.
        assert_eq!(
            count_path(&server, "/api/v1/geometric-proof/challenge").await,
            1,
            "challenge status {status} must NOT retry"
        );
        // No entitlement was ever granted.
        assert!(client.features().is_empty());
        assert!(client.token.is_none());
    }

    #[tokio::test]
    async fn challenge_stage_authoritative_statuses() {
        for status in [400u16, 401, 403, 404] {
            assert_challenge_status_is_authoritative(status).await;
        }
    }

    /// A retryable status at the challenge stage (e.g. 500) is NOT authoritative:
    /// it retries and ends in RetryExhausted.
    #[tokio::test]
    async fn challenge_stage_500_is_retryable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/geometric-proof/challenge"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let mut client = LicenseClient::builder(server.uri(), "k", "p")
            .allow_insecure_http(true)
            .allow_unsigned_fallback(true)
            .retry_attempts(2)
            .build();

        let err = client.validate().await.unwrap_err();
        assert!(
            matches!(err, SawabonaError::RetryExhausted { .. }),
            "got {err:?}"
        );
        // Retried: 2 challenge requests.
        assert_eq!(
            count_path(&server, "/api/v1/geometric-proof/challenge").await,
            2
        );
    }
}

#[cfg(test)]
mod truncation_tests {
    //! Truncating the server's own error message must not be what crashes the
    //! client.
    //!
    //! `truncate_body` sliced at byte 500 exactly. Slicing a `str` inside a
    //! multi-byte character panics, so any message over 500 bytes whose 500th
    //! byte fell mid-character brought the process down — while it was busy
    //! building the error that describes a failure. A message quoting a
    //! product or place name with an accent, or a typographic dash, does that
    //! routinely.
    use super::*;

    const SUFFIX: &str = "...[truncated]";

    #[test]
    fn a_body_within_the_cap_is_returned_whole() {
        let body = "héllo, wörld";
        assert_eq!(truncate_body(body), body);
    }

    #[test]
    fn a_two_byte_character_spanning_the_cap_does_not_panic() {
        // 499 ASCII bytes + 'é' (2 bytes) = 501: byte 500 is é's second byte.
        let body = format!("{}é", "a".repeat(MAX_ERROR_BODY_LEN - 1));
        assert!(!body.is_char_boundary(MAX_ERROR_BODY_LEN));

        let out = truncate_body(&body);
        assert!(out.ends_with(SUFFIX));
        // The character was dropped whole; nothing half of it survives.
        assert_eq!(
            out,
            format!("{}{}", "a".repeat(MAX_ERROR_BODY_LEN - 1), SUFFIX)
        );
    }

    #[test]
    fn a_four_byte_character_spanning_the_cap_does_not_panic() {
        // 497 ASCII + a 4-byte emoji = 501: boundaries at 497 and 501 only.
        let body = format!("{}\u{1F512}", "a".repeat(MAX_ERROR_BODY_LEN - 3));
        assert!(!body.is_char_boundary(MAX_ERROR_BODY_LEN));

        let out = truncate_body(&body);
        assert_eq!(
            out,
            format!("{}{}", "a".repeat(MAX_ERROR_BODY_LEN - 3), SUFFIX)
        );
    }

    #[test]
    fn the_byte_cap_is_preserved() {
        // Whatever it drops, it never returns MORE than the cap plus the marker.
        for filler in ["a", "é", "€", "\u{1F512}"] {
            // Enough repeats that even a one-byte character clears the cap.
            let body = filler.repeat(MAX_ERROR_BODY_LEN + 8);
            assert!(body.len() > MAX_ERROR_BODY_LEN);
            let out = truncate_body(&body);
            assert!(
                out.len() <= MAX_ERROR_BODY_LEN + SUFFIX.len(),
                "{filler:?} produced {} bytes",
                out.len()
            );
        }
    }

    #[test]
    fn no_offset_in_any_encoding_panics() {
        // Every length around the cap, in every UTF-8 width: the point is that
        // none of these is a special case any more.
        for filler in ["a", "é", "€", "\u{1F512}"] {
            for extra in 0..8 {
                let body = filler.repeat(MAX_ERROR_BODY_LEN + extra);
                let out = truncate_body(&body);
                assert!(out.is_char_boundary(0));
                assert!(std::str::from_utf8(out.as_bytes()).is_ok());
            }
        }
    }
}

#[cfg(test)]
mod truncation_transport_tests {
    //! The same bug, reached the way a customer reaches it: through a real
    //! response. Each of these bodies is over the cap and accented, so the
    //! 500th byte lands mid-character — the exact shape that used to abort the
    //! process while it was building the error to report.
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A long message with accented names and a dash. Each repeat is 77 bytes,
    /// so bytes 499, 500 and 501 are the em dash of the seventh repeat: the cap
    /// (byte 500) falls inside that character.
    fn long_accented_body() -> String {
        "Licence refused at the Zürich café — check the identifier and try again. ".repeat(20)
    }

    fn client_for(server: &MockServer) -> LicenseClient {
        LicenseClient::builder(server.uri(), "saw_key", "test-product")
            .allow_insecure_http(true)
            .allow_unsigned_fallback(true)
            .retry_attempts(1)
            .timeout_seconds(5)
            .build()
    }

    #[tokio::test]
    async fn a_long_accented_challenge_failure_is_an_error_not_a_panic() {
        let server = MockServer::start().await;
        let body = long_accented_body();
        assert!(body.len() > MAX_ERROR_BODY_LEN);
        Mock::given(method("POST"))
            .and(path("/api/v1/geometric-proof/challenge"))
            .respond_with(ResponseTemplate::new(500).set_body_string(body))
            .mount(&server)
            .await;

        let mut client = client_for(&server);
        let err = client.validate().await.unwrap_err();
        // A 500 is retryable, so it surfaces wrapped once the attempts are
        // spent. What this asserts is that a structured error comes back at
        // all: the body is over the cap and accented, which is what used to
        // abort the process instead.
        let text = format!("{err}");
        assert!(text.contains("challenge"), "{text}");
    }

    #[tokio::test]
    async fn a_long_accented_denial_is_an_error_not_a_panic() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/geometric-proof/challenge"))
            .respond_with(ResponseTemplate::new(403).set_body_string(long_accented_body()))
            .mount(&server)
            .await;

        let mut client = client_for(&server);
        let err = client.validate().await.unwrap_err();
        assert!(
            matches!(err, SawabonaError::LicenseInvalid { .. }),
            "expected an authoritative denial, got {err:?}"
        );
    }

    #[tokio::test]
    async fn a_long_accented_usage_failure_is_an_error_not_a_panic() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/licenses/usage"))
            .respond_with(ResponseTemplate::new(500).set_body_string(long_accented_body()))
            .mount(&server)
            .await;

        let mut client = client_for(&server);
        // As if validated: usage is refused locally without a token.
        client.token = Some("validated-token".to_string());
        let err = client
            .track(&UsageEvent::new("api_call", 1))
            .await
            .unwrap_err();
        match err {
            SawabonaError::ServerError { status, body } => {
                assert_eq!(status, 500);
                assert!(body.ends_with("...[truncated]"), "{body}");
            }
            other => panic!("expected a server error, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod trust_anchor_tests {
    //! The hosted engine's key is embedded and trusted for its hosts only; a
    //! pin is merged with it; and with no anchor at all the client is refused
    //! unless the development opt-in says otherwise.
    //!
    //! Production is read from `SAWABONA_ENVIRONMENT`, so the production half
    //! lives in `tests/licence_environment.rs`, a binary of its own.
    use super::*;

    const HOSTED_KID: &str = "ed25519-catalog-1";
    const OTHER_KID: &str = "ed25519-self-hosted-1";
    const OTHER_KEY: &str = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";

    fn refusal(builder: LicenseClientBuilder) -> String {
        match builder.try_build() {
            Ok(_) => panic!("the client was built"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn the_embedded_anchor_is_the_canonical_one() {
        assert_eq!(crate::HOSTED_HOSTS, &["api.sawabona.dev"]);
        assert_eq!(HOSTED_TRUST_ANCHORS.len(), 1);
        assert_eq!(HOSTED_TRUST_ANCHORS[0].kid, HOSTED_KID);
        assert_eq!(HOSTED_TRUST_ANCHORS[0].algorithm, "Ed25519");
        assert_eq!(
            HOSTED_TRUST_ANCHORS[0].public_key_b64,
            "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo="
        );
    }

    #[test]
    fn the_hosted_engine_needs_no_pin() {
        for url in [
            "https://api.sawabona.dev",
            "https://API.Sawabona.DEV/",
            "https://api.sawabona.dev:443/engine",
        ] {
            let c = LicenseClient::builder(url, "k", "p")
                .try_build()
                .unwrap_or_else(|e| panic!("{url}: {e}"));
            assert!(c.trusted_keys.contains(HOSTED_KID), "{url}");
        }
    }

    #[test]
    fn the_hosted_anchor_is_not_trusted_for_another_host() {
        for url in [
            "https://license.example.com",
            "https://api.sawabona.dev.evil.example",
            "https://sawabona.dev",
            "https://eu.api.sawabona.dev",
        ] {
            let c = LicenseClient::builder(url, "k", "p")
                .trusted_key(OTHER_KID, OTHER_KEY)
                .try_build()
                .unwrap_or_else(|e| panic!("{url}: {e}"));
            assert!(!c.trusted_keys.contains(HOSTED_KID), "{url}");
            assert!(c.trusted_keys.contains(OTHER_KID), "{url}");
        }
    }

    #[test]
    fn a_pin_is_merged_with_the_hosted_anchor() {
        let c = LicenseClient::builder("https://api.sawabona.dev", "k", "p")
            .trusted_key(OTHER_KID, OTHER_KEY)
            .build();
        assert!(c.trusted_keys.contains(HOSTED_KID));
        assert!(c.trusted_keys.contains(OTHER_KID));
    }

    #[test]
    fn no_anchor_and_no_opt_in_is_refused_with_the_fix() {
        let e = refusal(LicenseClient::builder(
            "https://license.example.com",
            "k",
            "p",
        ));
        assert!(e.contains("no trust anchor"), "{e}");
        assert!(e.contains("trusted_key("), "{e}");
        assert!(e.contains("allow_unsigned_fallback(true)"), "{e}");
    }

    #[test]
    #[should_panic(expected = "no trust anchor")]
    fn build_panics_where_try_build_refuses_a_client_with_no_anchor() {
        let _ = LicenseClient::builder("https://license.example.com", "k", "p").build();
    }

    #[test]
    fn the_development_opt_in_builds_a_client_with_no_anchor() {
        let c = LicenseClient::builder("https://license.example.com", "k", "p")
            .allow_unsigned_fallback(true)
            .try_build()
            .expect("the opt-in outside production");
        assert!(c.trusted_keys.is_empty());
    }

    fn unsigned_answer() -> ServerValidationResponse {
        serde_json::from_value(json!({
            "token": "a.e30.c",
            "features": ["pro"],
            "expires_at": "2099-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    #[test]
    fn an_unsigned_answer_from_the_hosted_engine_is_refused() {
        let c = LicenseClient::builder("https://api.sawabona.dev", "k", "p").build();
        let e = c
            .verify_signed_entitlement(&unsigned_answer(), Some("ch"))
            .unwrap_err();
        assert!(matches!(e, SawabonaError::LicenseInvalid { .. }), "{e:?}");
        assert!(e.to_string().contains("no signed entitlement"), "{e}");
    }

    #[test]
    fn an_unsigned_answer_is_accepted_with_the_development_opt_in() {
        let c = LicenseClient::builder("https://api.sawabona.dev", "k", "p")
            .allow_unsigned_fallback(true)
            .build();
        assert!(c
            .verify_signed_entitlement(&unsigned_answer(), Some("ch"))
            .unwrap()
            .is_none());
    }

    #[test]
    fn no_anchor_without_the_opt_in_refuses_even_past_the_builder() {
        let mut c = LicenseClient::builder("https://license.example.com", "k", "p")
            .allow_unsigned_fallback(true)
            .build();
        c.allow_unsigned_fallback = false;
        assert!(c
            .verify_signed_entitlement(&unsigned_answer(), Some("ch"))
            .is_err());
    }
}
