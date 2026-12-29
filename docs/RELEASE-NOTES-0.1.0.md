# sawabona-sdk 0.1.0 (Rust)

On crates.io as [`sawabona-sdk`](https://crates.io/crates/sawabona-sdk); documentation on [docs.rs](https://docs.rs/sawabona-sdk).

```toml
[dependencies]
sawabona-sdk = "0.1"
```

Minimum Rust version: 1.89. Licence: Apache-2.0.

## What it does

The first release, on crates.io as `sawabona-sdk`.

- **Licence validation** (`LicenseClient`, `LicenseClient::builder`): the
  geometric-proof challenge, computed by the shared `sawabona-proof` kernel,
  then `validate()`, retried on transient failures. `build()` panics on a
  configuration it must refuse; `try_build()` returns it as
  `SawabonaError::Config`. Redirects are never followed.
- **Strict by default.** Every answer must carry a signed entitlement that
  verifies (Ed25519) and names this product, machine, challenge and licence
  key. For `api.sawabona.dev` the client trusts the embedded
  `HOSTED_TRUST_ANCHORS` (kid `ed25519-catalog-1`), merged with any
  `trusted_key` pin; any other host needs its key pinned, or the client is
  refused at build time.
- **Development opt-ins** `allow_unsigned_fallback` and `allow_insecure_http`,
  and plain `http://` to `billing::BillingClient`, are refused when
  `SAWABONA_ENVIRONMENT` is `production`, `prod` or `staging` (trimmed, any
  case; empty is unset). No other variable is read.
- **Stateless.** No local cache and no offline usage buffer: a failed
  `validate()` drops the features and the usage token, and usage calls return
  `NotValidated` until a validation succeeds.
- **Usage** with `track_usage` (a new idempotency key per call) and `track`
  (a `UsageEvent` that keeps its key across retries).
- **Offline licence tokens** (`verify_offline_token`), with no network:
  eight checks in a fixed order, each refusal a stable code. `OfflineLicence`
  carries `scope`, `metadata`, `quantity` and `max_activations` (`Option<i32>`,
  the licence's "Max activations"). Builds without the HTTP client with
  `default-features = false`.
- **Standalone verification**: `verify_entitlement`, `TrustedKeys`,
  `license_key_digest`, `HOSTED_HOSTS`, `HostedTrustAnchor`, `is_hosted_host`.
- **Billing management, server-side only** (`billing::BillingClient`):
  `payment_capabilities`, `subscription`, `cancel_subscription` (at period
  end), `resume_subscription`, `change_plan` and `billing_portal_url` (`None`
  when there is nothing to manage). It authenticates with an engine API key,
  so it must never ship in an application or a browser; it lives in its own
  module and is not re-exported at the crate root. `provider` is required on
  every call. A refusal is `SawabonaError::BillingRefused { status, reason,
  message }`, read from the engine's error envelope.
