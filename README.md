# sawabona-sdk (Rust)

Rust client for the [Sawabona](https://sawabona.dev) licensing engine:
validate a licence over HTTPS, verify the signed entitlement, track usage, and
read the offline licence token a machine with no network holds.

It talks to the engine's REST API with `reqwest` (rustls), and computes the
geometric proof with `sawabona-proof`, the kernel the engine itself uses. It
depends on nothing else of the engine.

## Installation

Not on crates.io yet. Depend on a checkout, cloned beside the engine:
`Cargo.toml` takes the proof kernel from `../sawabona/sawabona-proof`, and
cargo stops if that path is missing.

```sh
git clone https://github.com/kionowo/sawabona.git
git clone https://github.com/kionowo/sawabona-sdk-rust.git
```

```toml
[dependencies]
sawabona-sdk = { path = "../sawabona-sdk-rust" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

For a product that only reads offline tokens, build without the HTTP client:

```toml
sawabona-sdk = { path = "../sawabona-sdk-rust", default-features = false }
```

**Minimum Rust version:** 1.88.

**To work on the SDK itself:** `cd sawabona-sdk-rust && cargo test`.

**Licence:** Apache-2.0. The SDK ships inside your product, and the licence
grants you the rights to do that.

## Quick start

```rust,no_run
use sawabona_sdk::{LicenseClient, SawabonaError};

#[tokio::main]
async fn main() -> Result<(), SawabonaError> {
    let mut client = LicenseClient::builder(
        "https://api.sawabona.dev",
        "saw_default-tenant_myapp_live_a1b2c3d4e5f6a7b8c9d0_f0e1",
        "my-product",
    )
    .build();

    let result = client.validate().await?;
    println!("valid={}, features={:?}", result.is_valid(), result.features);

    if client.has_feature("pro") {
        println!("Pro features enabled");
    }

    Ok(())
}
```

The licence key and the product slug are yours. With the hosted engine
(`https://api.sawabona.dev`) there is nothing else to configure: its signing
key is built into the SDK. A self-hosted engine needs its key pinned; see
[Trust and production](#trust-and-production).

## API

### `LicenseClientBuilder`

```rust,ignore
let client = LicenseClient::builder(server_url, license_key, product_slug)
    .timeout_seconds(15)                    // default: 10
    .retry_attempts(5)                      // default: 3
    // A self-hosted engine's Ed25519 public key. Not needed for the hosted
    // engine, whose key is built in (see "Trust and production" below).
    .trusted_key("ed25519-catalog-1", pubkey_b64)
    .build();
```

`build()` panics on a configuration it must refuse: a server URL that is not
`https://` (or carries user information), a pinned key that is not a base64
32-byte Ed25519 key, a client with no trust anchor, or a development opt-in in
production. `try_build()` returns the same refusal as `SawabonaError::Config`
instead. Redirects are never followed.

### `LicenseClient`

| Method | Description |
|---|---|
| `validate().await` | Validate the licence with automatic retry (takes `&mut self`). Returns `ValidationResult`. On any error, drops the features and the usage token until the next success (see below). |
| `has_feature(name)` | Check if the licence's plan grants a feature flag (`export`, `sso`, ...). The plan's tier is not a feature: read `ValidationResult::tier`. |
| `features()` | Return slice of enabled features. |
| `track_usage(event_type, quantity, metadata).await` | Track a usage event, as a new event with a fresh idempotency key. Returns `UsageTrackingResult`. `metadata` is accepted and not sent. |
| `track(&event).await` | Send a `UsageEvent` with the idempotency key it keeps. Use it to retry. |

### `ValidationResult`

| Field | Type | Description |
|---|---|---|
| `status` | `String` | `"success"` on a valid licence |
| `token` | `String` | The engine's JWT, sent as the bearer of usage calls |
| `features` | `Vec<String>` | Enabled feature flags |
| `plan` | `Option<String>` | The plan's slug |
| `tier` | `Option<String>` | The plan's commercial level (`tier0` to `tier3`). Several products' plans can share one tier, so read `plan` to know which plan it is |
| `plan_name` | `Option<String>` | The plan's display name |
| `source` | `String` | `"online"` |
| `device_count` | `Option<u32>` | Current device count |
| `device_limit` | `Option<u32>` | Maximum devices allowed |

#### Where `features` and `plan` come from

From the **verified signed entitlement** (below). Only with the development
opt-in `allow_unsigned_fallback` can an answer without one be accepted, and
then they come from the payload of the `token` JWT, never from the unsigned
response body. The JWT is **HS256 (symmetric)**: only the engine holds the
secret, so this SDK cannot verify it, and that path is TLS trust only.

### Trust and production

`/validate` returns a **signed entitlement**: an Ed25519 envelope this SDK
verifies against a public key **built into your binary**. That is the only
check that holds on a machine whose user wants the licence to say more than
it does: they can install a CA and answer any https request, so a key fetched
at run time anchors nothing, and neither does TLS.

- **Hosted engine: nothing to pin.** For `api.sawabona.dev` the SDK trusts the
  hosted engine's key, embedded as `HOSTED_TRUST_ANCHORS` (exported, with
  `HOSTED_HOSTS`). It is added for that host only (exact, case-insensitive),
  and merged with anything you pin.
- **Self-hosted engine: pin its key.** `GET https://<engine>/api/v1/catalog/public-key`
  answers `{ "public_key_b64": "...", "kid": "..." }`. Embed that
  `{kid → public_key_b64}` as a build-time constant and pass it to
  `.trusted_key(kid, public_key_b64)`; pin the next key beside the current one
  before a rotation. Never fetch it at run time.

  ```rust,ignore
  let client = LicenseClient::builder("https://licence.example.com", license_key, product_slug)
      .trusted_key("ed25519-catalog-1", PUBKEY_B64)
      .build();
  ```
- **Strict by default, everywhere.** A bad signature, an unknown `kid`, an
  expired entitlement, a device mismatch, **or an answer that carries no
  signed entitlement at all** is a `LicenseInvalid`. A client with no trust
  anchor (not the hosted engine, nothing pinned) is refused at build time,
  with a message that says how to fix it.
- **Development opt-ins, refused in production.**
  `.allow_unsigned_fallback(true)` accepts an answer with no signed
  entitlement and a client with no anchor; `.allow_insecure_http(true)` accepts
  `http://` to a loopback address, for a local engine. Both are refused at
  build time when the deployment is production, and so is plain `http://` to
  `billing::BillingClient`.
- **One variable.** Production means `SAWABONA_ENVIRONMENT`, trimmed and
  lower-cased, is `production`, `prod` or `staging` (empty counts as unset).
  Nothing else is read: `ENVIRONMENT` and `NODE_ENV` mean nothing to this SDK.
- **Whose entitlement.** A valid signature is not enough: the envelope must
  name this product, this machine, this challenge and **this licence key**. The
  engine signs `license_key_digest` (SHA-256 over
  `sawabona-entitlement-key-binding:v1:` plus the key); an envelope issued for
  another key is refused even when everything else matches. An envelope from an
  engine too old to sign the digest is accepted.

`verify_entitlement`, `TrustedKeys` and `license_key_digest` are public too, to
verify an envelope without a client.

This SDK is a pure, stateless HTTP client: it has **no local cache** and
**no offline usage buffer**. Usage calls return transport and server
errors to the caller rather than buffering; retrying is the caller's
decision.

### Verifying an offline token (no network)

A machine with no network gets its licence as a file: the offline token the
engine issues to `POST /api/v1/licenses/{id}/offline-token` (the vendor's
operator) or `POST /api/v1/licenses/self/offline-token` (the holder, where
the plan allows). `verify_offline_token` reads it with nothing but the bytes,
the pinned keys and the clock, and builds without the HTTP client
(`default-features = false`).

```rust,ignore
use sawabona_sdk::{verify_offline_token, OfflineRefusal, TrustedKeys};

// Pinned in the build: the vendor's registered key, or the engine's
// catalogue key (`GET /api/v1/catalog/public-key`). Pin the next one beside
// the current one before a rotation.
let keys = TrustedKeys::new().with_key("ed25519-catalog-1", PUBKEY_B64)?;
let bytes = std::fs::read("licence.json")?;
let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
match verify_offline_token(&bytes, &keys, "my-product", now) {
    Ok(licence) => println!("{} until {}", licence.plan_slug, licence.expires_at),
    Err(refused) if refused.reason == OfflineRefusal::Expired => { /* ask for a new file */ }
    Err(refused) => eprintln!("{refused}"),
}
```

The keys are passed in code. Never read them from a file or the environment
the holder controls, and never fetch them: a key the program obtains at run
time is no anchor on a machine its holder owns.

The checks run in this order, and the first failure is the refusal. Each
`reason` is a stable code, never reworded:

| Check | `reason` when it fails |
|---|---|
| At most 64 KiB, UTF-8 JSON with no key written twice and no lone surrogate escape, the four envelope fields with their types, canonical base64, a 64-byte signature | `offline_token_unreadable` |
| `kid` is a pinned key | `offline_token_unknown_key` |
| The signature verifies over the decoded payload | `offline_token_signature_invalid` |
| `schema_version` 1 in the envelope and the payload, `token_type` `offline_license_token_v1` | `offline_token_unsupported` |
| The payload strict JSON the same way, every field present with its type (`metadata` an object of strings, `quantity` and `max_activations` whole numbers of at least 1), `issued_at` and `expires_at` as `YYYY-MM-DDTHH:MM:SSZ` | `offline_token_unreadable` |
| `product_slug` is the product passed | `offline_token_wrong_product` |
| `now` is not more than 300 s before `issued_at` | `offline_token_not_yet_valid` |
| `now` is before `expires_at` | `offline_token_expired` |

On success, `OfflineLicence` carries `kid`, `license_id`, `license_key_hash`,
`tenant_id`, `product_slug`, `plan_slug`, `tier`, `issued_at` and
`expires_at` (unix seconds), `scope`: `None` means the whole product, a
list names what of it the licence covers, in the vendor's words, `metadata`:
facts in the vendor's words such as the application's name (empty when there
are none), `quantity`: how many units were bought, such as committers
(`None` when the licence sells none), and `max_activations`: how many machines
the licence may run on, the engine's "Max activations" (`None` when the token
states no ceiling, as tokens issued before the field do). The SDK counts
nothing against either.

The machine's clock is the only one an air-gapped site has, so a holder who
sets it back extends the token. The token itself is bound to no machine: a
product that honours `max_activations` keeps its own count.

Every Sawabona SDK checks itself against the same Known-Answer Test, which the
engine signs:
[`offline_token_kat.json`](https://docs.sawabona.dev/security/offline_token_kat.json).

### When validation fails

Every failed `validate()` drops what the last success granted:
`has_feature` answers `false` and `features()` is empty. That holds for a
refusal (`LicenseInvalid`) and for an outage, no answer after every retry
(`RetryExhausted`). There is no cache to fall back on, so the SDK does not keep
old grants through an outage: a licence revoked meanwhile would otherwise keep
working for as long as your process runs.

Usage is refused while no validation holds: `track` and `track_usage` return
`NotValidated` without sending anything. Nothing is buffered. Keep the
`UsageEvent` and send it again with `track` once `validate()` succeeds.

### Retrying usage without charging twice

A usage request can be committed by the server and still fail for you: the
answer is lost on the way back. Sending it again must not count it again.

- **`track_usage` is a new event on every call.** It generates a fresh
  idempotency key each time, so calling it again after an error can charge
  twice.
- **To retry, keep the event.** Build a `UsageEvent` once, then send that same
  value with `track` until it is answered. Every attempt carries the same
  `idempotency_key`; the engine counts the first and answers the others with
  the original result.
- **Across a restart**, store `event.idempotency_key()` with the event and
  rebuild it with `UsageEvent::with_idempotency_key`.

```rust,ignore
use sawabona_sdk::{SawabonaError, UsageEvent};

let event = UsageEvent::new("api_call", 1);
let result = loop {
    match client.track(&event).await {
        Ok(result) => break result,
        // Lost answer or a server hiccup: the same event, the same key.
        Err(SawabonaError::Http(_)) => continue,
        Err(SawabonaError::ServerError { status, .. }) if status >= 500 => continue,
        Err(other) => return Err(other),
    }
};
```

Add your own backoff and attempt limit. The SDK does not retry usage on its
own; if it ever does, it will keep the key.

### `UsageTrackingResult`

| Field | Type | Description |
|---|---|---|
| `status` | `String` | Status code |
| `message` | `String` | Status message |
| `current_usage` | `Option<u64>` | Current usage count |
| `usage_limit` | `Option<u64>` | Usage limit |

The SDKs that keep an offline cache describe it in the
[License Service Guide — Offline Mode](https://docs.sawabona.dev/guides/LICENSE-SERVICE-GUIDE/#offline-mode-client-side);
this one keeps none.

## Billing management (server-side)

**Never in the browser, never in a shipped app.** `billing::BillingClient`
authenticates with an engine **API key**, which can manage the subscription of
every customer on your account. It belongs on your own backend only — not in a
desktop or mobile build, and not in a WebAssembly module a browser loads.
Everything else in this crate runs inside your application and holds only a
licence key; this client is the exception, which is why it lives in its own
module and is not re-exported at the crate root. Your customer portal calls
your backend, and your backend calls this:

```rust,ignore
use sawabona_sdk::billing::BillingClient;

let billing = BillingClient::new("https://api.sawabona.dev", &std::env::var("SAWABONA_API_KEY")?)?;

let caps = billing.payment_capabilities("paddle", None).await?;
let sub = billing.subscription("tenant-42", "paddle").await?;
if sub.can_cancel && caps.cancels_at_period_end {
    let change = billing.cancel_subscription("tenant-42", "paddle").await?;
    // change.status == "canceling": access continues until change.current_period_end
}
match billing
    .billing_portal_url("tenant-42", "https://app.example.com/account", "paddle")
    .await?
{
    Some(url) => println!("redirect the customer to {url}"),
    None => println!("no subscription to manage at this provider"),
}
```

| Method | Engine endpoint | Returns |
|---|---|---|
| `payment_capabilities(provider, tenant: Option<&str>)` | `GET /api/v1/payment-capabilities` | `PaymentCapabilities` |
| `subscription(tenant, provider)` | `GET /api/v1/subscription` | `Subscription` |
| `cancel_subscription(tenant, provider)` | `POST /api/v1/subscription/cancel` | `RenewalChange` (`status == "canceling"`) |
| `resume_subscription(tenant, provider)` | `POST /api/v1/subscription/resume` | `RenewalChange` (`status == "active"`) |
| `change_plan(tenant, plan_slug, BillingInterval, provider)` | `POST /api/v1/subscription/plan` | `PlanChange` (`effective` is `immediately` or `at_renewal`) |
| `billing_portal_url(tenant, return_url, provider)` | `POST /api/v1/billing-portal` | `Some(url)`, or `None` |

- `provider` is required on every call and has no default: an account can sell
  through more than one provider.
- Cancelling stops renewals; the customer keeps access until the end of the
  period already paid for, and `resume_subscription` undoes it until then.
- A refusal is `SawabonaError::BillingRefused { status, reason, message }`,
  `reason` being the engine's stable code when it sent one. A call that got no
  answer is `SawabonaError::Http`, so "you cannot do that" and "try again" stay
  apart.
- Dates (`current_period_end`, `effective_at`) are RFC 3339 strings, as the
  engine sent them.
- `new` and `with_timeout` refuse an empty key, a URL carrying user
  information (`user@host`), and any URL other than `https://` except plain
  `http://` to a loopback address. Even that is refused when
  `SAWABONA_ENVIRONMENT` is `production`, `prod` or `staging`. Redirects are not followed, and the key is zeroized on drop.

## Error handling

```rust,ignore
use sawabona_sdk::SawabonaError;

match client.validate().await {
    Ok(result) => println!("Valid: {:?}", result.features),
    Err(SawabonaError::LicenseInvalid { message, reason, .. }) => {
        eprintln!("Invalid ({reason:?}): {message}");
    }
    Err(SawabonaError::RetryExhausted { attempts, reason }) => {
        eprintln!("Failed after {attempts} attempts: {reason}");
    }
    Err(e) => eprintln!("Error: {e}"),
}
```

### Error variants

| Variant | Description |
|---|---|
| `LicenseInvalid { message, status, detail, reason }` | The engine refused the licence (invalid, expired, revoked, activation limit), or a signed entitlement did not verify. `reason` is the engine's stable code and `detail` its sentence, each `None` when the engine did not send it |
| `ServerError { status, body }` | Unexpected HTTP status from the engine (body truncated to 500 bytes) |
| `Http` | Network or transport error (`online` feature only) |
| `Challenge` | Challenge-response protocol error |
| `Crypto` | Cryptographic operation failure |
| `Config` | A configuration the client refuses (`try_build`): no request was made |
| `RetryExhausted { attempts, reason }` | No attempt got an answer. Features and the usage token are dropped until the next success |
| `NotValidated` | A usage call while no validation holds (none yet, or the last one failed). Nothing was sent |
| `BillingRefused { status, reason, message }` | The engine refused a `billing::BillingClient` call. `reason` is its stable code, `None` when it sent none |

## Features

| Cargo feature | Description |
|---|---|
| `online` (default) | The HTTP clients: `LicenseClient` (validation, usage) and the server-side `billing::BillingClient`. Off, the crate is `verify_offline_token` and `verify_entitlement` alone, with no network dependency |

## Environment variables

| Variable | Effect |
|---|---|
| `SAWABONA_ENVIRONMENT` | `production`, `prod` or `staging` (trimmed, any case) refuses `allow_unsigned_fallback`, `allow_insecure_http`, and plain `http://` to `billing::BillingClient`. The only variable read |

## Security

- Entitlements are verified with **Ed25519** against a key built into the binary, and an unsigned answer is refused (see "Trust and production")
- License keys are zeroized from memory on client drop (via the `zeroize` crate)
- Server error bodies are truncated to prevent information leakage
- TLS certificate validation enabled by default (`rustls-tls` backend)
- Usage tracking is **keyless**: it POSTs to `/api/v1/licenses/usage` authenticated by the validate-issued Bearer JWT; the plaintext license key never appears in the URL

## License

Apache-2.0. The `LICENSE` and `NOTICE` files are included in the crate's
package (`cargo package`).
