//! # Sawabona SDK
//!
//! Rust client for the Sawabona licensing engine: licence validation over
//! HTTPS, signed entitlements, usage and offline tokens.
//!
//! It talks to the engine's REST API with `reqwest` and computes the
//! geometric proof with `sawabona-proof`, the kernel the engine itself uses.
//! It depends on nothing else of the engine.
//!
//! ## Quick start
//!
#![cfg_attr(feature = "online", doc = "```rust,no_run")]
#![cfg_attr(not(feature = "online"), doc = "```rust,ignore")]
//! use sawabona_sdk::{LicenseClient, SawabonaError};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), SawabonaError> {
//!     let mut client = LicenseClient::builder(
//!         // The hosted engine: its signing key is embedded, nothing to pin.
//!         "https://api.sawabona.dev",
//!         "saw_live_abc123",
//!         "my-product",
//!     )
//!     .build();
//!
//!     let result = client.validate().await?;
//!     println!("valid={}, features={:?}", result.is_valid(), result.features);
//!     Ok(())
//! }
//! ```

//!
//! ## Offline
//!
//! [`verify_offline_token`] reads the offline licence token the engine issues
//! for a machine with no network. With `default-features = false` the crate
//! builds it and the entitlement verifier without the HTTP client.

// Public as a module, not re-exported at the root: `billing::BillingClient`
// holds an engine API key, and its path should say it is not the licence client.
#[cfg(feature = "online")]
pub mod billing;
#[cfg(feature = "online")]
mod client;
#[cfg(feature = "online")]
mod crypto;
mod entitlement;
mod error;
mod offline;
mod types;

#[cfg(feature = "online")]
pub use client::{check_server_url, LicenseClient, LicenseClientBuilder, UsageEvent};
pub use entitlement::{
    is_hosted_host, license_key_digest, verify_entitlement, EntitlementClaims, HostedTrustAnchor,
    SignedEntitlement, TrustedKeys, HOSTED_HOSTS, HOSTED_TRUST_ANCHORS, LICENSE_KEY_BINDING_DOMAIN,
};
pub use error::SawabonaError;
pub use offline::{
    verify_offline_token, OfflineLicence, OfflineRefusal, OfflineTokenRefused,
    OFFLINE_CLOCK_SKEW_SECS, OFFLINE_TOKEN_MAX_BYTES, OFFLINE_TOKEN_SCHEMA_VERSION,
    OFFLINE_TOKEN_TYPE,
};
pub use types::{UsageTrackingResult, ValidationResult};
