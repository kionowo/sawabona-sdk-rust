//! Billing management for an ISV's own backend. **Server-side only.**
//!
//! Everything else in this crate is a licence client: it ships inside the
//! ISV's application, on machines the ISV does not control, and holds nothing
//! more than a licence key. This module is the opposite. It drives a
//! customer's subscription — show it, change the plan, cancel at period end,
//! resume, open the payment provider's portal — with an **engine API key**,
//! and an API key can act on every customer of the account. It must stay on
//! the ISV's server: never in a desktop build, a mobile app, or a WebAssembly
//! module a browser loads. The customer's portal calls the ISV's backend; the
//! backend calls this.
//!
//! `provider` is required on every call and has no default. An account can
//! sell through more than one payment provider, and a default would quietly
//! act on the wrong subscription the day a second one is added.
//!
//! Dates are returned as the engine sent them (RFC 3339 strings): the crate
//! takes no date-time dependency, and the caller's own is the right one.
//!
//! ```rust,no_run
//! use sawabona_sdk::billing::BillingClient;
//!
//! # async fn run() -> Result<(), sawabona_sdk::SawabonaError> {
//! let billing = BillingClient::new("https://api.sawabona.dev", &std::env::var("SAWABONA_API_KEY").unwrap())?;
//! let sub = billing.subscription("tenant-42", "paddle").await?;
//! if sub.can_cancel {
//!     let change = billing.cancel_subscription("tenant-42", "paddle").await?;
//!     // change.status == "canceling": access continues until change.current_period_end
//! }
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::time::Duration;

use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client as HttpClient, Response, Url};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroize;

use crate::client::{check_server_url, is_loopback_host, is_production_env};
use crate::error::{EngineRefusal, SawabonaError};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

// -----------------------------------------------------------------------
// Response models
//
// Unknown fields are ignored: the engine adds fields, and an older SDK must
// keep reading the ones it knows.
// -----------------------------------------------------------------------

/// What a payment provider can do, so a portal offers only what works.
///
/// A button the provider cannot honour is a support ticket: read
/// `cancels_at_period_end` before showing "Cancel", and `billing_portal`
/// before showing "Manage payment method".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentCapabilities {
    pub hosted_checkout: bool,
    pub one_off_checkout: bool,
    pub billing_portal: bool,
    pub states_period_end: bool,
    pub mobile_money: bool,
    pub owns_prices: bool,
    pub emails_receipt: bool,
    /// What a price id looks like at this provider, for a settings form.
    pub price_id_example: String,
    pub changes_plan_in_place: bool,
    pub meters_usage: bool,
    pub bills_plan_change_now: bool,
    pub cancels_at_period_end: bool,
    pub resumes_cancellation: bool,
}

/// A tenant's subscription at one provider, and what may be done to it.
///
/// `status` is one of `active`, `trialing`, `past_due`, `paused`,
/// `incomplete`, `unpaid`, `canceling` or `canceled`. It is a `String` so a
/// status the engine adds later reaches the caller instead of failing the
/// call. `canceling` means set to stop renewing and still paid for: access
/// continues until `current_period_end`.
///
/// The `can_*` flags are the engine's answer for THIS subscription at THIS
/// provider; a portal shows a button when its flag is true, rather than
/// deriving it from `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscription {
    pub provider: String,
    pub plan_slug: Option<String>,
    pub plan_name: Option<String>,
    pub status: String,
    pub renews: bool,
    /// RFC 3339, or `None` when the provider states no period end.
    pub current_period_end: Option<String>,
    pub can_cancel: bool,
    pub can_resume: bool,
    pub can_change_plan: bool,
    /// Whether a plan change is charged now (prorated) rather than at renewal.
    pub plan_change_billed_now: bool,
    pub billing_portal: bool,
}

/// The subscription after a cancel or a resume.
///
/// A cancel answers `status: "canceling"` and `renews: false`: renewals
/// stop, and access is kept until `current_period_end`. A resume answers
/// `status: "active"` and `renews: true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalChange {
    pub status: String,
    pub renews: bool,
    pub current_period_end: Option<String>,
}

/// The outcome of a plan change.
///
/// `effective` is `"immediately"` or `"at_renewal"`, and `effective_at` is
/// when, in RFC 3339. A portal says which: a customer who downgraded and still
/// sees the old plan needs to be told it changes at renewal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanChange {
    pub from_plan: Option<String>,
    pub to_plan: String,
    pub effective: String,
    pub effective_at: Option<String>,
}

/// How often the new plan is billed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BillingInterval {
    Monthly,
    Annual,
}

#[derive(Deserialize)]
struct PortalResponse {
    portal_url: String,
}

// -----------------------------------------------------------------------
// Client
// -----------------------------------------------------------------------

/// Server-side client for the engine's billing endpoints.
///
/// `api_key` is an engine API key. It can manage the subscription of every
/// tenant on the account, so it belongs on the ISV's server only — never in
/// an application shipped to end users.
///
/// Every method returns [`SawabonaError::BillingRefused`] when the engine
/// answers no, and [`SawabonaError::Http`] when no answer arrived or the answer
/// could not be read. [`billing_portal_url`](Self::billing_portal_url) returns
/// `None` when there is no subscription to manage. Redirects are not followed:
/// a response must not choose where the API key goes next.
pub struct BillingClient {
    base_url: String,
    /// Sensitive — zeroized on drop.
    api_key: String,
    http: HttpClient,
}

impl fmt::Debug for BillingClient {
    // Never the key: a `{:?}` ends up in logs and panics.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BillingClient")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

/// https, or plain http to this machine only.
///
/// The API key travels in the `Authorization` header of every call, so the
/// transport is the only thing keeping it secret. Loopback is accepted over
/// http for a local engine during development, and refused when the
/// environment says production or staging — the same rule the licence client
/// applies, through the same check.
fn check_base_url(base_url: &str, production: bool) -> Result<String, SawabonaError> {
    if let Ok(parsed) = Url::parse(base_url.trim()) {
        // Said here, in this client's terms: the shared check would talk about
        // an `allow_insecure_http` option this client does not have.
        if parsed.scheme() == "http" {
            if !parsed.host().is_some_and(is_loopback_host) {
                return Err(SawabonaError::Config(format!(
                    "base_url must use https, got {base_url}. The engine API key travels in \
                     the Authorization header, so plain HTTP hands it to anyone on the path. \
                     Plain http is accepted for a loopback address only."
                )));
            }
            if production {
                return Err(SawabonaError::Config(format!(
                    "base_url must use https when the environment is production or staging, \
                     got {base_url}. Plain http to a loopback address is a development-only \
                     allowance."
                )));
            }
        }
    }
    check_server_url(base_url, true, production)
}

fn required<'a>(value: &'a str, name: &str) -> Result<&'a str, SawabonaError> {
    if value.trim().is_empty() {
        return Err(SawabonaError::Config(format!("{name} is required")));
    }
    Ok(value)
}

/// The engine's refusal envelope, or the status alone.
///
/// Read with the shared envelope rule ([`crate::error::EngineRefusal`]): the
/// sentence is `message`, else the legacy `error` sentence, and the code is
/// `reason` only. On the engine's current envelope `error` is a generic code
/// such as `"bad_request"`, which is neither shown nor branched on.
///
/// A body that is not an envelope — a proxy's HTML page, an empty 502 — still
/// yields a refusal that names the status, and no `reason`: a code the engine
/// did not send would be branched on.
async fn refusal(resp: Response) -> SawabonaError {
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    let refusal = EngineRefusal::read(&body);
    SawabonaError::BillingRefused {
        status,
        reason: refusal.reason,
        message: refusal
            .sentence
            .unwrap_or_else(|| format!("The engine refused the billing call (HTTP {status})")),
    }
}

impl BillingClient {
    /// A client for the engine at `base_url`, with the default timeout (10 s).
    ///
    /// Refuses an empty key, and any URL other than `https://` except plain
    /// `http://` to a loopback address outside production.
    pub fn new(base_url: &str, api_key: &str) -> Result<Self, SawabonaError> {
        Self::with_timeout(base_url, api_key, DEFAULT_TIMEOUT)
    }

    /// [`new`](Self::new) with a per-request timeout.
    pub fn with_timeout(
        base_url: &str,
        api_key: &str,
        timeout: Duration,
    ) -> Result<Self, SawabonaError> {
        // Checked BEFORE the key is stored, as the licence client does.
        let base_url = check_base_url(base_url, is_production_env())?;
        if api_key.trim().is_empty() {
            return Err(SawabonaError::Config(
                "api_key is required: an engine API key".into(),
            ));
        }

        let mut builder = HttpClient::builder()
            .timeout(timeout)
            // The key is in every request's header. Following a redirect would
            // let a response choose where it goes next.
            .redirect(RedirectPolicy::none());
        // Loopback over http means "this machine only", and a system proxy
        // quietly undoes that — the licence client's reasoning, kept here.
        if base_url.starts_with("http://") {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|e| SawabonaError::Config(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            base_url,
            api_key: api_key.to_string(),
            http,
        })
    }

    fn get(&self, path: &str, query: &[(&str, &str)]) -> reqwest::RequestBuilder {
        self.http
            .get(format!("{}{path}", self.base_url))
            .query(query)
            .header("Authorization", format!("ApiKey {}", self.api_key))
            .header("Accept", "application/json")
    }

    fn post(&self, path: &str, body: serde_json::Value) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}{path}", self.base_url))
            .json(&body)
            .header("Authorization", format!("ApiKey {}", self.api_key))
            .header("Accept", "application/json")
    }

    async fn read<T: serde::de::DeserializeOwned>(
        req: reqwest::RequestBuilder,
    ) -> Result<T, SawabonaError> {
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(refusal(resp).await);
        }
        Ok(resp.json().await?)
    }

    /// What `provider` can do, for this account or for one `tenant`.
    pub async fn payment_capabilities(
        &self,
        provider: &str,
        tenant: Option<&str>,
    ) -> Result<PaymentCapabilities, SawabonaError> {
        let mut query = vec![("provider", required(provider, "provider")?)];
        if let Some(tenant) = tenant {
            query.push(("tenant", required(tenant, "tenant")?));
        }
        Self::read(self.get("/api/v1/payment-capabilities", &query)).await
    }

    /// The tenant's subscription at `provider`.
    pub async fn subscription(
        &self,
        tenant: &str,
        provider: &str,
    ) -> Result<Subscription, SawabonaError> {
        let query = [
            ("tenant", required(tenant, "tenant")?),
            ("provider", required(provider, "provider")?),
        ];
        Self::read(self.get("/api/v1/subscription", &query)).await
    }

    /// Stop renewals. The customer keeps access until the paid period ends.
    ///
    /// Nothing is cut off now: this is "cancel at period end", which is what a
    /// customer clicking Cancel expects, and
    /// [`resume_subscription`](Self::resume_subscription) undoes it until then.
    pub async fn cancel_subscription(
        &self,
        tenant: &str,
        provider: &str,
    ) -> Result<RenewalChange, SawabonaError> {
        self.renewal("/api/v1/subscription/cancel", tenant, provider)
            .await
    }

    /// Undo a cancellation that has not taken effect yet.
    pub async fn resume_subscription(
        &self,
        tenant: &str,
        provider: &str,
    ) -> Result<RenewalChange, SawabonaError> {
        self.renewal("/api/v1/subscription/resume", tenant, provider)
            .await
    }

    async fn renewal(
        &self,
        path: &str,
        tenant: &str,
        provider: &str,
    ) -> Result<RenewalChange, SawabonaError> {
        let body = json!({
            "tenant": required(tenant, "tenant")?,
            "provider": required(provider, "provider")?,
        });
        Self::read(self.post(path, body)).await
    }

    /// Move the tenant to `plan_slug`, billed every `billing_interval`.
    ///
    /// Whether it applies now or at renewal is the engine's decision, and the
    /// answer says which.
    pub async fn change_plan(
        &self,
        tenant: &str,
        plan_slug: &str,
        billing_interval: BillingInterval,
        provider: &str,
    ) -> Result<PlanChange, SawabonaError> {
        let body = json!({
            "tenant": required(tenant, "tenant")?,
            "plan_slug": required(plan_slug, "plan_slug")?,
            "billing_interval": billing_interval,
            "provider": required(provider, "provider")?,
        });
        Self::read(self.post("/api/v1/subscription/plan", body)).await
    }

    /// A link to the provider's own billing portal, opened for this visit.
    ///
    /// `None` when the tenant has no subscription to manage there — the
    /// engine's 404. That is an ordinary state for a portal (a customer on a
    /// free plan), not a failure, so it is a value rather than an error.
    /// Redirect the customer to the link rather than storing it.
    pub async fn billing_portal_url(
        &self,
        tenant: &str,
        return_url: &str,
        provider: &str,
    ) -> Result<Option<String>, SawabonaError> {
        let body = json!({
            "tenant": required(tenant, "tenant")?,
            "return_url": required(return_url, "return_url")?,
            "provider": required(provider, "provider")?,
        });
        let resp = self.post("/api/v1/billing-portal", body).send().await?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(refusal(resp).await);
        }
        Ok(Some(resp.json::<PortalResponse>().await?.portal_url))
    }
}

impl Drop for BillingClient {
    fn drop(&mut self) {
        self.api_key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Production is read from the environment; setting it in a test would race
    // every other test in the binary, so the guard is asked directly.
    #[test]
    fn loopback_http_is_refused_in_production() {
        let e = check_base_url("http://127.0.0.1:8080", true).unwrap_err();
        assert!(e.to_string().contains("development-only"), "{e}");
    }

    #[test]
    fn loopback_http_is_accepted_outside_production() {
        assert_eq!(
            check_base_url("http://127.0.0.1:8080/", false).unwrap(),
            "http://127.0.0.1:8080"
        );
    }
}
