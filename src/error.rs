//! Error types for the Sawabona SDK.

/// All errors produced by this SDK.
#[derive(Debug, thiserror::Error)]
pub enum SawabonaError {
    /// License key is invalid, expired, or revoked.
    ///
    /// A refusal a customer can act on has to say WHICH refusal it is. The
    /// engine answers an error envelope carrying `status`, a human `message`,
    /// and `reason` — a stable machine code, lowercase with underscores, never
    /// reworded once published. Collapsing the three into one opaque string is
    /// how "Activation limit reached (3/3). Deactivate a device first." —
    /// actionable — reached a customer as "Invalid license key", which is not.
    ///
    /// `reason` is what a caller branches on; `detail` is what it shows. Both
    /// are `None` when the refusal did not arrive in the envelope, so a caller
    /// must tolerate their absence rather than assume them.
    #[error("License invalid: {message}")]
    LicenseInvalid {
        message: String,
        status: Option<u16>,
        detail: Option<String>,
        reason: Option<String>,
    },

    /// Server returned an unexpected HTTP status.
    #[error("Server error (HTTP {status}): {body}")]
    ServerError { status: u16, body: String },

    /// Network / transport error.
    #[cfg(feature = "online")]
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// Challenge-response protocol error.
    #[error("Challenge error: {0}")]
    Challenge(String),

    /// Cryptographic error (HKDF expansion, etc.).
    #[error("Crypto error: {0}")]
    Crypto(String),

    /// The client was configured with something it must refuse to run on.
    ///
    /// Distinct from every refusal above because it says nothing about the
    /// licence: the configuration is wrong and no request has been made.
    #[error("Invalid configuration: {0}")]
    Config(String),

    /// All retry attempts exhausted.
    ///
    /// No attempt got an answer from the engine. The features and the usage
    /// token an earlier success granted are dropped, exactly as on a refusal;
    /// the next successful `validate` restores them.
    #[error("Validation failed after {attempts} attempts: {reason}")]
    RetryExhausted { attempts: u32, reason: String },

    /// A usage call made while this client holds no validated licence: before
    /// the first successful `validate`, or after one that was refused or got
    /// no answer. Nothing was sent. Validate, then send the same event again.
    #[error("No validated licence: call validate() and send the event again once it succeeds")]
    NotValidated,

    /// The engine answered a billing call, and the answer was no.
    ///
    /// Returned by [`crate::billing::BillingClient`] on any non-2xx answer. It
    /// is an answer, not an outage: the same call gets the same refusal until
    /// something about the subscription changes. A request that never got an
    /// answer is [`SawabonaError::Http`], never this, so a portal can tell "you
    /// cannot do that" from "try again in a minute".
    ///
    /// `reason` is the engine's stable machine code and is what a caller
    /// branches on, `None` when the engine named none (its authentication
    /// refusals do not); `message` is the engine's sentence, or, when the body
    /// was not the engine's envelope, a sentence naming the HTTP status.
    #[error("Billing refused (HTTP {status}): {message}")]
    BillingRefused {
        status: u16,
        reason: Option<String>,
        message: String,
    },
}

impl SawabonaError {
    /// A refusal whose envelope could not be read — message only.
    pub(crate) fn license_invalid(message: impl Into<String>) -> Self {
        SawabonaError::LicenseInvalid {
            message: message.into(),
            status: None,
            detail: None,
            reason: None,
        }
    }

    /// A refusal read out of the engine's error envelope, with the shared rule
    /// ([`EngineRefusal::read`]).
    ///
    /// A body that is not the envelope yields the message alone: absent is
    /// honest, and a fabricated code would be branched on.
    #[cfg(feature = "online")]
    pub(crate) fn license_invalid_from_body(status: u16, body: &str) -> Self {
        let refusal = EngineRefusal::read(body);
        SawabonaError::LicenseInvalid {
            message: body.to_string(),
            status: Some(status),
            detail: refusal.sentence,
            reason: refusal.reason,
        }
    }
}

/// What the engine's refusal body says — one reading for every client.
///
/// The engine answers a refusal as `{error, message, status, reason}`:
/// `message` is the sentence for a person, `reason` the stable machine code,
/// and `error` a generic code such as `"bad_request"`. A body that carries no
/// `message` but a sentence in `error` is still read. So the sentence
/// is `message` first and `error` only as a fallback, and the code is
/// `reason` only, never `error`.
#[cfg(feature = "online")]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct EngineRefusal {
    pub(crate) sentence: Option<String>,
    pub(crate) reason: Option<String>,
}

#[cfg(feature = "online")]
impl EngineRefusal {
    /// Never fails: a body that is not the envelope reads as empty.
    pub(crate) fn read(body: &str) -> Self {
        let parsed: Option<serde_json::Value> = serde_json::from_str(body).ok();
        let field = |name: &str| -> Option<String> {
            parsed
                .as_ref()
                .and_then(|v| v.get(name))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        EngineRefusal {
            sentence: field("message").or_else(|| field("error")),
            reason: field("reason"),
        }
    }
}

#[cfg(all(test, feature = "online"))]
mod tests {
    use super::EngineRefusal;

    fn read(body: &str) -> (Option<String>, Option<String>) {
        let r = EngineRefusal::read(body);
        (r.sentence, r.reason)
    }

    #[test]
    fn both_envelopes_read_the_sentence_and_the_code() {
        let want = (
            Some("This licence has been revoked.".to_string()),
            Some("license_revoked".to_string()),
        );
        assert_eq!(
            read(r#"{"error":"This licence has been revoked.","reason":"license_revoked"}"#),
            want
        );
        assert_eq!(
            read(
                r#"{"error":"bad_request","message":"This licence has been revoked.","status":400,"reason":"license_revoked"}"#
            ),
            want
        );
    }

    #[test]
    fn an_empty_message_falls_back_and_junk_reads_as_nothing() {
        assert_eq!(
            read(r#"{"error":"tenant is required","message":"  "}"#),
            (Some("tenant is required".to_string()), None)
        );
        assert_eq!(read(r#"{"error":1,"message":{},"reason":2}"#), (None, None));
        assert_eq!(read("<html>Bad gateway</html>"), (None, None));
    }
}
