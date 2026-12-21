use std::fmt;
use std::sync::Arc;

use super::PipeDirection;

/// What a dial is for: the halves the carrier provides. The argument of a
#[cfg_attr(feature = "tokio", doc = " [`Dial`](crate::Dial) function.")]
#[cfg_attr(not(feature = "tokio"), doc = " `Dial` function.")]
#[derive(Clone)]
#[non_exhaustive]
pub struct DialRequest {
    /// The halves the carrier provides.
    pub direction: PipeDirection,
    /// Set when the dial was called through the session's redial hook.
    pub redial: Option<crate::RedialAttempt>,
    /// Request two paired HTTP/2 requests for a duplex bootstrap.
    pub split: bool,
    /// Explicit credential for this opening, overriding the carrier configuration.
    pub credential: Option<Arc<dyn crate::CarrierCredential>>,
    /// Operation default inherited from the opener, used only on an unconfigured carrier.
    pub default_credential: Option<Arc<dyn crate::CarrierCredential>>,
}

impl fmt::Debug for DialRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialRequest")
            .field("direction", &self.direction)
            .field("redial", &self.redial)
            .field("split", &self.split)
            .finish_non_exhaustive()
    }
}

impl PartialEq for DialRequest {
    fn eq(&self, other: &Self) -> bool {
        fn same(
            a: Option<&Arc<dyn crate::CarrierCredential>>,
            b: Option<&Arc<dyn crate::CarrierCredential>>,
        ) -> bool {
            match (a, b) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
        }
        self.direction == other.direction
            && self.redial == other.redial
            && self.split == other.split
            && same(self.credential.as_ref(), other.credential.as_ref())
            && same(
                self.default_credential.as_ref(),
                other.default_credential.as_ref(),
            )
    }
}

impl Eq for DialRequest {}

impl From<&crate::OpenRequest> for DialRequest {
    /// Start a duplex dial carrying the operation's default credential.
    fn from(open: &crate::OpenRequest) -> Self {
        Self {
            default_credential: open.credential.clone(),
            ..Self::bidi()
        }
    }
}

impl DialRequest {
    /// A request for a carrier with both halves (a rejoin, a pool's dial).
    #[must_use]
    pub fn bidi() -> Self {
        Self::new(PipeDirection::Bidi)
    }

    /// A request for a carrier of `direction`.
    #[must_use]
    pub fn new(direction: PipeDirection) -> Self {
        Self {
            direction,
            redial: None,
            split: false,
            credential: None,
            default_credential: None,
        }
    }

    /// Select once per opening. An explicit request overrides the configured
    /// carrier, which in turn overrides the initiating operation's default.
    #[must_use]
    pub fn resolve_credential<'a>(
        &'a self,
        configured: Option<&'a Arc<dyn crate::CarrierCredential>>,
    ) -> Option<&'a Arc<dyn crate::CarrierCredential>> {
        self.credential
            .as_ref()
            .or(configured)
            .or(self.default_credential.as_ref())
    }
}
