//! Errors raised while configuring or initializing the relay forwarding core.

/// Configuration or RNG error in the relay forwarding core.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// A configuration parameter is out of range or violates an invariant.
    #[error("the relay configuration is invalid: {0}")]
    Config(&'static str),
    /// The operating system random number generator failed.
    #[error("the operating system random number generator failed")]
    Random,
}
