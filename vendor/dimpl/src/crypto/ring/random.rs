//! Secure random number generation using ring.
//!
//! fileOS fork: ported from the aws-lc-rs provider of dimpl.

use super::super::SecureRandom;
use crate::{CryptoError, CryptoOperation};

/// Secure random number generator implementation.
#[derive(Debug)]
pub(super) struct RingSecureRandom;

impl SecureRandom for RingSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        use ring::rand::SecureRandom as _;
        let rng = ring::rand::SystemRandom::new();
        rng.fill(buf)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::FillRandom))
    }
}

/// Static instance of the secure random generator.
pub(super) static SECURE_RANDOM: RingSecureRandom = RingSecureRandom;
