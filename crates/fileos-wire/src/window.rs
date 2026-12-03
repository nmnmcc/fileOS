// SPDX-License-Identifier: AGPL-3.0-only

//! Credit for the body bytes of an exchange.

use crate::DEFAULT_WINDOW;
use crate::codec::WireError;

/// How many more body bytes one end may send on an exchange.
///
/// The end that sends keeps one, and sends a [`crate::Frame::Body`] only when
/// [`Window::can_send`] says so. The end that takes the bytes keeps one for
/// the other end too: it calls [`Window::sent`] for every body that comes,
/// which fails when the other end goes past its credit, and gives back
/// credit with [`crate::Frame::Credit`] when it has used the bytes. So one
/// exchange holds at most its window in memory at the other end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    left: u64,
}

impl Default for Window {
    fn default() -> Self {
        Self::new(DEFAULT_WINDOW)
    }
}

impl Window {
    /// A window with `bytes` of credit at the start.
    pub fn new(bytes: u64) -> Self {
        Self { left: bytes }
    }

    /// The bytes that may be sent now.
    pub fn left(&self) -> u64 {
        self.left
    }

    /// Says if `bytes` more may be sent now.
    pub fn can_send(&self, bytes: usize) -> bool {
        bytes as u64 <= self.left
    }

    /// Takes `bytes` from the credit, when they are sent or when they come.
    ///
    /// # Errors
    ///
    /// [`WireError::NoCredit`] when there is not that much credit. The
    /// credit is not changed then.
    pub fn sent(&mut self, bytes: usize) -> Result<(), WireError> {
        self.left = self
            .left
            .checked_sub(bytes as u64)
            .ok_or(WireError::NoCredit)?;
        Ok(())
    }

    /// Adds credit, from a [`crate::Frame::Credit`].
    pub fn credit(&mut self, bytes: u32) {
        self.left = self.left.saturating_add(u64::from(bytes));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_stops_at_zero_credit_and_goes_on_after_credit() {
        let mut window = Window::new(10);
        assert!(window.can_send(10));
        window.sent(6).unwrap();
        assert!(!window.can_send(5));
        window.sent(4).unwrap();
        assert_eq!(window.left(), 0);
        assert!(!window.can_send(1));
        assert!(window.can_send(0));
        assert_eq!(window.sent(1), Err(WireError::NoCredit));
        assert_eq!(window.left(), 0, "a refused send takes no credit");

        window.credit(3);
        assert!(window.can_send(3));
        assert!(!window.can_send(4));
        window.sent(3).unwrap();
        assert_eq!(window.left(), 0);
    }

    #[test]
    fn the_default_window_is_one_mib() {
        assert_eq!(Window::default().left(), 1024 * 1024);
        let mut window = Window::new(u64::MAX);
        window.credit(u32::MAX);
        assert_eq!(window.left(), u64::MAX, "credit stops at the top");
    }
}
