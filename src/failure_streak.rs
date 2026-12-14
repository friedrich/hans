//! Logging of operations that fail on every packet during an outage.

use std::fmt;

/// Tracks whether an operation is failing, so that an outage is logged as a
/// warning once, and not for every packet.
#[derive(Default)]
pub struct FailureStreak {
    failing: bool,
}

impl FailureStreak {
    /// Creates a `FailureStreak` that logs failures only at debug level until
    /// the operation has succeeded once.
    pub fn quiet_until_success() -> Self {
        Self { failing: true }
    }

    pub fn success(&mut self) {
        self.failing = false;
    }

    /// Logs a failure as a warning if it starts a streak, and at debug level
    /// otherwise.
    pub fn failure(&mut self, err: impl fmt::Display, context: fmt::Arguments) {
        if self.failing {
            log::debug!("{context}: {err}");
        } else {
            log::warn!("{context}: {err}");
            self.failing = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streak_ends_on_success() {
        let mut streak = FailureStreak::default();
        streak.failure("error", format_args!("test"));
        assert!(streak.failing);
        streak.failure("error", format_args!("test"));
        assert!(streak.failing);
        streak.success();
        assert!(!streak.failing);
    }

    #[test]
    fn quiet_until_success() {
        let mut streak = FailureStreak::quiet_until_success();
        assert!(streak.failing);
        streak.success();
        assert!(!streak.failing);
    }
}
