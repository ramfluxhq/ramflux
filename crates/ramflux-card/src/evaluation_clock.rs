// SPDX-License-Identifier: BSD-3-Clause
//! Execution accounting shared by the interpreter and offline compiler.
use std::time::Duration;
use web_time::Instant;

pub(crate) const EVALUATION: Duration = Duration::from_millis(50);
const WALL_CEILING: Duration = Duration::from_secs(1);

pub(crate) struct EvaluationClock {
    wall_start: Instant,
    execution: platform::Clock,
}

impl EvaluationClock {
    pub(crate) fn new() -> Self {
        Self { wall_start: Instant::now(), execution: platform::Clock::new() }
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.execution.elapsed()
    }

    pub(crate) fn wall_exceeded(&self) -> bool {
        self.wall_start.elapsed() >= WALL_CEILING
    }

    pub(crate) fn exceeded(&self, allowance: Duration) -> bool {
        self.wall_exceeded() || self.elapsed() >= allowance
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
mod platform {
    use std::time::Duration;

    pub(super) struct Clock(Option<Duration>);

    impl Clock {
        pub(super) fn new() -> Self {
            Self(now())
        }

        pub(super) fn elapsed(&self) -> Duration {
            // A failed read or non-monotonic clock exhausts the budget, never renews it.
            self.0.and_then(|start| now()?.checked_sub(start)).unwrap_or(Duration::MAX)
        }
    }

    fn now() -> Option<Duration> {
        use rustix::time::{ClockId, DynamicClockId, clock_gettime_dynamic};
        let time = clock_gettime_dynamic(DynamicClockId::Known(ClockId::ThreadCPUTime)).ok()?;
        Duration::try_from(time).ok()
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
mod platform {
    use std::time::Duration;
    use web_time::Instant;

    pub(super) struct Clock(Instant);

    impl Clock {
        pub(super) fn new() -> Self {
            Self(Instant::now())
        }

        pub(super) fn elapsed(&self) -> Duration {
            self.0.elapsed()
        }
    }
}
