//! The clock of a node in an enclave.
//!
//! The system clock of an enclave starts from a value the node cannot check and drifts from
//! then on. The node reads its time from the Nitro Secure Module instead: every attestation
//! document states the time at which the module signed it. Between two readings the clock runs
//! on the monotonic clock of the kernel.
//!
//! The clock never goes back: a deadline that has passed does not come back into force when a
//! correction is smaller than the time already told.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use engine::node::Clock;

use crate::attestation::{AttestError, Attester};

/// How often the clock is corrected.
pub const CORRECTION_INTERVAL: Duration = Duration::from_secs(60);

/// Where trusted time comes from.
pub trait TimeSource: Send + Sync {
    /// Now, Unix milliseconds.
    fn trusted_now_ms(&self) -> Result<u64, AttestError>;
}

/// The time an attestation document states. The document comes straight from the module of
/// this enclave, so its signature is not checked here.
impl<A: Attester> TimeSource for A {
    fn trusted_now_ms(&self) -> Result<u64, AttestError> {
        let document = self.attest(&[], &[])?;
        attest::stated_time_ms(&document).map_err(|e| AttestError::Nsm(e.to_string()))
    }
}

struct Reading {
    trusted_ms: u64,
    at: Instant,
    /// The latest time told.
    told_ms: u64,
}

impl Reading {
    fn now_ms(&mut self) -> u64 {
        let elapsed = u64::try_from(self.at.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.told_ms = self.told_ms.max(self.trusted_ms.saturating_add(elapsed));
        self.told_ms
    }
}

/// A [`Clock`] corrected from a [`TimeSource`].
pub struct TrustedClock<T> {
    source: T,
    reading: Mutex<Reading>,
}

impl<T: TimeSource> TrustedClock<T> {
    /// Starts the clock with a first reading; without one there is no clock.
    pub fn start(source: T) -> Result<Self, AttestError> {
        let trusted_ms = source.trusted_now_ms()?;
        Ok(Self {
            source,
            reading: Mutex::new(Reading {
                trusted_ms,
                at: Instant::now(),
                told_ms: trusted_ms,
            }),
        })
    }

    /// Reads the source again. When that fails the clock runs on from the last reading.
    pub fn correct(&self) -> Result<(), AttestError> {
        let trusted_ms = self.source.trusted_now_ms()?;
        let mut reading = self.reading();
        // Keeps what was told up to now, so the time cannot go back.
        reading.now_ms();
        reading.trusted_ms = trusted_ms;
        reading.at = Instant::now();
        Ok(())
    }

    /// Three plain numbers, each valid on its own: a poisoned lock loses nothing.
    fn reading(&self) -> MutexGuard<'_, Reading> {
        self.reading.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T: TimeSource> Clock for TrustedClock<T> {
    fn now_ms(&self) -> u64 {
        self.reading().now_ms()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// A source set by the test; 0 stands for a module that does not answer.
    #[derive(Clone)]
    struct Set(Arc<AtomicU64>);

    impl TimeSource for Set {
        fn trusted_now_ms(&self) -> Result<u64, AttestError> {
            match self.0.load(Ordering::SeqCst) {
                0 => Err(AttestError::Nsm("no answer".into())),
                ms => Ok(ms),
            }
        }
    }

    /// Far from the time of the machine, so a test that read that one would fail.
    const T: u64 = 4_000_000_000_000;
    /// More than a test takes between two lines.
    const SLACK: u64 = 60_000;

    fn clock(ms: u64) -> (Set, TrustedClock<Set>) {
        let source = Set(Arc::new(AtomicU64::new(ms)));
        let clock = TrustedClock::start(source.clone()).unwrap();
        (source, clock)
    }

    #[test]
    fn the_time_is_the_sources_and_runs_on() {
        let (_, clock) = clock(T);
        let first = clock.now_ms();
        assert!((T..T + SLACK).contains(&first));
        std::thread::sleep(Duration::from_millis(20));
        assert!(clock.now_ms() >= first + 20);
    }

    #[test]
    fn a_correction_forward_is_taken_and_one_back_is_not() {
        let (source, clock) = clock(T);
        source.0.store(T + 600_000, Ordering::SeqCst);
        clock.correct().unwrap();
        let ahead = clock.now_ms();
        assert!((T + 600_000..T + 600_000 + SLACK).contains(&ahead));
        source.0.store(T, Ordering::SeqCst);
        clock.correct().unwrap();
        assert_eq!(clock.now_ms(), ahead);
    }

    #[test]
    fn a_source_that_fails_stops_a_start_but_not_a_running_clock() {
        let (source, clock) = clock(T);
        source.0.store(0, Ordering::SeqCst);
        assert!(clock.correct().is_err());
        assert!(clock.now_ms() >= T);
        assert!(TrustedClock::start(source).is_err());
    }
}
