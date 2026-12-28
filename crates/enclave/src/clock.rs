//! The clock of a node in an enclave.
//!
//! The system clock of an enclave starts from a value the node cannot check and drifts from
//! then on. The node reads its time from the Nitro Secure Module instead: every attestation
//! document states the time at which the module signed it. Between two readings the clock runs
//! on the monotonic clock of the kernel.
//!
//! The clock never goes back: a deadline that has passed does not come back into force when a
//! correction is smaller than the time already told. So one wrong reading would stay: a
//! correction takes several, uses the one that took the shortest, and is refused unless another
//! one agrees with it.
//!
//! Without a correction for [`MAX_UNCORRECTED`] there is no time any more, and the node takes no
//! act until the module answers again: the kernel's clock drifts, and stands still while the
//! enclave does.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use engine::node::Clock;

use crate::attestation::{AttestError, Attester};

/// How often the clock is corrected.
pub const CORRECTION_INTERVAL: Duration = Duration::from_secs(60);

/// How long the clock runs on its own.
pub const MAX_UNCORRECTED: Duration = Duration::from_secs(600);

/// Readings of one correction.
const SAMPLES: usize = 3;

/// How far apart two readings may be, besides the time they took: what a document states is
/// not said to be the moment the module got the request.
const TOLERANCE_MS: u64 = 1000;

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
    /// The trusted time when the clock was made, by the last correction.
    base_ms: u64,
    /// When that correction was taken, since the clock was made.
    corrected: Duration,
    /// The latest time told.
    told_ms: u64,
}

/// A [`Clock`] corrected from a [`TimeSource`].
pub struct TrustedClock<T> {
    source: T,
    made: Instant,
    reading: Mutex<Reading>,
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// The trusted time at `made`, by [`SAMPLES`] readings of `source`, and when they were done.
fn sample<T: TimeSource>(source: &T, made: Instant) -> Result<(u64, Duration), AttestError> {
    // Each: how long it took, and the time at `made` when the module read it half way.
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let before = made.elapsed();
        let trusted_ms = source.trusted_now_ms()?;
        let after = made.elapsed();
        let half_way = millis(before.saturating_add(after) / 2);
        samples.push((
            millis(after.saturating_sub(before)),
            trusted_ms.saturating_sub(half_way),
        ));
    }
    samples.sort_unstable();
    let agreed = match samples.as_slice() {
        [(took, base), others @ ..] => others.iter().any(|(other_took, other)| {
            base.abs_diff(*other) <= TOLERANCE_MS.saturating_add(took.max(other_took) / 2)
        }),
        [] => false,
    };
    match samples.first() {
        Some((_, base)) if agreed => Ok((*base, made.elapsed())),
        _ => Err(AttestError::Nsm("its times disagree".into())),
    }
}

impl<T: TimeSource> TrustedClock<T> {
    /// Starts the clock with a first correction; without one there is no clock.
    pub fn start(source: T) -> Result<Self, AttestError> {
        let made = Instant::now();
        let (base_ms, corrected) = sample(&source, made)?;
        Ok(Self {
            source,
            made,
            reading: Mutex::new(Reading {
                base_ms,
                corrected,
                told_ms: 0,
            }),
        })
    }

    /// Takes a new correction. When that fails the clock runs on from the last one, for
    /// [`MAX_UNCORRECTED`].
    pub fn correct(&self) -> Result<(), AttestError> {
        let (base_ms, corrected) = sample(&self.source, self.made)?;
        let mut reading = self.reading();
        // Keeps what was told up to now, so the time cannot go back.
        Self::told(&mut reading, self.made.elapsed());
        reading.base_ms = base_ms;
        reading.corrected = corrected;
        Ok(())
    }

    fn told(reading: &mut Reading, elapsed: Duration) -> u64 {
        let now = reading.base_ms.saturating_add(millis(elapsed));
        reading.told_ms = reading.told_ms.max(now);
        reading.told_ms
    }

    /// The time `elapsed` after the clock was made, unless its last correction is too old.
    fn at(&self, elapsed: Duration) -> Option<u64> {
        let mut reading = self.reading();
        let now = Self::told(&mut reading, elapsed);
        (elapsed.saturating_sub(reading.corrected) <= MAX_UNCORRECTED).then_some(now)
    }

    /// Three plain numbers, each valid on its own: a poisoned lock loses nothing.
    fn reading(&self) -> MutexGuard<'_, Reading> {
        self.reading.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T: TimeSource> Clock for TrustedClock<T> {
    fn now_ms(&self) -> u64 {
        Self::told(&mut self.reading(), self.made.elapsed())
    }

    fn checked_now_ms(&self) -> Option<u64> {
        self.at(self.made.elapsed())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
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

    #[test]
    fn without_a_correction_for_ten_minutes_there_is_no_time() {
        let (source, clock) = clock(T);
        assert!(clock.checked_now_ms().is_some());
        let corrected = clock.reading().corrected;
        let last = corrected + MAX_UNCORRECTED;
        assert!(clock.at(last).is_some());
        assert_eq!(clock.at(last + Duration::from_millis(1)), None);
        // The module answers again.
        source.0.store(T + 660_000, Ordering::SeqCst);
        clock.correct().unwrap();
        assert!(clock.checked_now_ms().unwrap() >= T + 660_000);
    }

    /// A source that takes and says what the test wrote down, then the last of it again.
    struct Script(Mutex<Vec<(u64, u64)>>);

    impl Script {
        fn new(script: &[(u64, u64)]) -> Self {
            Self(Mutex::new(script.iter().rev().copied().collect()))
        }
    }

    impl TimeSource for Script {
        fn trusted_now_ms(&self) -> Result<u64, AttestError> {
            let mut script = self.0.lock().unwrap();
            let (takes, ms) = if script.len() > 1 {
                script.pop().unwrap()
            } else {
                script[0]
            };
            drop(script);
            std::thread::sleep(Duration::from_millis(takes));
            Ok(ms)
        }
    }

    #[test]
    fn one_wrong_reading_does_not_move_the_clock() {
        const HOUR: u64 = 3_600_000;
        // Slow and an hour ahead: the fastest reading is taken, another agrees with it.
        let clock = TrustedClock::start(Script::new(&[(80, T + HOUR), (0, T), (0, T)])).unwrap();
        assert!((T..T + SLACK).contains(&clock.now_ms()));
        // Fast and an hour ahead: nothing agrees with it. Without this it would stay ahead, as
        // the clock does not go back.
        let wrong = [(0, T), (0, T), (0, T), (0, T + HOUR), (80, T), (80, T)];
        let clock = TrustedClock::start(Script::new(&wrong)).unwrap();
        assert!(clock.correct().is_err());
        assert!((T..T + SLACK).contains(&clock.now_ms()));
        assert!(TrustedClock::start(Script::new(&wrong[3..])).is_err());
    }
}
