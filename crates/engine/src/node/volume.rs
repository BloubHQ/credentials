//! How much one owner may have written: a bucket per owner that calls and their log entries
//! empty and time fills. Without it an owner with many callers could fill the log and the cache
//! of recent calls, which every owner of the node shares.

/// How many seconds of its rate an owner may use at once: as long as an authorization is valid.
const BURST_SECONDS: u64 = crate::caller::MAX_SKEW_MS / 1000;
/// The bucket counts thousandths, so that a rate per second is a number per millisecond.
const MILLI: u64 = 1000;

/// What an owner used and has not regained. Empty at first.
#[derive(Default)]
pub(super) struct Volume {
    used_milli: u64,
    at_ms: u64,
}

impl Volume {
    fn settle(&mut self, per_second: u32, now: u64) {
        let regained = now
            .saturating_sub(self.at_ms)
            .saturating_mul(u64::from(per_second));
        self.used_milli = self.used_milli.saturating_sub(regained);
        self.at_ms = self.at_ms.max(now);
    }

    /// Whether a new call finds room.
    pub(super) fn has_room(&mut self, per_second: u32, now: u64) -> bool {
        self.settle(per_second, now);
        let most = u64::from(per_second).saturating_mul(BURST_SECONDS * MILLI);
        self.used_milli.saturating_add(MILLI) <= most
    }

    /// Counts one call or entry. It never refuses: a call that began writes all its entries, and
    /// what it wrote past the bucket is missing for the next.
    pub(super) fn count(&mut self, per_second: u32, now: u64) {
        self.settle(per_second, now);
        self.used_milli = self.used_milli.saturating_add(MILLI);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_bucket_regains_its_rate_and_no_more_than_its_size() {
        let (mut volume, rate, start) = (Volume::default(), 2, 1_000_000);
        let most = u64::from(rate) * BURST_SECONDS;
        for _ in 0..most {
            assert!(volume.has_room(rate, start));
            volume.count(rate, start);
        }
        assert!(!volume.has_room(rate, start));
        assert!(!volume.has_room(rate, start + 499));
        assert!(volume.has_room(rate, start + 500));
        // Entries of calls that run count past it, and are paid back first.
        volume.count(rate, start + 500);
        volume.count(rate, start + 500);
        assert!(!volume.has_room(rate, start + 999));
        assert!(volume.has_room(rate, start + 1500));
        // A long pause gives one bucket, and a clock behind gives nothing.
        let later = start + 1_000 * BURST_SECONDS * 10;
        for _ in 0..most {
            volume.count(rate, later);
        }
        assert!(!volume.has_room(rate, later));
        assert!(!volume.has_room(rate, start));
    }
}
