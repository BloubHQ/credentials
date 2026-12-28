//! Calls signed with an idempotency key: a repeat is answered from the first run and never
//! runs the operation again.
//!
//! The node remembers a keyed call by the owner, the caller's public key and the idempotency
//! key, with a hash of what the call asked for. That it ran is kept for [`KEPT_MS`] and moves
//! to a successor; what it answered is kept in memory only, while there is room. A repeat
//! whose answer is gone is refused ([`Error::CallRepeated`]), not run.

use std::collections::{BTreeSet, HashMap};

use sha2::{Digest, Sha256};

use super::Outcome;
use crate::call::Output;
use crate::keys::CallerPublicKey;
use crate::log::{CarriedCall, Idempotency};
use crate::record::Record;
use crate::{Error, Result};

/// How long a keyed call is remembered after it ended: one hour. It outlasts the five minutes
/// a signed call stays fresh, so no copy of the first call outlives its memory.
pub const KEPT_MS: u64 = 60 * 60 * 1000;
/// How long a call that never ended (its thread panicked) counts as running: one day.
const RUNNING_MS: u64 = 24 * 60 * 60 * 1000;
/// Most keyed calls remembered for one owner. A further one is refused
/// ([`Error::RepeatsFull`]) before it runs.
pub const MAX_REPEATS_PER_OWNER: usize = 10_000;
/// Most keyed calls remembered in all.
pub const MAX_REPEATS: usize = 100_000;
/// Most bytes of answers kept for one owner: 4 MiB.
pub const MAX_ANSWERS_PER_OWNER: usize = 4 * 1024 * 1024;
/// Most bytes of answers kept in all: 64 MiB.
pub const MAX_ANSWERS: usize = 64 * 1024 * 1024;
/// What an answer counts beside its bytes.
const ANSWER_COST: usize = 1024;

/// Names a keyed call: SHA-256 of the owner, the caller's public key and the idempotency key.
pub(super) type Tag = [u8; 32];

pub(super) fn tag(owner: &str, caller: &CallerPublicKey, key: &str) -> Tag {
    let mut hash = Sha256::new();
    for part in [owner, &caller.to_b64(), key] {
        hash.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hash.finalize().into()
}

/// The hash of what a call asks for. Not of the record's generation: the first run may have
/// sealed the record again, and the caller that never got its answer still holds the old one.
pub(super) fn asked(
    record: &Record,
    operation: &str,
    payload: &[u8; 32],
    delegation: Option<&[u8; 16]>,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in [
        record.id.as_bytes(),
        operation.as_bytes(),
        payload,
        delegation.map_or(&[][..], |id| id.as_slice()),
    ] {
        hash.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// The claim of a running call on its idempotency key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Claim {
    tag: Tag,
    /// The caller that signed it.
    caller: CallerPublicKey,
    /// The nonce of the call: a repeat of it does not hold the claim.
    nonce: [u8; 16],
    /// The idempotency key.
    key: String,
}

impl Claim {
    /// What the entry of each act of the call names.
    pub fn entry(&self) -> Box<Idempotency> {
        Box::new(Idempotency {
            key: self.key.clone(),
            caller: self.caller,
        })
    }
}

struct Answer {
    result: Result<Output>,
    record: Option<Record>,
    size: usize,
}

enum Stage {
    /// It runs. `acted`: an act of it was logged, so it must not run again.
    Running { nonce: [u8; 16], acted: bool },
    /// It ended; the answer, if it is still held.
    Ended(Option<Box<Answer>>),
}

struct Kept {
    owner: String,
    /// `None` after a restore from the log, which does not hold it.
    asked: Option<[u8; 32]>,
    until_ms: u64,
    stage: Stage,
}

#[derive(Default)]
struct Use {
    calls: usize,
    bytes: usize,
}

/// The keyed calls a node remembers.
#[derive(Default)]
pub(super) struct Repeats {
    calls: HashMap<Tag, Kept>,
    by_end: BTreeSet<(u64, Tag)>,
    owners: HashMap<String, Use>,
    bytes: usize,
}

impl Repeats {
    fn forget(&mut self, tag: &Tag) {
        let Some(kept) = self.calls.remove(tag) else {
            return;
        };
        self.by_end.remove(&(kept.until_ms, *tag));
        let size = match &kept.stage {
            Stage::Ended(Some(answer)) => answer.size,
            _ => 0,
        };
        self.bytes = self.bytes.saturating_sub(size);
        if let Some(used) = self.owners.get_mut(&kept.owner) {
            used.calls = used.calls.saturating_sub(1);
            used.bytes = used.bytes.saturating_sub(size);
            if used.calls == 0 {
                self.owners.remove(&kept.owner);
            }
        }
    }

    fn insert(&mut self, tag: Tag, kept: Kept) {
        self.forget(&tag);
        self.owners.entry(kept.owner.clone()).or_default().calls += 1;
        self.by_end.insert((kept.until_ms, tag));
        self.calls.insert(tag, kept);
    }

    fn expire(&mut self, now: u64) {
        while let Some((until, tag)) = self.by_end.first().copied() {
            if until > now {
                break;
            }
            self.forget(&tag);
        }
    }

    /// The answer to a repeat of the call `tag`, or `None` when it did not run before.
    pub fn answer(
        &mut self,
        tag: &Tag,
        asked: &[u8; 32],
        now: u64,
    ) -> Result<Option<Outcome<Output>>> {
        self.expire(now);
        let Some(kept) = self.calls.get(tag) else {
            return Ok(None);
        };
        if kept.asked.is_some_and(|first| first != *asked) {
            return Err(Error::IdempotencyMismatch);
        }
        match &kept.stage {
            Stage::Running { .. } => Err(Error::CallInProgress),
            Stage::Ended(None) => Err(Error::CallRepeated),
            Stage::Ended(Some(answer)) => Ok(Some(Outcome {
                result: answer.result.clone(),
                record: answer.record.clone(),
            })),
        }
    }

    /// Fails when the owner, or the node, has no room for one more keyed call.
    pub fn room(&self, owner: &str) -> Result<()> {
        if self.calls.len() >= MAX_REPEATS
            || self
                .owners
                .get(owner)
                .is_some_and(|used| used.calls >= MAX_REPEATS_PER_OWNER)
        {
            return Err(Error::RepeatsFull);
        }
        Ok(())
    }

    /// Notes that the call `tag` runs from now on. Call it after [`Repeats::answer`] and
    /// [`Repeats::room`], under the same lock.
    pub fn claim(
        &mut self,
        tag: Tag,
        owner: &str,
        (caller, key): (CallerPublicKey, &str),
        asked: [u8; 32],
        nonce: [u8; 16],
        now: u64,
    ) -> Claim {
        self.insert(
            tag,
            Kept {
                owner: owner.to_string(),
                asked: Some(asked),
                until_ms: now.saturating_add(RUNNING_MS),
                stage: Stage::Running {
                    nonce,
                    acted: false,
                },
            },
        );
        Claim {
            tag,
            caller,
            nonce,
            key: key.to_string(),
        }
    }

    /// Notes that an act of the call was logged: it does not run again, however it ends.
    pub fn acted(&mut self, claim: &Claim) {
        if let Some(Kept {
            stage: Stage::Running { nonce, acted },
            ..
        }) = self.calls.get_mut(&claim.tag)
            && *nonce == claim.nonce
        {
            *acted = true;
        }
    }

    /// Notes how the call ended. A call that failed before any act is forgotten: a repeat
    /// runs. `waits`: a call that only asked how a waiting operation is doing; it counts as
    /// having run only if it acted.
    pub fn settle(&mut self, claim: &Claim, outcome: &Outcome<Output>, waits: bool, now: u64) {
        let acted = match self.calls.get(&claim.tag).map(|kept| &kept.stage) {
            Some(Stage::Running { nonce, acted }) if *nonce == claim.nonce => *acted,
            _ => return,
        };
        let Some((owner, asked)) = self
            .calls
            .get(&claim.tag)
            .map(|kept| (kept.owner.clone(), kept.asked))
        else {
            return;
        };
        if !acted && (waits || outcome.result.is_err()) {
            self.forget(&claim.tag);
            return;
        }
        let answer = size(outcome).and_then(|size| {
            let used = self.owners.get(&owner).map_or(0, |used| used.bytes);
            let fits = used.saturating_add(size) <= MAX_ANSWERS_PER_OWNER
                && self.bytes.saturating_add(size) <= MAX_ANSWERS;
            fits.then(|| {
                Box::new(Answer {
                    result: outcome.result.clone(),
                    record: outcome.record.clone(),
                    size,
                })
            })
        });
        let size = answer.as_ref().map_or(0, |answer| answer.size);
        self.insert(
            claim.tag,
            Kept {
                owner: owner.clone(),
                asked,
                until_ms: now.saturating_add(KEPT_MS),
                stage: Stage::Ended(answer),
            },
        );
        self.bytes = self.bytes.saturating_add(size);
        if let Some(used) = self.owners.get_mut(&owner) {
            used.bytes = used.bytes.saturating_add(size);
        }
    }

    /// Takes on a keyed call from the log or from a predecessor. It ran, or may have.
    fn ran(&mut self, tag: Tag, owner: &str, asked: Option<[u8; 32]>, until_ms: u64) {
        if self.room(owner).is_ok() || self.calls.contains_key(&tag) {
            self.insert(
                tag,
                Kept {
                    owner: owner.to_string(),
                    asked,
                    until_ms,
                    stage: Stage::Ended(None),
                },
            );
        }
    }

    /// Takes on the keyed call of a log entry written at `time_ms`.
    pub fn restore(&mut self, owner: &str, call: &Idempotency, time_ms: u64) {
        let tag = tag(owner, &call.caller, &call.key);
        self.ran(tag, owner, None, time_ms.saturating_add(KEPT_MS));
    }

    /// Takes on what [`Repeats::carry`] of the predecessor gave.
    pub fn take(&mut self, owner: &str, calls: &[CarriedCall]) {
        for call in calls {
            self.ran(call.call_sha256, owner, call.asked_sha256, call.until_ms);
        }
    }

    /// Erases the answers of `owner`, not that its calls ran.
    pub fn drop_answers(&mut self, owner: &str) {
        let Some(used) = self.owners.get_mut(owner) else {
            return;
        };
        self.bytes = self.bytes.saturating_sub(used.bytes);
        used.bytes = 0;
        for kept in self.calls.values_mut().filter(|kept| kept.owner == owner) {
            if let Stage::Ended(answer) = &mut kept.stage {
                *answer = None;
            }
        }
    }

    /// The keyed calls that acted, by owner, for a successor. One that still runs without an
    /// act can no longer act: the node that handed over logs nothing more.
    pub fn carry(&self, now: u64) -> HashMap<&str, Vec<CarriedCall>> {
        let mut out: HashMap<&str, Vec<CarriedCall>> = HashMap::new();
        for (until, tag) in &self.by_end {
            let Some(kept) = self.calls.get(tag).filter(|_| *until > now) else {
                continue;
            };
            let until_ms = match kept.stage {
                Stage::Running { acted: false, .. } => continue,
                Stage::Running { acted: true, .. } => now.saturating_add(KEPT_MS),
                Stage::Ended(_) => *until,
            };
            out.entry(kept.owner.as_str())
                .or_default()
                .push(CarriedCall {
                    call_sha256: *tag,
                    asked_sha256: kept.asked,
                    until_ms,
                });
        }
        out
    }
}

/// What an answer counts, or `None` for one that is not kept: a connection that streamed.
fn size(outcome: &Outcome<Output>) -> Option<usize> {
    let sum = |parts: &mut dyn Iterator<Item = usize>| parts.fold(0, usize::saturating_add);
    let output = match &outcome.result {
        Err(_) => 0,
        Ok(Output::Closed(_)) => return None,
        Ok(Output::Http(response)) => response.to_bytes().len(),
        Ok(Output::Stream(stream)) => sum(&mut stream.reads.iter().map(Vec::len)),
        Ok(Output::Session(session)) => sum(&mut session.results.iter().map(|r| r.size())),
        Ok(Output::Derive(bytes)) => bytes.len(),
        Ok(Output::Describe(_) | Output::Pending(_) | Output::Fill(_)) => ANSWER_COST,
    };
    let record = match &outcome.record {
        None => 0,
        Some(record) => serde_json::to_vec(record).ok()?.len(),
    };
    Some(output.saturating_add(record).saturating_add(ANSWER_COST))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::keys::CallerKey;

    const NOW: u64 = 1_795_564_800_000;

    fn numbered(n: usize) -> Tag {
        Sha256::digest(n.to_be_bytes()).into()
    }

    fn run(repeats: &mut Repeats, owner: &str, n: usize, bytes: usize) -> Result<()> {
        assert!(repeats.answer(&numbered(n), &[0; 32], NOW)?.is_none());
        repeats.room(owner)?;
        let caller = CallerKey::from_bytes(&mut [1; 32]).public();
        let nonce = *numbered(n).first_chunk().unwrap();
        let claim = repeats.claim(numbered(n), owner, (caller, "k"), [0; 32], nonce, NOW);
        let outcome = Outcome {
            result: Ok(Output::Derive(vec![0; bytes])),
            record: None,
        };
        repeats.settle(&claim, &outcome, false, NOW);
        Ok(())
    }

    #[test]
    fn an_owner_fills_its_own_share_and_no_more() {
        let mut repeats = Repeats::default();
        for n in 0..MAX_REPEATS_PER_OWNER {
            run(&mut repeats, "alice", n, 0).unwrap();
        }
        let next = MAX_REPEATS_PER_OWNER;
        assert_eq!(run(&mut repeats, "alice", next, 0), Err(Error::RepeatsFull));
        run(&mut repeats, "bob", next, 0).unwrap();
        // Its time over, everything is given back.
        repeats.expire(NOW + KEPT_MS);
        assert!(repeats.calls.is_empty() && repeats.by_end.is_empty());
        assert!(repeats.owners.is_empty());
        assert_eq!(repeats.bytes, 0);
    }

    #[test]
    fn the_node_holds_a_bounded_number() {
        let mut repeats = Repeats::default();
        for n in 0..MAX_REPEATS {
            repeats.ran(numbered(n), &format!("owner-{}", n % 50), None, NOW + 1);
        }
        assert_eq!(repeats.calls.len(), MAX_REPEATS);
        assert_eq!(
            run(&mut repeats, "alice", MAX_REPEATS, 0),
            Err(Error::RepeatsFull)
        );
        repeats.expire(NOW + 1);
        run(&mut repeats, "alice", MAX_REPEATS, 0).unwrap();
    }

    #[test]
    fn an_answer_past_the_bytes_of_its_owner_is_not_kept_but_the_call_is() {
        let mut repeats = Repeats::default();
        let most = MAX_ANSWERS_PER_OWNER - ANSWER_COST;
        run(&mut repeats, "alice", 0, most).unwrap();
        assert_eq!(repeats.bytes, MAX_ANSWERS_PER_OWNER);
        run(&mut repeats, "alice", 1, 0).unwrap();
        run(&mut repeats, "bob", 2, most + 1).unwrap();
        let mut held = |n| {
            repeats
                .answer(&numbered(n), &[0; 32], NOW)
                .map(|a| a.is_some())
        };
        assert_eq!(held(0), Ok(true));
        assert_eq!(held(1), Err(Error::CallRepeated));
        assert_eq!(held(2), Err(Error::CallRepeated));
        repeats.drop_answers("alice");
        assert_eq!(repeats.bytes, 0);
    }
}
