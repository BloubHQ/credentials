//! Operations that wait: kept in the memory of the node only, bounded per owner, in total and
//! in bytes, and dropped when they lapse, when the owner revokes and when the node restarts.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use zeroize::{Zeroize as _, Zeroizing};

use super::Captured;
use crate::approval::ApprovalSummary;
use crate::caller::{CallerCommand, CallerExchange, CallerMail};
use crate::fields::Fields;
use crate::limits::Spend;
use crate::policy::Destination;
use crate::record::Record;
use crate::request::Request;
use crate::response::Http;
use crate::session::Pending;
use crate::template::Budget;
use crate::{Error, Result};

/// Most operations one owner may have waiting on a node.
pub const MAX_PARKED_PER_OWNER: usize = 8;
/// Most operations waiting on a node.
pub const MAX_PARKED: usize = 256;
/// Most bytes of values all waiting operations hold.
pub const MAX_PARKED_BYTES: usize = 128 * 1024 * 1024;

/// The sealing labels of the node's own state in the log.
pub(super) const SPEND: &str = "spend";
pub(super) const LIMITS: &str = "limits";

/// What an operation waits for.
pub(super) enum Wait {
    /// A code from a device of the owner, kept here once it came.
    Code {
        into: String,
        pattern: String,
        answer: Option<Zeroizing<Vec<u8>>>,
    },
    /// The site, which the node polls no sooner than `next_poll_ms`.
    External { next_poll_ms: u64 },
    /// The owner's approval of `summary`.
    Approval {
        summary: Box<ApprovalSummary>,
        approved: bool,
    },
}

/// What the caller gave when it started the operation.
pub(super) enum Given {
    Http(Option<Request>),
    Derive {
        given: Vec<u8>,
        input: Vec<u8>,
    },
    /// A TLS operation: the destination and the caller's exchanges, checked against the relay
    /// before it waited, run as they were signed when it goes on.
    Stream {
        destination: Destination,
        exchanges: Vec<CallerExchange>,
    },
    /// An operation on a protocol connection: the destination, the caller's commands and
    /// messages, checked against the relay before it waited, run as they were signed when it
    /// goes on.
    Session {
        destination: Destination,
        commands: Vec<CallerCommand>,
        mail: Vec<CallerMail>,
    },
}

impl Given {
    /// The bytes of what the caller gave, counted against the limits of waiting operations.
    fn bytes(&self) -> usize {
        match self {
            Given::Http(None) => 0,
            Given::Http(Some(r)) => {
                r.path.len()
                    + r.body.len()
                    + r.headers
                        .iter()
                        .map(|(n, v)| n.len() + v.len())
                        .sum::<usize>()
            }
            Given::Derive { given, input } => given.len() + input.len(),
            Given::Stream {
                destination,
                exchanges,
            } => {
                destination.host.len()
                    + exchanges
                        .iter()
                        .map(|e| e.send.len() + e.until.iter().map(Vec::len).sum::<usize>())
                        .sum::<usize>()
            }
            Given::Session {
                destination,
                commands,
                mail,
            } => {
                destination.host.len()
                    + commands
                        .iter()
                        .map(|c| c.name.len() + c.params.iter().map(String::len).sum::<usize>())
                        .sum::<usize>()
                    + mail
                        .iter()
                        .map(|m| {
                            m.from.len()
                                + m.to.iter().map(String::len).sum::<usize>()
                                + m.data.len()
                        })
                        .sum::<usize>()
            }
        }
    }
}

/// What the caller gave may carry values the caller holds (a body, a parameter, a message):
/// wiped when the waiting operation goes on, lapses or is dropped.
impl Drop for Given {
    fn drop(&mut self) {
        match self {
            Given::Http(None) => {}
            Given::Http(Some(r)) => {
                r.path.zeroize();
                r.body.zeroize();
                for (name, value) in &mut r.headers {
                    name.zeroize();
                    value.zeroize();
                }
            }
            Given::Derive { given, input } => {
                given.zeroize();
                input.zeroize();
            }
            Given::Stream { exchanges, .. } => {
                for exchange in exchanges {
                    exchange.send.zeroize();
                    exchange.until.zeroize();
                }
            }
            Given::Session { commands, mail, .. } => {
                for command in commands {
                    command.name.zeroize();
                    command.params.zeroize();
                }
                for message in mail {
                    message.from.zeroize();
                    message.to.zeroize();
                    message.data.zeroize();
                }
            }
        }
    }
}

/// The values of an operation that waits at an `await`.
pub(super) struct Saved {
    pub fields: Fields,
    pub captured: Captured,
    pub tainted: Vec<Zeroizing<Vec<u8>>>,
    pub budget: Budget,
    pub last: Option<Http>,
    pub log_seqs: Vec<u64>,
}

impl Saved {
    fn bytes(&self) -> usize {
        let last = self.last.as_ref().map_or(0, |h| {
            h.body.len()
                + h.headers
                    .iter()
                    .map(|(n, v)| n.len() + v.len())
                    .sum::<usize>()
        });
        self.fields.total()
            + self.captured.temps_len
            + self.captured.secrets.iter().map(|s| s.len()).sum::<usize>()
            + self.tainted.iter().map(|t| t.len()).sum::<usize>()
            + last
    }
}

/// One operation that waits.
pub(super) struct Parked {
    pub owner: String,
    /// The record the caller resumes with: the one it called with, or the one the node sealed
    /// before the operation waited.
    pub record: Record,
    pub caller: String,
    pub operation: String,
    pub created_ms: u64,
    pub expires_ms: u64,
    /// The index of the `await` the operation waits at (0 for an approval before any step).
    pub at: usize,
    pub wait: Wait,
    pub given: Given,
    /// The payment to count when an approved operation goes on.
    pub spend: Option<Spend>,
    /// The values of an operation that waits at an `await`; none for an approval.
    pub saved: Option<Saved>,
    /// What the caller was told, told again while the operation still waits.
    pub pending: Pending,
}

impl Parked {
    pub fn bytes(&self) -> usize {
        // A fixed part for the record and the bookkeeping.
        4096 + self.given.bytes() + self.saved.as_ref().map_or(0, Saved::bytes)
    }
}

/// The slots held for operations that may wait and are still running. They have a lock of
/// their own, taken after the lock of the node's state when both are taken, so a
/// [`Reservation`] can be dropped anywhere.
#[derive(Default)]
pub(super) struct Holds(Mutex<Counts>);

#[derive(Default)]
struct Counts {
    total: usize,
    owners: HashMap<String, usize>,
}

impl Holds {
    /// A poisoned lock is recovered on purpose, unlike the node's state (#96): these are plain
    /// counters, and a panic between two of their updates leaves a count one off at worst.
    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many slots are held.
    pub(super) fn held(&self) -> usize {
        self.counts().total
    }
}

/// One slot held for an operation that may wait, released when dropped.
#[must_use]
pub(super) struct Reservation<'n> {
    holds: &'n Holds,
    owner: String,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut counts = self.holds.counts();
        counts.total = counts.total.saturating_sub(1);
        if let Some(n) = counts.owners.get_mut(&self.owner) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.owners.remove(&self.owner);
            }
        }
    }
}

/// The operations that wait on a node.
#[derive(Default)]
pub(super) struct Registry {
    entries: HashMap<[u8; 16], (Parked, usize)>,
    bytes: usize,
}

impl Registry {
    /// Drops what lapsed.
    fn sweep(&mut self, now: u64) {
        let lapsed: Vec<[u8; 16]> = self
            .entries
            .iter()
            .filter(|(_, (p, _))| p.expires_ms <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in lapsed {
            self.remove(&id);
        }
    }

    /// Fails with [`Error::ParkedFull`] when the owner, or the node, has no room for one more
    /// operation that waits, counting the slots `held` for operations still running. `own` is
    /// the slot the operation itself holds, if any: it is not counted against it.
    fn room(&mut self, owner: &str, now: u64, held: &Counts, own: bool) -> Result<()> {
        self.sweep(now);
        let mine = usize::from(own);
        let of_owner = self
            .entries
            .values()
            .filter(|(p, _)| p.owner == owner)
            .count()
            .saturating_add(held.owners.get(owner).copied().unwrap_or(0))
            .saturating_sub(mine);
        let total = self
            .entries
            .len()
            .saturating_add(held.total)
            .saturating_sub(mine);
        if total >= MAX_PARKED || of_owner >= MAX_PARKED_PER_OWNER || self.bytes >= MAX_PARKED_BYTES
        {
            return Err(Error::ParkedFull);
        }
        Ok(())
    }

    /// Holds a slot for an operation of `owner` that may wait, before it sends anything: an
    /// overlapping call then finds the room taken instead of failing after its requests. The
    /// slot is released when the returned [`Reservation`] is dropped or used by
    /// [`Registry::insert`].
    pub fn reserve<'n>(
        &mut self,
        holds: &'n Holds,
        owner: &str,
        now: u64,
    ) -> Result<Reservation<'n>> {
        let mut held = holds.counts();
        self.room(owner, now, &held, false)?;
        held.total = held.total.saturating_add(1);
        let n = held.owners.entry(owner.to_string()).or_insert(0);
        *n = n.saturating_add(1);
        Ok(Reservation {
            holds,
            owner: owner.to_string(),
        })
    }

    /// Keeps an operation that waits under `id`, in the slot `reservation` holds for it, if
    /// any. The slot is released either way.
    pub fn insert(
        &mut self,
        id: [u8; 16],
        parked: Parked,
        now: u64,
        holds: &Holds,
        reservation: Option<Reservation<'_>>,
    ) -> Result<()> {
        let own = reservation
            .as_ref()
            .is_some_and(|r| r.owner == parked.owner);
        {
            let held = holds.counts();
            self.room(&parked.owner, now, &held, own)?;
        }
        drop(reservation);
        let bytes = parked.bytes();
        if self.bytes.saturating_add(bytes) > MAX_PARKED_BYTES || self.entries.contains_key(&id) {
            return Err(Error::ParkedFull);
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.entries.insert(id, (parked, bytes));
        Ok(())
    }

    /// The operation that waits under `id`, unless it lapsed.
    pub fn get_mut(&mut self, id: &[u8; 16], now: u64) -> Option<&mut Parked> {
        self.sweep(now);
        self.entries.get_mut(id).map(|(p, _)| p)
    }

    /// Takes the operation that waits under `id` out.
    pub fn remove(&mut self, id: &[u8; 16]) -> Option<Parked> {
        let (parked, bytes) = self.entries.remove(id)?;
        self.bytes = self.bytes.saturating_sub(bytes);
        Some(parked)
    }

    /// Drops every operation of `owner`.
    pub fn drop_owner(&mut self, owner: &str) {
        let ids: Vec<[u8; 16]> = self
            .entries
            .iter()
            .filter(|(_, (p, _))| p.owner == owner)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.remove(&id);
        }
    }

    /// Drops the operations of `record_id` of `owner` whose caller name starts with
    /// `prefix` (the callers of one delegate).
    pub fn drop_callers(&mut self, owner: &str, record_id: &str, prefix: &str) {
        let ids: Vec<[u8; 16]> = self
            .entries
            .iter()
            .filter(|(_, (p, _))| {
                p.owner == owner && p.record.id == record_id && p.caller.starts_with(prefix)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.remove(&id);
        }
    }

    /// How many operations wait, after dropping what lapsed.
    pub fn len(&mut self, now: u64) -> usize {
        self.sweep(now);
        self.entries.len()
    }
}
