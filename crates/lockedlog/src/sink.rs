//! The log sink: entries wait in a queue, and one writer stores all that wait in one object.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use engine::keys::NodePublicKey;
use engine::log::{Kept, KeyRecord, LogSink, OwnerCopy, Receipt, SignedEntry};
use server::Sink;

use crate::history::ObjectHistory;
use crate::s3::{Error, Lock};
use crate::terms::Term;

/// Most entries of one object.
pub const MAX_BATCH_ENTRIES: usize = 1024;
/// Bytes of entries after which an object takes no further one: 4 MiB.
pub const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Most entries that wait. A further one waits for room, then fails.
pub const MAX_QUEUED: usize = 8192;
/// How long an act waits for its entry to be stored.
pub(crate) const CONFIRM_TIMEOUT: Duration = Duration::from_secs(15);
/// The pause after a failed write; it doubles up to [`MAX_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_millis(500);
const MAX_PAUSE: Duration = Duration::from_secs(15);
/// Owner copies written side by side: a hand-over brings one for every owner.
const COPY_WRITERS: usize = 16;

enum Item {
    Entry(Box<SignedEntry>),
    /// Stored before any entry that was queued after it is confirmed, without a lock, under
    /// this name.
    Aside(String, Vec<u8>),
}

#[derive(Default)]
struct Queue {
    waiting: VecDeque<Item>,
    /// Entries taken since the start.
    taken: u64,
    /// Entries stored since the start.
    stored: u64,
    /// The last entry stored.
    last: Option<SignedEntry>,
    /// A standby may take the place of this node: before entries are confirmed, the writer
    /// asks whether one did.
    guarded: bool,
    /// The last write failed: entries wait for the writer to try again, acts do not.
    failing: bool,
    closed: bool,
    /// Another node of the same key writes this log now: nothing more is stored.
    replaced: bool,
}

struct Shared<I> {
    queue: Mutex<Queue>,
    changed: Condvar,
    /// The copy of the log the host keeps, and the only place of the key records.
    copy: Mutex<I>,
}

impl<I> Shared<I> {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn copy(&self) -> MutexGuard<'_, I> {
        self.copy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, queue: MutexGuard<'a, Queue>, time: Duration) -> MutexGuard<'a, Queue> {
        self.changed
            .wait_timeout(queue, time)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    /// Waits until `ready` holds. `Err` when a write fails first, or after `CONFIRM_TIMEOUT`.
    fn until(&self, ready: impl Fn(&Queue) -> bool) -> engine::Result<MutexGuard<'_, Queue>> {
        let deadline = Instant::now() + CONFIRM_TIMEOUT;
        let mut queue = self.queue();
        loop {
            if ready(&queue) {
                return Ok(queue);
            }
            if queue.replaced {
                return Err(engine::Error::HandedOver);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if queue.failing || queue.closed || left.is_zero() {
                return Err(engine::Error::LogUnconfirmed);
            }
            queue = self.wait(queue, left);
        }
    }
}

pub(crate) fn node_prefix(node: &NodePublicKey) -> String {
    format!("nodes/{}", node.to_b64())
}

/// What the keys of the entries of `node` start with; the sequence number of the first entry
/// of the object follows, in 20 digits.
pub(crate) fn entries_prefix(node: &NodePublicKey) -> String {
    format!("{}/entries/", node_prefix(node))
}

/// What the names of the things kept for a standby start with; the entry they were kept at
/// follows, in 20 digits.
pub(crate) fn kept_prefix(node: &NodePublicKey) -> String {
    format!("{}/kept/", node_prefix(node))
}

/// The [`Sink`] of a node whose log is stored in an [`ObjectStore`](crate::ObjectStore) under Object Lock, with a
/// copy in `I` (the log file of the host) for the operator's tools.
///
/// It never drops an entry it took: while the store fails, the writer goes on with the same
/// entries, acts fail and no new entry is taken. An entry is confirmed once the store and the
/// copy both have it.
///
/// An object of entries is only written where there is none. When another node of the same key
/// wrote there first, this one took no part in the log since: it confirms nothing more
/// ([`engine::Error::HandedOver`]).
pub struct LockedSink<I> {
    shared: Arc<Shared<I>>,
    node: NodePublicKey,
}

impl<I: Sink + 'static> LockedSink<I> {
    /// The sink of the new node `node`. It stores a first locked object, so a bucket without
    /// Object Lock, or one the credentials do not reach, fails here and not at the first act.
    pub fn start(
        store: Arc<dyn ObjectHistory>,
        node: NodePublicKey,
        copy: I,
    ) -> Result<Self, Error> {
        Self::resume(store, node, copy, None, Term::FIRST, false)
    }

    /// The sink of a node that starts again: `last` is the last entry of its log, after the
    /// entries only the bucket had were added ([`crate::resume`]).
    pub(crate) fn resume(
        store: Arc<dyn ObjectHistory>,
        node: NodePublicKey,
        copy: I,
        last: Option<SignedEntry>,
        term: Term,
        guarded: bool,
    ) -> Result<Self, Error> {
        let prefix = node_prefix(&node);
        let about = serde_json::json!({ "log_key": node }).to_string();
        store.put(
            &format!("{prefix}/node.json"),
            about.as_bytes(),
            Lock::Compliance,
        )?;
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue {
                last,
                guarded,
                ..Queue::default()
            }),
            changed: Condvar::new(),
            copy: Mutex::new(copy),
        });
        let writer = Arc::clone(&shared);
        thread::Builder::new()
            .name("locked-log".into())
            .spawn(move || run(&writer, store.as_ref(), &node, term))
            .map_err(|_| Error::Transport(engine::Error::LogUnconfirmed))?;
        Ok(Self { shared, node })
    }
}

impl<I> Drop for LockedSink<I> {
    fn drop(&mut self) {
        self.shared.queue().closed = true;
        self.shared.changed.notify_all();
    }
}

impl<I: Sink + 'static> LogSink for LockedSink<I> {
    fn append(&mut self, entry: &SignedEntry) -> engine::Result<()> {
        self.write(entry)?.wait()
    }

    fn put_key(&mut self, key: &KeyRecord) -> engine::Result<()> {
        self.shared.copy().put_key(key)
    }

    fn put_owner_copy(&mut self, copy: &OwnerCopy) -> engine::Result<()> {
        let name = engine::encoding::to_b64(&copy.name);
        self.push_aside(
            format!("{}/owners/{name}.json", node_prefix(&self.node)),
            copy,
        )
    }

    fn keep(&mut self, kept: &Kept) -> engine::Result<()> {
        let prefix = kept_prefix(&self.node);
        self.push_aside(
            format!("{prefix}{:020}/{}.json", kept.at, kept.name()),
            kept,
        )?;
        self.shared.queue().guarded = true;
        Ok(())
    }

    fn write(&mut self, entry: &SignedEntry) -> engine::Result<Receipt> {
        let number = self.push(Item::Entry(Box::new(entry.clone())))?;
        Ok(self.receipt(number))
    }

    fn settled(&self) -> Receipt {
        let taken = self.shared.queue().taken;
        self.receipt(taken)
    }
}

impl<I: Sink + 'static> LockedSink<I> {
    fn push_aside<T: serde::Serialize>(&self, name: String, value: &T) -> engine::Result<()> {
        let body = serde_json::to_vec(value).map_err(|_| engine::Error::Encoding)?;
        self.push(Item::Aside(name, body)).map(|_| ())
    }

    /// Queues an item; returns the entries taken so far. An item that is refused was not taken.
    fn push(&self, item: Item) -> engine::Result<u64> {
        let mut queue = self
            .shared
            .until(|q| !q.failing && !q.closed && q.waiting.len() < MAX_QUEUED)?;
        if matches!(item, Item::Entry(_)) {
            queue.taken = queue.taken.saturating_add(1);
        }
        queue.waiting.push_back(item);
        let taken = queue.taken;
        drop(queue);
        self.shared.changed.notify_all();
        Ok(taken)
    }

    fn receipt(&self, number: u64) -> Receipt {
        let shared = Arc::clone(&self.shared);
        Receipt::pending(move || shared.until(|q| q.stored >= number).map(|_| ()))
    }
}

impl<I: Sink + 'static> Sink for LockedSink<I> {
    fn confirmed(&self) -> u64 {
        self.shared.queue().taken
    }

    fn stored(&mut self) -> Option<Option<SignedEntry>> {
        let queue = self.shared.queue();
        (!queue.failing && queue.stored == queue.taken).then(|| queue.last.clone())
    }
}

/// What the writer stores next: it stays in the queue until all of it is stored.
#[derive(Default)]
struct Batch {
    items: usize,
    asides: Vec<(String, Vec<u8>)>,
    guarded: bool,
    /// Asked, after the last write of the entries started, that no other node took the place.
    in_place: bool,
    entries: Vec<SignedEntry>,
    body: Vec<u8>,
    /// The entries are in the store.
    locked: bool,
    /// Entries the copy has.
    copied: usize,
    /// The last write to the copy failed: it may have the entry.
    unsure: bool,
}

impl Batch {
    fn of(queue: &Queue) -> Result<Self, String> {
        let mut batch = Self {
            guarded: queue.guarded,
            ..Self::default()
        };
        for item in &queue.waiting {
            if batch.entries.len() >= MAX_BATCH_ENTRIES || batch.body.len() >= MAX_BATCH_BYTES {
                break;
            }
            match item {
                Item::Aside(name, body) => batch.asides.push((name.clone(), body.clone())),
                Item::Entry(entry) => {
                    serde_json::to_writer(&mut batch.body, entry).map_err(|e| e.to_string())?;
                    batch.body.push(b'\n');
                    batch.entries.push((**entry).clone());
                }
            }
            batch.items = batch.items.saturating_add(1);
        }
        Ok(batch)
    }

    /// Stores what is not stored yet.
    fn store<I: Sink>(
        &mut self,
        store: &dyn ObjectHistory,
        node: &NodePublicKey,
        term: Term,
        copy: &Shared<I>,
    ) -> Result<(), Failed> {
        while !self.asides.is_empty() {
            let from = self.asides.len().saturating_sub(COPY_WRITERS);
            put_asides(store, self.asides.get(from..).unwrap_or_default())
                .map_err(Failed::Again)?;
            self.asides.truncate(from);
        }
        if let Some(first) = self.entries.first() {
            let key = format!("{}{:020}.jsonl", entries_prefix(node), first.seq());
            self.lock_entries(store, node, term, &key)?;
        }
        let mut copy = copy.copy();
        while let Some(entry) = self.entries.get(self.copied) {
            let there = self.unsure && copy.stored().flatten().as_ref() == Some(entry);
            if !there && let Err(e) = copy.append(entry) {
                self.unsure = true;
                return Err(Failed::Again(format!(
                    "the host did not keep its copy: {e}"
                )));
            }
            self.unsure = false;
            self.copied = self.copied.saturating_add(1);
        }
        Ok(())
    }

    /// Stores the entries, and at the same time asks whether another node took the place of
    /// this one. A write that must be repeated is asked for again.
    fn lock_entries(
        &mut self,
        store: &dyn ObjectHistory,
        node: &NodePublicKey,
        term: Term,
        key: &str,
    ) -> Result<(), Failed> {
        if self.locked && self.in_place {
            return Ok(());
        }
        let (locked, body) = (self.locked, self.body.as_slice());
        let write = || match locked {
            true => Ok(true),
            false => create(store, key, body),
        };
        let (written, newer) = if self.guarded {
            thread::scope(|scope| {
                let asked = scope.spawn(|| term.is_over(store, node));
                let written = write();
                let newer = asked
                    .join()
                    .unwrap_or(Err(Error::Answer("a listing of terms")));
                (written, newer)
            })
        } else {
            (write(), Ok(false))
        };
        self.locked = match written {
            Ok(true) => true,
            Ok(false) => return Err(Failed::Replaced),
            Err(e) => return Err(Failed::Again(e.to_string())),
        };
        match newer {
            Ok(false) => self.in_place = true,
            Ok(true) => return Err(Failed::Replaced),
            Err(e) => return Err(Failed::Again(e.to_string())),
        }
        Ok(())
    }
}

/// Why a batch is not stored.
enum Failed {
    /// It is worth another try.
    Again(String),
    /// Another node writes the log now.
    Replaced,
}

/// Stores the entries `body` as the object `key`. `Ok(false)` when another node of the same key
/// stored others there.
fn create(store: &dyn ObjectHistory, key: &str, body: &[u8]) -> Result<bool, Error> {
    if store.create(key, body)? {
        return Ok(true);
    }
    // An earlier write of this very object, whose answer was lost, or somebody else's.
    // The marker of a listing must be under its prefix: not every S3 server takes another.
    let name = key.strip_suffix(".jsonl").unwrap_or(key);
    let versions = store.versions(name, name)?;
    for version in &versions {
        if store.get(version)? != body {
            return Ok(false);
        }
    }
    if versions.is_empty() {
        return Err(Error::Answer("the object it says there is"));
    }
    Ok(true)
}

fn put_asides(store: &dyn ObjectHistory, asides: &[(String, Vec<u8>)]) -> Result<(), String> {
    let put = |(name, body): &(String, Vec<u8>)| {
        store.put(name, body, Lock::None).map_err(|e| e.to_string())
    };
    if let [aside] = asides {
        return put(aside);
    }
    thread::scope(|scope| {
        let writers: Vec<_> = asides
            .iter()
            .map(|aside| scope.spawn(move || put(aside)))
            .collect();
        writers.into_iter().try_for_each(|writer| {
            writer
                .join()
                .unwrap_or_else(|_| Err("a writer panicked".into()))
        })
    })
}

/// The writer: ends when the sink is dropped and nothing waits, or the store fails then.
fn run<I: Sink>(shared: &Shared<I>, store: &dyn ObjectHistory, node: &NodePublicKey, term: Term) {
    loop {
        let mut queue = shared.queue();
        while queue.waiting.is_empty() {
            if queue.closed {
                return;
            }
            queue = shared.wait(queue, MAX_PAUSE);
        }
        let batch = Batch::of(&queue);
        drop(queue);
        let mut pause = FIRST_PAUSE;
        let mut batch = match batch {
            Ok(batch) => batch,
            Err(e) => {
                // No entry fails to encode; the node stops taking acts if one does.
                eprintln!("error: a log entry cannot be encoded: {e}");
                shared.queue().closed = true;
                shared.changed.notify_all();
                return;
            }
        };
        while let Err(failed) = batch.store(store, node, term, shared) {
            let e = match failed {
                Failed::Again(e) => e,
                Failed::Replaced => {
                    eprintln!(
                        "error: another node took the place of this one: it takes no act any more"
                    );
                    shared.queue().replaced = true;
                    shared.changed.notify_all();
                    return;
                }
            };
            eprintln!("error: log entries are not stored, trying again: {e}");
            let mut queue = shared.queue();
            queue.failing = true;
            shared.changed.notify_all();
            let again = Instant::now() + pause;
            loop {
                if queue.closed {
                    return;
                }
                let left = again.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                queue = shared.wait(queue, left);
            }
            pause = pause.saturating_mul(2).min(MAX_PAUSE);
        }
        let mut queue = shared.queue();
        queue.waiting.drain(..batch.items);
        queue.stored = queue
            .stored
            .saturating_add(u64::try_from(batch.entries.len()).unwrap_or(u64::MAX));
        if let Some(last) = batch.entries.pop() {
            queue.last = Some(last);
        }
        queue.failing = false;
        drop(queue);
        shared.changed.notify_all();
    }
}
