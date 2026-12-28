//! A standby reads the log of its node as it grows, and takes its place.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use engine::grant::NodeIdentity;
use engine::keys::NodePublicKey;
use engine::log::{Kept, LogSink, SignedEntry};
use engine::node::{Clock, Node};
use server::Sink;

use crate::history::{HistoryError, ObjectHistory, Version};
use crate::s3::Error;
use crate::sink::{LockedSink, entries_prefix, kept_prefix};
use crate::terms::Term;

/// Objects read side by side.
const READERS: usize = 16;
/// Objects read before what they hold is taken on.
const CHUNK: usize = 512;

/// Why a standby cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum FollowError {
    /// The bucket did not answer as it should. Trying again may help.
    #[error(transparent)]
    History(#[from] HistoryError),
    /// What the bucket holds is not the log of the node, or the node ended for good.
    #[error("the standby cannot follow the log: {0}")]
    Node(#[from] engine::Error),
}

impl From<Error> for FollowError {
    fn from(e: Error) -> Self {
        Self::History(e.into())
    }
}

/// The reader of a standby: `node` is made with the key of the node it follows
/// ([`Node::take_seat`]).
pub struct Follower<H> {
    store: Arc<H>,
    log: NodePublicKey,
}

impl<H: ObjectHistory + 'static> Follower<H> {
    /// A reader of the log of the node `log` in `store`.
    pub fn new(store: Arc<H>, log: NodePublicKey) -> Self {
        Self { store, log }
    }

    /// Has `node` take on every entry it does not know yet. Returns their number.
    pub fn catch_up<S: LogSink, C: Clock>(&self, node: &Node<S, C>) -> Result<u64, FollowError> {
        let start = node.next_entry()?;
        let prefix = entries_prefix(&self.log);
        // No object has the name of the marker, which sorts right before the one asked for.
        let mut objects = self
            .store
            .versions(&prefix, &format!("{prefix}{start:020}"))?;
        objects.sort_by(|a, b| a.key.cmp(&b.key));
        if objects.is_empty() {
            return Ok(0);
        }
        // Listed after the entries: what an entry needs was stored before it.
        let kept = kept_prefix(&self.log);
        let kept = self.store.versions(&kept, &format!("{kept}{start:020}"))?;
        for chunk in kept.chunks(CHUNK) {
            let kept: Vec<Kept> = self
                .read(chunk)?
                .iter()
                .filter_map(|body| serde_json::from_slice(body).ok())
                .collect();
            node.follow(&kept, &[])?;
        }
        for chunk in objects.chunks(CHUNK) {
            for (version, body) in chunk.iter().zip(self.read(chunk)?) {
                node.follow(&[], &entries(version, &body, node.next_entry()?)?)?;
            }
        }
        Ok(node.next_entry()?.saturating_sub(start))
    }

    /// The content of each of `versions`, in their order.
    fn read(&self, versions: &[Version]) -> Result<Vec<Vec<u8>>, Error> {
        if let [version] = versions {
            return Ok(vec![self.store.get(version)?]);
        }
        let mut read = BTreeMap::new();
        thread::scope(|scope| {
            let readers: Vec<_> = (0..READERS.min(versions.len()))
                .map(|reader| {
                    scope.spawn(move || {
                        let own = versions.iter().enumerate().skip(reader).step_by(READERS);
                        own.map(|(at, version)| Ok((at, self.store.get(version)?)))
                            .collect::<Result<Vec<_>, Error>>()
                    })
                })
                .collect();
            for reader in readers {
                let own = reader
                    .join()
                    .unwrap_or(Err(Error::Answer("an object: a reader panicked")))?;
                read.extend(own);
            }
            Ok::<_, Error>(())
        })?;
        Ok(read.into_values().collect())
    }

    /// Makes the standby `node` the node it follows: starts a new term, waits `wait`
    /// ([`crate::TERM_WAIT`], except in tests) until the node before confirms nothing more,
    /// takes on what it still wrote, and writes on, with a copy in `copy`. `sink` makes the
    /// sink of `node` of a [`LockedSink`]. `standby` is the identity it was admitted under.
    ///
    /// After an error the node before stays stopped if the term began; try again.
    pub fn take_place<S: LogSink, C: Clock, I: Sink + 'static>(
        &self,
        node: &Node<S, C>,
        standby: &NodeIdentity,
        copy: I,
        wait: Duration,
        sink: impl FnOnce(LockedSink<I>) -> S,
    ) -> Result<(), FollowError> {
        // Most of what there is, before the node before is stopped.
        self.catch_up(node)?;
        let term = Term::start(self.store.as_ref(), &self.log)?;
        thread::sleep(wait);
        self.catch_up(node)?;
        let store: Arc<dyn ObjectHistory> = Arc::clone(&self.store) as _;
        let locked = LockedSink::resume(store, self.log, copy, None, term, true)?;
        node.take_place(sink(locked), standby)?;
        Ok(())
    }
}

/// The entries of one object, from entry `next` on.
fn entries(version: &Version, body: &[u8], next: u64) -> Result<Vec<SignedEntry>, HistoryError> {
    let mut entries = Vec::new();
    for line in body.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        let entry: SignedEntry =
            serde_json::from_slice(line).map_err(|_| HistoryError::Malformed {
                key: version.key.clone(),
            })?;
        // Another version of an object holds the same entries again.
        if entry.seq() >= next {
            entries.push(entry);
        }
    }
    Ok(entries)
}
