//! Reads the entries back that a node stored, when it starts again with the same key.
//!
//! The files a node resumes from are the operator's, who can put an older copy of them back:
//! a node that believed it would have forgotten revocations and record floors. The bucket
//! cannot be put back: locked versions stay, and an entry was there before its act. So a node
//! that resumes asks the bucket what comes after the end of its files ([`missing`]).

use std::sync::Arc;

use engine::keys::NodePublicKey;
use engine::log::{ChainVerifier, Event, SignedEntry};
use server::Sink;

use crate::s3::{Error, ObjectStore};
use crate::sink::{LockedSink, MAX_BATCH_ENTRIES, entries_prefix};
use crate::terms::Term;

/// One version of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// The key.
    pub key: String,
    /// The version id.
    pub id: String,
}

/// A store whose locked versions can be read back.
pub trait ObjectHistory: ObjectStore {
    /// Every version of every object under `prefix` whose key sorts after `after`, in any
    /// order. Versions hidden by a delete marker are among them.
    fn versions(&self, prefix: &str, after: &str) -> Result<Vec<Version>, Error>;

    /// The content of one version.
    fn get(&self, version: &Version) -> Result<Vec<u8>, Error>;
}

/// Why a node does not resume.
#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    /// The bucket did not answer: whether the files are whole is not known.
    #[error("the log bucket cannot be read, so the log may be an older copy: {0}")]
    Unknown(#[from] Error),
    /// An object is not entries.
    #[error("{key} in the log bucket does not hold log entries")]
    Malformed {
        /// The object.
        key: String,
    },
    /// The bucket and the files disagree on an entry.
    #[error(
        "the log bucket holds another entry {seq} than the log: the log was changed, or two \
         nodes ran with this key. Start a new node with a new key"
    )]
    Fork {
        /// The sequence number.
        seq: u64,
    },
    /// Entries between the files and the bucket are in neither.
    #[error("entry {seq} is neither in the log nor in the log bucket")]
    Gap {
        /// The first sequence number that is missing.
        seq: u64,
    },
    /// What the bucket holds does not continue the log of the files.
    #[error("the entries of the log bucket do not continue the log: {0}")]
    Chain(engine::Error),
    /// The files did not take an entry of the bucket.
    #[error("the log did not take an entry of the log bucket: {0}")]
    Copy(engine::Error),
}

/// The sink of the node `node` that starts again with `entries`, all entries of its files
/// `copy`. What only the bucket has is added to both first: the files were an older copy, or
/// the program ended between the two writes. The number of entries added is returned.
pub fn resume<I: Sink + 'static>(
    store: Arc<impl ObjectHistory + 'static>,
    node: NodePublicKey,
    mut copy: I,
    entries: &mut Vec<SignedEntry>,
) -> Result<(LockedSink<I>, usize), HistoryError> {
    let added = missing(store.as_ref(), &node, entries)?;
    let count = added.len();
    if count > 0 {
        let mut chain = ChainVerifier::new(node);
        for entry in entries.iter().chain(&added) {
            chain.push(entry).map_err(HistoryError::Chain)?;
        }
        for entry in &added {
            copy.append(entry).map_err(HistoryError::Copy)?;
        }
        entries.extend(added);
    }
    let term = Term::newest(store.as_ref(), &node)?;
    // A standby may still take the place of a node that admitted one.
    let guarded = entries
        .iter()
        .filter_map(SignedEntry::open_content)
        .any(|content| matches!(content.event, Event::Standby { .. }));
    let sink = LockedSink::resume(store, node, copy, entries.last().cloned(), term, guarded)?;
    Ok((sink, count))
}

/// The entries of `node` that the bucket holds and `held`, the entries of its files from
/// sequence number 0, lacks. None when the files are whole. Nothing is verified yet.
fn missing(
    store: &dyn ObjectHistory,
    node: &NodePublicKey,
    held: &[SignedEntry],
) -> Result<Vec<SignedEntry>, HistoryError> {
    let prefix = entries_prefix(node);
    // An object is named by its first entry and holds at most MAX_BATCH_ENTRIES: the one with
    // the last entry held is not older than this. The marker is no key itself, so it does not
    // matter whether a listing includes its marker.
    let from = held.len().saturating_sub(MAX_BATCH_ENTRIES);
    let mut found: Vec<SignedEntry> = Vec::new();
    let mut versions = store.versions(&prefix, &format!("{prefix}{from:020}"))?;
    // The keys sort as the entries do; S3 does not document the order it lists them in.
    versions.sort_by(|a, b| a.key.cmp(&b.key));
    for version in versions {
        let malformed = || HistoryError::Malformed {
            key: version.key.clone(),
        };
        for line in store.get(&version)?.split(|b| *b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let entry: SignedEntry = serde_json::from_slice(line).map_err(|_| malformed())?;
            let seq = entry.seq();
            let index = usize::try_from(seq).map_err(|_| malformed())?;
            let next = held.len().saturating_add(found.len());
            let known = held
                .get(index)
                .or_else(|| found.get(index.checked_sub(held.len())?));
            match known {
                // An erased body leaves the hash as it was.
                Some(known) => {
                    if known.hash().ok() != Some(entry.hash().map_err(|_| malformed())?) {
                        return Err(HistoryError::Fork { seq });
                    }
                }
                None if index == next => found.push(entry),
                None => {
                    return Err(HistoryError::Gap {
                        seq: u64::try_from(next).unwrap_or(u64::MAX),
                    });
                }
            }
        }
    }
    Ok(found)
}
