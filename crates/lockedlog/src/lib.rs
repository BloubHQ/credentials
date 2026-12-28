//! The log of a node in Amazon S3 under Object Lock.
//!
//! A node with a [`LogBucket`](engine::grant::LogBucket) stores every log entry there before
//! the act the entry describes, in compliance mode for [`RETENTION_DAYS`] days: until then
//! nobody deletes the object version or shortens its retention, not even the root user of the
//! AWS account. TLS to S3 ends inside the node, so the host that carries the bytes cannot
//! answer in its place, and the bucket is part of the attested identity of the node
//! ([`NodeIdentity::log_bucket`](engine::grant::NodeIdentity::log_bucket)), so an owner knows
//! where the entries are before it grants.
//!
//! - [`Bucket`] writes objects ([`s3`]), signed with the credentials of the operator ([`aws`]).
//!   The credentials decide only whether the node may write: where it writes, what, and for how
//!   long is fixed by this code and the identity.
//! - [`LockedSink`] is the [`Sink`](server::Sink) of the node: one writer stores the entries
//!   that wait, together, in one object.
//! - [`resume`] reads back what a node that starts again with the same key lacks in its
//!   files, so an older copy of them does not bring back what was revoked. An enclave never
//!   does this: it is a new node with a new key at every start, or a standby.
//!
//! - [`Follower`] reads the log for a standby and lets it take the place of its node
//!   ([`engine::node::Node::admit_standby`]).
//! - [`Stops`] keeps what owners took back where every node of the bucket finds it.
//!
//! `stops/<name of the owner>/...` are the revocations and withdrawn devices, locked
//! ([`engine::stops`]). What is under `nodes/<log key of the node>/` in the bucket:
//!
//! - `node.json`: written at the start, locked. A node that cannot write it does not start.
//! - `entries/<sequence number of the first entry, 20 digits>.jsonl`: entries, one JSON object
//!   per line, locked. A write that was repeated leaves versions with the same content.
//! - `kept/<sequence number, 20 digits>/<name>.json`: what a standby needs besides the log,
//!   sealed under the key of the node, not locked. Only of a node with a standby.
//! - `terms/<number, 20 digits>.json`: one for each time a standby took the place, locked.
//! - `owners/<name>.json`: the log key of an owner, sealed to the owner
//!   ([`OwnerCopy`](engine::log::OwnerCopy)), **not** locked: deleting it, and the user key,
//!   makes the owner's entries unreadable for good, while the chain still verifies.
//!
//! Adapted from pickle-com/credential-enclave (`enclave/src/store.rs`, Apache-2.0): the headers
//! of a write, the rule that only the status 200 of a write confirms it, and the date and
//! signature code.

pub mod aws;
mod follow;
mod history;
pub mod s3;
mod sink;
mod stops;
mod terms;

pub use aws::Credentials;
pub use follow::{FollowError, Follower};
pub use history::{HistoryError, ObjectHistory, Version, resume};
pub use s3::{Bucket, Error, Lock, ObjectStore, RETENTION_DAYS};
pub use sink::{LockedSink, MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, MAX_QUEUED};
pub use stops::Stops;
pub use terms::{TERM_WAIT, Term};
