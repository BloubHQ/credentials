//! A standby takes the place of a node that stopped without a hand-over (`docs/design.md`,
//! section 10).
//!
//! A [hand-over](super::HandOver) needs the old node to be alive. For the day it is not, a
//! node admits a standby beforehand: another enclave of the same image, on another instance,
//! that gets the key of the node sealed to its own ([`Node::admit_standby`],
//! [`Node::take_seat`]). From then on the node keeps, next to its log, what a reader of the log
//! alone would lack: the owners' log keys and the user keys of its grants, sealed under its own
//! state key ([`Kept`]). The standby follows both ([`Node::follow`]), so it knows every floor,
//! device, limit, payment and idempotency key as the node does, and takes no act.
//!
//! When it [takes the place](Node::take_place) of the node, it *is* the node: the same keys, so
//! owners grant nothing again and callers sign as before. That only one of the two acts is not
//! decided here: the sink must refuse the entries of the one whose place was taken (crate
//! `lockedlog` does).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{Clock, Grant, Node, State};
use crate::encoding::{b64_vec, canonical};
use crate::grant::NodeIdentity;
use crate::keys::{NodeKey, UserKey};
use crate::log::{Event, Kept, KeptItem, LogSink, SignedEntry};
use crate::{Error, Result};

const SEAT_INFO: &[u8] = b"credentials standby seat/v1";
const SEAT_DOMAIN: &[u8] = b"standby-seat/v1\0";
/// What the state key seals the grants for a standby as.
const KEPT_GRANT: &str = "kept-grant";

/// Most standbys a node remembers: one more takes the place of the oldest, which the node then
/// treats as new if it comes again.
pub const MAX_STANDBYS: usize = 8;

fn invalid(rule: &'static str) -> Error {
    Error::HandOverInvalid { rule }
}

/// The key of a node, sealed to a standby it admitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seat {
    /// The encapsulated key of HPKE.
    #[serde(with = "b64_vec")]
    pub enc: Vec<u8>,
    /// The node key, encrypted to the standby.
    #[serde(with = "b64_vec")]
    pub ciphertext: Vec<u8>,
}

#[derive(Serialize)]
struct SeatHeader<'a> {
    node: &'a NodeIdentity,
    standby: &'a NodeIdentity,
}

fn seat_aad(node: &NodeIdentity, standby: &NodeIdentity) -> Result<Vec<u8>> {
    canonical(SEAT_DOMAIN, &SeatHeader { node, standby })
}

/// The user key of a grant, as the node keeps it for a standby.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct KeptGrant {
    owner: String,
    user_key: [u8; 32],
    expires_ms: u64,
    nodes: u32,
}

/// What a node knows of standbys.
#[derive(Default)]
pub(super) struct Standbys {
    /// The ones it admitted: with any, it keeps what a standby needs.
    admitted: Vec<NodeIdentity>,
    /// On a standby: the grants read and not yet met in the log, by the number of their entry.
    waiting: std::collections::HashMap<u64, KeptGrant>,
}

impl Standbys {
    pub(super) fn admit(&mut self, standby: NodeIdentity) {
        if !self.admitted.contains(&standby) {
            if self.admitted.len() >= MAX_STANDBYS {
                self.admitted.remove(0);
            }
            self.admitted.push(standby);
        }
    }

    /// `standby` is the node now.
    pub(super) fn took_place(&mut self, standby: &NodeIdentity) {
        self.admitted.retain(|s| s != standby);
    }
}

impl<S: LogSink> State<S> {
    /// Has the sink keep the grant whose entry is `seq`, if a standby follows this node and
    /// the owner lets its grant move.
    pub(super) fn keep_grant(
        &mut self,
        key: &crate::limits::StateKey,
        owner: &str,
        grant: &Grant,
    ) -> Result<()> {
        if self.standbys.admitted.is_empty() || !grant.allow_successor {
            return Ok(());
        }
        let kept = KeptGrant {
            owner: owner.to_string(),
            user_key: *grant.user_key.to_bytes(),
            expires_ms: grant.expires_ms,
            nodes: grant.nodes,
        };
        let sealed = key.seal("", &grant.seq.to_string(), KEPT_GRANT, &kept)?;
        self.sink.keep(&Kept {
            at: self.log.len(),
            item: KeptItem::Grant {
                seq: grant.seq,
                sealed,
            },
        })
    }

    /// On a standby: takes the grant of the entry `seq`, when the node kept it. The owner's
    /// grant before it ended either way.
    pub(super) fn follow_grant(&mut self, owner: &str, seq: u64) {
        self.grants.remove(owner);
        let Some(kept) = self.standbys.waiting.remove(&seq) else {
            return;
        };
        if kept.owner == owner {
            let mut bytes = kept.user_key;
            self.grants.insert(
                owner.to_string(),
                Grant {
                    user_key: std::sync::Arc::new(UserKey::from_bytes(&mut bytes)),
                    expires_ms: kept.expires_ms,
                    allow_successor: true,
                    nodes: kept.nodes,
                    seq,
                },
            );
        }
    }
}

impl<S: LogSink, C: Clock> Node<S, C> {
    /// Admits `standby`, which may take the place of this node from now on: keeps what it
    /// needs, writes an [`Event::Standby`] entry, and returns the key of this node sealed to
    /// it. Call it only after the hand-over protocol checked that `standby` is an enclave of
    /// the image of this node (crate `continuity` does).
    ///
    /// Grants whose owners did not allow a successor are not kept. Called again with the same
    /// standby it only seals the key again.
    pub fn admit_standby(&self, standby: &NodeIdentity) -> Result<Seat> {
        let now = self.now()?;
        if standby.log_key == self.public || standby.seal_key == self.identity.seal_key {
            return Err(invalid("a node is not its own standby"));
        }
        if self.identity.log_bucket.is_none() || standby.log_bucket != self.identity.log_bucket {
            return Err(invalid("a standby reads the log in a bucket both use"));
        }
        let mut guard = self.lock()?;
        let state = &mut *guard;
        if state.handed_over.is_some() {
            return Err(Error::HandedOver);
        }
        if !state.standbys.admitted.contains(standby) {
            if state.standbys.admitted.is_empty() {
                state.keep_all(&self.state_key, *standby)?;
            }
            state.commit(
                now,
                ("", "", ""),
                Event::Standby {
                    standby: Box::new(*standby),
                },
            )?;
            state.standbys.admit(*standby);
        }
        let key = state.log.node_key().to_bytes();
        let aad = seat_aad(&self.identity, standby)?;
        let (enc, ciphertext) =
            crate::grant::seal_to(&standby.seal_key, SEAT_INFO, &aad, key.as_slice())?;
        Ok(Seat { enc, ciphertext })
    }

    /// On the standby, a node that only lends its keys to the protocol: opens the seat `node`
    /// gave it, and returns the key of `node`.
    pub fn take_seat(&self, node: &NodeIdentity, seat: &Seat) -> Result<NodeKey> {
        let aad = seat_aad(node, &self.identity)?;
        let plain = self
            .seal
            .open(SEAT_INFO, &aad, &seat.enc, &seat.ciphertext)
            .ok_or(invalid("the seat is not sealed to this standby"))?;
        let mut bytes = Zeroizing::new(
            <[u8; 32]>::try_from(plain.as_slice())
                .map_err(|_| invalid("the seat holds no node key"))?,
        );
        let key = NodeKey::from_bytes(&mut bytes);
        if key.public() != node.log_key {
            return Err(invalid("the seat holds the key of another node"));
        }
        Ok(key)
    }

    /// On a standby, a [`Node`] made with the key of the node it follows: takes on the next
    /// `entries` of the log of that node, and what the node `kept` up to them. Every entry is
    /// verified as part of the chain first. After an error the standby is of no use any more.
    /// What was `kept` and does not open is passed over: others may write there too.
    pub fn follow(&self, kept: &[Kept], entries: &[SignedEntry]) -> Result<()> {
        let mut guard = self.lock()?;
        let state = &mut *guard;
        for kept in kept {
            match &kept.item {
                KeptItem::Key(record) => {
                    let _ = state.log.follow_key(record);
                }
                KeptItem::Grant { seq, sealed } => {
                    // One of an entry already met is read again: its place in time is over.
                    let label = seq.to_string();
                    if *seq >= state.log.len()
                        && let Ok(grant) = self.state_key.open("", &label, KEPT_GRANT, sealed)
                    {
                        state.standbys.waiting.insert(*seq, grant);
                    }
                }
            }
        }
        for signed in entries {
            let entry = state.log.follow(signed)?;
            self.replay(state, signed, &entry)?;
        }
        Ok(())
    }

    /// The number of the next entry a standby [follows](Node::follow).
    pub fn next_entry(&self) -> Result<u64> {
        Ok(self.lock()?.log.len())
    }

    /// Makes a standby the node: `sink` stores the entries from now on, the first of which
    /// says that `standby` (the identity it was admitted under) took the place. Call it once
    /// the sink refuses the entries of the node before, and every entry stored was
    /// [followed](Node::follow).
    ///
    /// Like after a restart, a grant, a call or an approval signed before this moment is
    /// refused: the node before may have run it.
    pub fn take_place(&self, sink: S, standby: &NodeIdentity) -> Result<()> {
        let now = self.now()?;
        let mut state = self.lock()?;
        state.standbys.waiting.clear();
        state.sink = sink;
        state.started_ms = now.saturating_add(1);
        state.commit(
            now,
            ("", "", ""),
            Event::TookPlace {
                standby: Box::new(*standby),
            },
        )?;
        state.standbys.took_place(standby);
        Ok(())
    }
}

impl<S: LogSink> State<S> {
    /// Keeps what the log had before the first standby.
    fn keep_all(&mut self, key: &crate::limits::StateKey, first: NodeIdentity) -> Result<()> {
        self.log.keep_keys(&mut self.sink)?;
        self.standbys.admit(first);
        let owners: Vec<String> = self.grants.keys().cloned().collect();
        let mut kept = Ok(());
        for owner in owners {
            if let Some(grant) = self.grants.remove(&owner) {
                kept = kept.and_then(|()| self.keep_grant(key, &owner, &grant));
                self.grants.insert(owner, grant);
            }
        }
        // Not admitted unless all is kept: the caller tries again from the start.
        self.standbys.admitted.clear();
        kept
    }
}
