//! What a node does about the [stops](crate::stops) of its owners.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::{Clock, Node, State, delegate};
use crate::grant::LogBucketId;
use crate::keys::{DevicePublicKey, UserKey};
use crate::log::{Event, LogSink, SealedDetail};
use crate::stops::{Stop, StopKeys, StopStore, What, highest};
use crate::{Error, Result};

/// The sealing label of [`Watch`] in the log.
const WATCH: &str = "stops";

/// How a node finds the stops of an owner, and the last one it knows of.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Watch {
    keys: StopKeys,
    seen: u64,
    /// The store `seen` counts in.
    store: Option<LogBucketId>,
}

/// The stops a node found when it took a grant.
pub(super) struct Found {
    keys: StopKeys,
    stops: Vec<Stop>,
}

impl<S: LogSink> State<S> {
    /// Does what `stops` say that this node did not know of. Every one is done even when the
    /// log fails: the error is of the first entry that was not stored.
    fn stop(&mut self, owner: &str, stops: &[Stop], now: u64) -> Result<()> {
        let watch = |s: &Self| s.owners.get(owner).and_then(|o| o.watch.clone());
        let seen = watch(self).map_or(0, |w| w.seen);
        let mut result = Ok(());
        for stop in stops.iter().filter(|s| s.number > seen) {
            let event = match stop.what {
                What::Everything => Event::Revoke {
                    issued_ms: stop.issued_ms,
                    device: stop.by,
                    stop: Some(stop.number),
                },
                What::Device(device) => Event::Retire {
                    device,
                    issued_ms: stop.issued_ms,
                    by: Some(stop.by),
                    stop: Some(stop.number),
                },
            };
            let logged = self.commit(now, (owner, "", ""), event).map(|_| ());
            result = result.and(logged);
            match stop.what {
                What::Everything => self.end_grant(owner, now),
                What::Device(device) => self.withdraw(owner, &device, Some(stop.by)),
            }
            self.issued(owner, stop.issued_ms);
            self.stop_seen(owner, stop.number);
        }
        result
    }

    /// Takes back the user key of `owner`, and all that was opened or handed on with it.
    pub(super) fn end_grant(&mut self, owner: &str, now: u64) {
        self.grants.remove(owner);
        // Delegations end with it: a revocation takes back every key of the owner.
        delegate::bury_owner(self, owner, now);
        // Operations that wait hold values opened under the key just taken back.
        self.parked.drop_owner(owner);
        self.repeats.drop_answers(owner);
    }

    /// Withdraws `device`. Where the node knew no other device of the owner, `by`, which
    /// withdrew it, takes its place: with none, the next one to come would be trusted.
    pub(super) fn withdraw(
        &mut self,
        owner: &str,
        device: &DevicePublicKey,
        by: Option<DevicePublicKey>,
    ) {
        self.forget_device(owner, device);
        if let Some(by) = by
            && self.devices(owner).is_empty()
        {
            self.know_device(owner, by);
        }
    }

    pub(super) fn stop_seen(&mut self, owner: &str, number: u64) {
        if let Some(watch) = self.owners.get_mut(owner).and_then(|o| o.watch.as_mut()) {
            watch.seen = watch.seen.max(number);
        }
    }

    /// Refuses a grant that `found` ends already, then does what else `found` says.
    pub(super) fn stops_before_grant(
        &mut self,
        owner: &str,
        found: &Found,
        (device, issued_ms): (&DevicePublicKey, u64),
        now: u64,
    ) -> Result<()> {
        let known = self
            .owners
            .get(owner)
            .and_then(|o| o.watch.as_ref())
            .filter(|w| w.keys == found.keys)
            .map_or(0, |w| w.seen);
        let new: Vec<Stop> = found
            .stops
            .iter()
            .filter(|s| s.number > known)
            .copied()
            .collect();
        for stop in &new {
            match stop.what {
                What::Everything if issued_ms <= stop.issued_ms => {
                    return Err(Error::GrantInvalid {
                        rule: "issued before the last grant or revocation of the owner",
                    });
                }
                What::Device(retired) if retired == *device => return Err(Error::GrantDenied),
                _ => {}
            }
        }
        // Nothing of an owner this node did not know can end: only withdrawn devices matter.
        let holds =
            self.grants.contains_key(owner) || self.delegations.keys().any(|(o, _)| o == owner);
        let new: Vec<Stop> = new
            .into_iter()
            .filter(|s| holds || s.what != What::Everything)
            .collect();
        self.stop(owner, &new, now)
    }
}

impl<S: LogSink, C: Clock> Node<S, C> {
    /// Shares revocations and withdrawn devices with every node that uses the same `store`.
    /// Call it before the node takes a grant.
    pub fn with_stops(mut self, store: Arc<dyn StopStore>) -> Self {
        self.stops = Some(store);
        self
    }

    /// Asks the store, before a grant is taken, what the owner of `user_key` took back.
    pub(super) fn find_stops(&self, user_key: &UserKey) -> Result<Option<Found>> {
        let Some(store) = &self.stops else {
            return Ok(None);
        };
        let keys = StopKeys::of(user_key)?;
        let stops = keys.after(store.as_ref(), 0)?;
        Ok(Some(Found { keys, stops }))
    }

    /// What this node remembers of `found` with the grant.
    pub(super) fn watch_from(&self, found: Found) -> Watch {
        Watch {
            seen: highest(&found.stops),
            keys: found.keys,
            store: self.identity.log_bucket,
        }
    }

    pub(super) fn seal_watch(&self, owner: &str, watch: &Watch) -> Result<Box<SealedDetail>> {
        let sealed = self.state_key.seal(owner, "", WATCH, watch)?;
        Ok(Box::new(sealed))
    }

    pub(super) fn open_watch(&self, owner: &str, sealed: &SealedDetail) -> Result<Watch> {
        self.state_key.open(owner, "", WATCH, sealed)
    }

    /// A watch of a predecessor: its count means nothing in another store.
    pub(super) fn take_watch(&self, watch: &Watch) -> Option<Watch> {
        self.stops.as_ref()?;
        let mut watch = watch.clone();
        if watch.store != self.identity.log_bucket {
            watch.seen = 0;
            watch.store = self.identity.log_bucket;
        }
        Some(watch)
    }

    fn watch_of(&self, owner: &str) -> Result<Option<Watch>> {
        let state = self.lock()?;
        Ok(state.owners.get(owner).and_then(|o| o.watch.clone()))
    }

    /// Tells every node what a device of the owner took back, this one included. `false` when
    /// there is no store to tell it through.
    pub(super) fn tell(
        &self,
        owner: &str,
        what: What,
        by: DevicePublicKey,
        issued_ms: u64,
        now: u64,
    ) -> Result<bool> {
        let Some(store) = &self.stops else {
            return Ok(false);
        };
        // Without the keys the node took no grant since it shares a store: it holds no key.
        let Some(watch) = self.watch_of(owner)? else {
            return Ok(false);
        };
        watch.keys.publish(store.as_ref(), what, by, issued_ms)?;
        let stops = watch.keys.after(store.as_ref(), watch.seen)?;
        self.lock()?.stop(owner, &stops, now)?;
        Ok(true)
    }

    /// Asks the store, before a key of `owner` is used, whether the owner took it back at
    /// another node.
    pub(super) fn heed_stops(&self, owner: &str, now: u64) -> Result<()> {
        let Some(store) = &self.stops else {
            return Ok(());
        };
        let watch = self.watch_of(owner)?.ok_or(Error::NoGrant)?;
        let stops = watch.keys.after(store.as_ref(), watch.seen)?;
        if stops.is_empty() {
            return Ok(());
        }
        self.lock()?.stop(owner, &stops, now)?;
        if stops.iter().any(|s| s.what == What::Everything) {
            return Err(Error::NoGrant);
        }
        // The withdrawn device may have signed the policy of the call: it is checked anew.
        Err(Error::OwnerChanged)
    }

    /// [`Node::heed_stops`] before the word of a device of `owner` is taken: it may have been
    /// withdrawn at another node.
    pub(super) fn heed_devices(&self, owner: &str, now: u64) -> Result<()> {
        if self.stops.is_none() || self.watch_of(owner)?.is_none() {
            return Ok(());
        }
        self.heed_stops(owner, now)
    }
}
