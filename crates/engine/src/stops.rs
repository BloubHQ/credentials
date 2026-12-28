//! Stops: what an owner took back at one node, told to every node that uses the same store.
//!
//! A revocation or the withdrawal of a device is signed for one node. The nodes of a pool do
//! not know of each other, but they store their logs in one place the operator cannot delete
//! from ([`StopStore`]). The node that takes the revocation writes a stop there, and every
//! node asks the store for new stops before each use of a key of the owner, while the entry of
//! that use is being stored. Once the first node answered, no other uses the key again.
//!
//! A stop is the name of an object: `stops/<name>/<number>/<issued>/<what>/<by>/<mac>`.
//!
//! - `name` and the key of `mac` are derived from the user key. Whoever holds none learns
//!   nothing of the owner, and cannot make a stop; the operator can neither forge one nor
//!   delete one, and a store that does not answer stops every use.
//! - `number` orders the stops of an owner. A node that takes a grant remembers the highest
//!   number it saw, and a later one ends the grant, whatever the clocks of the nodes say.
//!   A node that finds another stop beside the one it wrote writes it again with a higher
//!   number: a grant taken between the two may have seen only the other.

use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::encoding::{self, b64_array};
use crate::keys::{DevicePublicKey, UserKey};
use crate::{Error, Result};

const NAME_INFO: &[u8] = b"owner-stops-name/v1\0";
const MAC_INFO: &[u8] = b"owner-stops-mac/v1\0";
/// What stands in the place of the device in a stop of everything.
const EVERYTHING: &str = "all";
/// How often a stop is written again because another one was written beside it.
const MAX_ATTEMPTS: usize = 8;

/// Where nodes leave each other stops: names of objects that nobody can delete.
pub trait StopStore: Send + Sync {
    /// Stores an object named `key` for good. `Ok` only when the store confirmed it.
    fn put(&self, key: &str) -> Result<()>;

    /// The names of all objects under `prefix` that sort after `after`, in any order, also
    /// those someone hid. A name stored before the call is among them.
    fn list(&self, prefix: &str, after: &str) -> Result<Vec<String>>;
}

/// What the owner took back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum What {
    /// Its grant and every delegation.
    Everything,
    /// The trust in a device.
    Device(DevicePublicKey),
}

/// One stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stop {
    pub number: u64,
    /// When the device made the revocation or retirement.
    pub issued_ms: u64,
    pub what: What,
    /// The device that signed it: a node checked the signature before it wrote the stop.
    pub by: DevicePublicKey,
}

/// What finds and proves the stops of one owner.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StopKeys {
    #[serde(with = "b64_array")]
    name: [u8; 32],
    #[serde(with = "b64_array")]
    mac: [u8; 32],
}

impl Drop for StopKeys {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.mac);
    }
}

fn derive(user_key: &UserKey, info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<Sha256>::new(None, user_key.bytes())
        .expand(info, out.as_mut_slice())
        .map_err(|_| Error::KeyInvalid)?;
    Ok(out)
}

impl StopKeys {
    pub fn of(user_key: &UserKey) -> Result<Self> {
        Ok(Self {
            name: *derive(user_key, NAME_INFO)?,
            mac: *derive(user_key, MAC_INFO)?,
        })
    }

    fn prefix(&self) -> String {
        format!("stops/{}/", encoding::to_b64(&self.name))
    }

    fn mac(&self, text: &str) -> Result<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.mac).map_err(|_| Error::KeyInvalid)?;
        mac.update(text.as_bytes());
        Ok(mac)
    }

    fn key(&self, stop: &Stop) -> Result<String> {
        let what = match stop.what {
            What::Everything => EVERYTHING.to_string(),
            What::Device(device) => device.to_b64(),
        };
        let text = format!(
            "{}{:020}/{:020}/{what}/{}",
            self.prefix(),
            stop.number,
            stop.issued_ms,
            stop.by.to_b64()
        );
        let mac: [u8; 32] = self.mac(&text)?.finalize().into_bytes().into();
        Ok(format!("{text}/{}", encoding::to_b64(&mac)))
    }

    /// The stop `key` names; `None` for a name no holder of the user key made.
    fn read(&self, key: &str) -> Option<Stop> {
        let (text, mac) = key.rsplit_once('/')?;
        let mac: [u8; 32] = encoding::array_from_b64(mac).ok()?;
        self.mac(text).ok()?.verify_slice(&mac).ok()?;
        let mut parts = text.strip_prefix(&self.prefix())?.split('/');
        let stop = Stop {
            number: parts.next()?.parse().ok()?,
            issued_ms: parts.next()?.parse().ok()?,
            what: match parts.next()? {
                EVERYTHING => What::Everything,
                device => What::Device(DevicePublicKey::from_b64(device).ok()?),
            },
            by: DevicePublicKey::from_b64(parts.next()?).ok()?,
        };
        parts.next().is_none().then_some(stop)
    }

    /// The stops with a number above `seen`, in order.
    pub fn after(&self, store: &dyn StopStore, seen: u64) -> Result<Vec<Stop>> {
        let prefix = self.prefix();
        // `0` sorts right after the `/` that follows a number.
        let after = format!("{prefix}{seen:020}0");
        let mut stops: Vec<Stop> = store
            .list(&prefix, &after)?
            .iter()
            .filter_map(|key| self.read(key))
            .filter(|stop| stop.number > seen)
            .collect();
        stops.sort_by_key(|stop| stop.number);
        Ok(stops)
    }

    /// Writes a stop; `Ok` once every node that asks from now on sees it as a new one.
    pub fn publish(
        &self,
        store: &dyn StopStore,
        what: What,
        by: DevicePublicKey,
        issued_ms: u64,
    ) -> Result<()> {
        let mut last = highest(&self.after(store, 0)?);
        for _ in 0..MAX_ATTEMPTS {
            let number = last.checked_add(1).ok_or(Error::LogUnconfirmed)?;
            let stop = Stop {
                number,
                issued_ms,
                what,
                by,
            };
            store.put(&self.key(&stop)?)?;
            let there = self.after(store, last)?;
            if !there.contains(&stop) {
                return Err(Error::LogUnconfirmed);
            }
            if there.iter().all(|other| *other == stop) {
                return Ok(());
            }
            last = highest(&there);
        }
        Err(Error::LogUnconfirmed)
    }
}

/// The number of the last of `stops`, 0 when there is none.
pub(crate) fn highest(stops: &[Stop]) -> u64 {
    stops.last().map_or(0, |stop| stop.number)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::keys::DeviceKey;

    #[derive(Default)]
    struct Names {
        held: Mutex<Vec<String>>,
        /// Written by another node right after the next `put`.
        beside: Mutex<Vec<String>>,
    }

    impl StopStore for Names {
        fn put(&self, key: &str) -> Result<()> {
            let mut held = self.held.lock().unwrap();
            held.push(key.to_string());
            held.extend(self.beside.lock().unwrap().pop());
            Ok(())
        }

        fn list(&self, prefix: &str, after: &str) -> Result<Vec<String>> {
            let held = self.held.lock().unwrap();
            let found = held.iter().rev();
            Ok(found
                .filter(|k| k.starts_with(prefix) && k.as_str() > after)
                .cloned()
                .collect())
        }
    }

    #[test]
    fn stops_are_numbered_and_only_the_new_ones_are_asked_for() {
        let keys = StopKeys::of(&UserKey::generate()).unwrap();
        let (store, by) = (Names::default(), DeviceKey::generate().public());
        let lost = What::Device(DeviceKey::generate().public());
        for (i, what) in [What::Everything, lost, What::Everything]
            .into_iter()
            .enumerate()
        {
            keys.publish(&store, what, by, 7 + i as u64).unwrap();
        }
        let all = keys.after(&store, 0).unwrap();
        assert_eq!(all.iter().map(|s| s.number).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!((all[1].what, all[1].by, all[1].issued_ms), (lost, by, 8));
        assert_eq!(keys.after(&store, 2).unwrap(), all[2..]);
        assert!(keys.after(&store, 3).unwrap().is_empty());
        // An owner with another user key has none of them.
        let other = StopKeys::of(&UserKey::generate()).unwrap();
        assert!(other.after(&store, 0).unwrap().is_empty());
    }

    #[test]
    fn a_stop_nobody_with_the_user_key_made_is_no_stop() {
        let keys = StopKeys::of(&UserKey::generate()).unwrap();
        let (store, by) = (Names::default(), DeviceKey::generate().public());
        keys.publish(&store, What::Everything, by, 7).unwrap();
        let made = store.held.lock().unwrap()[0].clone();
        // The operator gives the stop another number, or makes one up.
        let moved = made.replace(
            &format!("{:020}/{:020}", 1, 7),
            &format!("{:020}/{:020}", 2, 7),
        );
        assert_ne!(made, moved);
        let made_up = format!("{}x", &made[..made.len() - 1]);
        store.held.lock().unwrap().extend([moved, made_up]);
        assert_eq!(keys.after(&store, 0).unwrap().len(), 1);
        assert!(keys.after(&store, 1).unwrap().is_empty());
    }

    #[test]
    fn a_stop_written_beside_another_gets_a_higher_number() {
        let keys = StopKeys::of(&UserKey::generate()).unwrap();
        let (store, by) = (Names::default(), DeviceKey::generate().public());
        let other = Stop {
            number: 1,
            issued_ms: 1,
            what: What::Device(DeviceKey::generate().public()),
            by,
        };
        // A node that took a grant now may have seen `other`, with the number 1, alone.
        store.beside.lock().unwrap().push(keys.key(&other).unwrap());
        keys.publish(&store, What::Everything, by, 2).unwrap();
        let new = keys.after(&store, 1).unwrap();
        assert_eq!(new.len(), 1);
        assert_eq!((new[0].number, new[0].what), (2, What::Everything));
    }
}
