//! Which of the nodes that hold one key acts: the one of the newest term.
//!
//! A node writes its entries only where there are none, so of two nodes that write the same
//! entry S3 takes one. That is enough while nobody works against them. The operator can: a
//! delete marker over an object lets a second version of it in. So a node that takes a place
//! first starts a term, a locked object nobody can remove (its versions are listed whatever
//! covers them), and waits until every write of the node before is over. That node asks for
//! newer terms with each write ([`crate::LockedSink`]) and confirms nothing once there is one.

use std::time::Duration;

use engine::keys::NodePublicKey;

use crate::history::ObjectHistory;
use crate::s3::Error;
use crate::sink::{CONFIRM_TIMEOUT, node_prefix};

/// How long a node that starts a term waits before it reads the end of the log. An entry whose
/// writer asked for terms before this one began is confirmed within `CONFIRM_TIMEOUT`, or
/// never.
pub const TERM_WAIT: Duration = CONFIRM_TIMEOUT.saturating_add(Duration::from_secs(5));

/// The number of a term.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Term(u64);

fn prefix(node: &NodePublicKey) -> String {
    format!("{}/terms/", node_prefix(node))
}

impl Term {
    /// The term of a new node: it has no object.
    pub(crate) const FIRST: Self = Self(0);

    fn name(self, node: &NodePublicKey) -> String {
        format!("{}{:020}", prefix(node), self.0)
    }

    /// Whether a newer term began.
    pub(crate) fn is_over(
        self,
        store: &dyn ObjectHistory,
        node: &NodePublicKey,
    ) -> Result<bool, Error> {
        // The marker sorts before the object of this term: its own is told apart by name.
        let newer = store.versions(&prefix(node), &self.name(node))?;
        let own = format!("{}.json", self.name(node));
        Ok(newer.iter().any(|version| version.key != own))
    }

    pub(crate) fn newest(store: &dyn ObjectHistory, node: &NodePublicKey) -> Result<Self, Error> {
        let prefix = prefix(node);
        let mut newest = Self::FIRST;
        for version in store.versions(&prefix, &prefix)? {
            let number = version
                .key
                .strip_prefix(&prefix)
                .and_then(|name| name.strip_suffix(".json"))
                .and_then(|number| number.parse().ok())
                .ok_or(Error::Answer("a term"))?;
            newest = newest.max(Self(number));
        }
        Ok(newest)
    }

    /// Starts the next term. Fails when another node starts it at the same moment.
    pub(crate) fn start(store: &dyn ObjectHistory, node: &NodePublicKey) -> Result<Self, Error> {
        let next = Self(Self::newest(store, node)?.0.saturating_add(1));
        if store.create(&format!("{}.json", next.name(node)), b"{}")? {
            Ok(next)
        } else {
            Err(Error::Answer("a new term: another node starts one"))
        }
    }
}
