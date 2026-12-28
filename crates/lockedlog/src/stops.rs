//! The stops of owners ([`engine::stops`]) as locked objects of the log bucket.

use std::sync::Arc;

use engine::Error::LogUnconfirmed;
use engine::stops::StopStore;

use crate::history::ObjectHistory;
use crate::s3::{Error, Lock};

/// What a stop holds: its name says everything.
const BODY: &[u8] = b"{}";
/// A prefix no owner has: listing it only shows that the bucket can be listed.
const PROBE: &str = "stops/-/";

/// Keeps the [stops](engine::stops) of owners in an [`ObjectHistory`], where nobody can delete
/// them for [`crate::RETENTION_DAYS`] days: longer than any grant lasts.
pub struct Stops<H>(Arc<H>);

impl<H: ObjectHistory> Stops<H> {
    /// The stops in `store`. Fails when it cannot be listed (the credentials need
    /// `s3:ListBucketVersions`): the node would refuse every use later.
    pub fn new(store: Arc<H>) -> Result<Self, Error> {
        store.versions(PROBE, PROBE)?;
        Ok(Self(store))
    }
}

fn unconfirmed(what: &str, e: &Error) -> engine::Error {
    eprintln!("error: {what}: {e}");
    LogUnconfirmed
}

impl<H: ObjectHistory> StopStore for Stops<H> {
    fn put(&self, key: &str) -> engine::Result<()> {
        self.0
            .put(key, BODY, Lock::Compliance)
            .map_err(|e| unconfirmed("a revocation is not stored for the other nodes", &e))
    }

    fn list(&self, prefix: &str, after: &str) -> engine::Result<Vec<String>> {
        let versions = self
            .0
            .versions(prefix, after)
            .map_err(|e| unconfirmed("the revocations of an owner cannot be read", &e))?;
        Ok(versions.into_iter().map(|version| version.key).collect())
    }
}
