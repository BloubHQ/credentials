//! Writes to the bucket.

use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use engine::egress::Transport;
use engine::grant::LogBucket;
use engine::policy::Destination;
use engine::response::read_reply;
use sha2::{Digest, Sha256};

use crate::aws::{self, Credentials};

/// How long a locked object is kept from the moment it is written: 365 days.
pub const RETENTION_DAYS: u64 = 365;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Credentials that end within this time are replaced before they are used: five minutes.
const RENEW_BEFORE_MS: u64 = 5 * 60 * 1000;
/// Most bytes of the answer to a write (empty for one S3 took, a short XML for one it refused).
const MAX_ANSWER: usize = 64 * 1024;
/// Most characters of the error code of S3 kept for a message.
const MAX_CODE: usize = 64;

/// Why an object is not known to be stored.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The host gave no usable credentials.
    #[error("no credentials for the log bucket: {0}")]
    Credentials(String),
    /// The node has no time to sign with.
    #[error("no trusted time")]
    NoTime,
    /// S3 answered with another status than 200.
    #[error("S3 answered {status} {code}")]
    Refused {
        /// The HTTP status.
        status: u16,
        /// The error code of S3, or nothing.
        code: String,
    },
    /// No complete answer came.
    #[error("the write to S3 did not complete: {0}")]
    Transport(#[from] engine::Error),
}

/// Whether an object may be deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lock {
    /// Nobody can delete the version for [`RETENTION_DAYS`] days (compliance mode).
    Compliance,
    /// Whoever may write to the bucket may delete it.
    None,
}

/// Where a [`crate::LockedSink`] stores its objects.
pub trait ObjectStore: Send + Sync {
    /// Stores an object under `key` (letters, digits, `/`, `-`, `_` and `.` only) and returns
    /// `Ok` only when the store confirmed it. Writing the same object again is harmless.
    fn put(&self, key: &str, body: &[u8], lock: Lock) -> Result<(), Error>;
}

/// The credentials of the operator for the bucket, asked for when the node needs new ones.
pub type CredentialSource = dyn Fn() -> Result<Credentials, String> + Send + Sync;

/// The host of S3 in the region of `bucket`.
pub fn host(bucket: &LogBucket) -> String {
    format!("s3.{}.amazonaws.com", bucket.region)
}

/// An Amazon S3 bucket.
pub struct Bucket<T> {
    bucket: LogBucket,
    host: String,
    /// The time of the node, Unix milliseconds: never the time of the host.
    now: Box<dyn Fn() -> Option<u64> + Send + Sync>,
    source: Box<CredentialSource>,
    credentials: Mutex<Option<Credentials>>,
    transport: Box<dyn Fn() -> T + Send + Sync>,
    /// Transports no write uses now.
    idle: Mutex<Vec<T>>,
}

impl<T: Transport> Bucket<T> {
    /// The bucket `bucket`, reached with transports `transport` makes.
    pub fn new(
        bucket: LogBucket,
        transport: impl Fn() -> T + Send + Sync + 'static,
        now: impl Fn() -> Option<u64> + Send + Sync + 'static,
        source: impl Fn() -> Result<Credentials, String> + Send + Sync + 'static,
    ) -> engine::Result<Self> {
        bucket.validate()?;
        Ok(Self {
            host: host(&bucket),
            bucket,
            now: Box::new(now),
            source: Box::new(source),
            credentials: Mutex::new(None),
            transport: Box::new(transport),
            idle: Mutex::new(Vec::new()),
        })
    }

    /// The credentials in use, or new ones when there are none or they are about to end.
    fn credentials(&self, now: u64) -> Result<Credentials, Error> {
        let mut held = self
            .credentials
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let usable = |c: &Credentials| {
            c.expires_ms
                .is_none_or(|end| end > now.saturating_add(RENEW_BEFORE_MS))
        };
        if let Some(credentials) = held.as_ref().filter(|c| usable(c)) {
            return Ok(credentials.clone());
        }
        let new = (self.source)().map_err(Error::Credentials)?;
        if !new.is_valid() {
            return Err(Error::Credentials("they are malformed".into()));
        }
        *held = Some(new.clone());
        Ok(new)
    }

    fn forget_credentials(&self) {
        *self
            .credentials
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn put_once(&self, key: &str, body: &[u8], lock: Lock) -> Result<(), Error> {
        let now = (self.now)().ok_or(Error::NoTime)?;
        let credentials = self.credentials(now)?;
        let wire = request(&self.bucket, &self.host, &credentials, now, key, body, lock)
            .ok_or_else(|| Error::Credentials("the request cannot be signed".into()))?;
        let idle = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        let mut transport = idle.unwrap_or_else(|| (self.transport)());
        let answer = transport.send(&Destination::https(&self.host), None, &wire, MAX_ANSWER);
        self.idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(transport);
        match read_reply(&answer?)? {
            (200, _) => Ok(()),
            (status, body) => Err(Error::Refused {
                status,
                code: error_code(&body),
            }),
        }
    }
}

impl<T: Transport + Send> ObjectStore for Bucket<T> {
    fn put(&self, key: &str, body: &[u8], lock: Lock) -> Result<(), Error> {
        match self.put_once(key, body, lock) {
            Ok(()) => return Ok(()),
            // The operator may have replaced the credentials before their end.
            Err(Error::Refused {
                status: 400 | 401 | 403,
                ..
            }) => self.forget_credentials(),
            Err(Error::Refused { .. } | Error::Transport(_)) => {}
            Err(e @ (Error::Credentials(_) | Error::NoTime)) => return Err(e),
        }
        self.put_once(key, body, lock)
    }
}

/// The error code in the XML S3 refuses with, as far as it is letters and digits.
fn error_code(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    text.split_once("<Code>")
        .map(|(_, rest)| {
            rest.chars()
                .take_while(char::is_ascii_alphanumeric)
                .take(MAX_CODE)
                .collect()
        })
        .unwrap_or_default()
}

/// The bytes of one PUT, path-style.
fn request(
    bucket: &LogBucket,
    host: &str,
    credentials: &Credentials,
    now: u64,
    key: &str,
    body: &[u8],
    lock: Lock,
) -> Option<Vec<u8>> {
    let digest = Sha256::digest(body);
    let payload = aws::hex(&digest);
    let date = aws::amz_date(now);
    let path = format!("/{}/{key}", bucket.bucket);
    let mut headers = vec![
        ("content-type", "application/json".to_string()),
        ("host", host.to_string()),
        ("x-amz-checksum-sha256", STANDARD.encode(digest)),
        ("x-amz-content-sha256", payload.clone()),
        ("x-amz-date", date.clone()),
        ("x-amz-expected-bucket-owner", bucket.account.clone()),
    ];
    if lock == Lock::Compliance {
        let until = now.saturating_add(RETENTION_DAYS.saturating_mul(DAY_MS));
        headers.push(("x-amz-object-lock-mode", "COMPLIANCE".into()));
        headers.push(("x-amz-object-lock-retain-until-date", aws::iso_date(until)));
    }
    if !credentials.session_token.is_empty() {
        headers.push(("x-amz-security-token", credentials.session_token.clone()));
    }
    headers.push(("x-amz-server-side-encryption", "AES256".into()));
    let authorization = aws::authorization(
        credentials,
        &bucket.region,
        ("PUT", &path),
        &headers,
        &payload,
        &date,
    )?;
    let mut wire = format!("PUT {path} HTTP/1.1\r\n");
    for (name, value) in &headers {
        wire.push_str(name);
        wire.push_str(": ");
        wire.push_str(value);
        wire.push_str("\r\n");
    }
    wire.push_str(&format!(
        "authorization: {authorization}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    ));
    let mut wire = wire.into_bytes();
    wire.extend_from_slice(body);
    Some(wire)
}
