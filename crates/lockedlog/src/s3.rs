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
use crate::history::{ObjectHistory, Version};

/// How long a locked object is kept from the moment it is written: 365 days.
pub const RETENTION_DAYS: u64 = 365;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Credentials that end within this time are replaced before they are used: five minutes.
const RENEW_BEFORE_MS: u64 = 5 * 60 * 1000;
/// Most bytes of the answer to a write (empty for one S3 took, a short XML for one it refused).
const MAX_ANSWER: usize = 64 * 1024;
/// Most bytes of one page of a listing: S3 lists at most 1000 versions a page.
const MAX_LISTING: usize = 4 * 1024 * 1024;
/// Most bytes of an object of entries: a batch ends with the entry that passes its size.
const MAX_OBJECT: usize = 4 * crate::sink::MAX_BATCH_BYTES;
/// The answer of S3 when there is an object already.
const PRECONDITION_FAILED: u16 = 412;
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
    /// S3 answered 200 with something else than was asked for.
    #[error("S3 answered something else than {0}")]
    Answer(&'static str),
    /// No complete answer came.
    #[error("the request to S3 did not complete: {0}")]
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

    /// Stores a locked object unless there is one under `key`; `Ok(false)` when there is. It
    /// may be this very write, when its answer was lost. A delete marker over the object hides
    /// it: S3 then stores a second version and says nothing.
    fn create(&self, key: &str, body: &[u8]) -> Result<bool, Error>;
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

    /// Sends one request; `Ok` is the body of a 200, nothing else.
    fn send_once(&self, ask: &Ask<'_>, max: usize) -> Result<Vec<u8>, Error> {
        let now = (self.now)().ok_or(Error::NoTime)?;
        let credentials = self.credentials(now)?;
        let wire = request(&self.bucket, &self.host, &credentials, now, ask)
            .ok_or_else(|| Error::Credentials("the request cannot be signed".into()))?;
        let idle = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        let mut transport = idle.unwrap_or_else(|| (self.transport)());
        let answer = transport.send(&Destination::https(&self.host), None, &wire, max);
        self.idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(transport);
        match read_reply(&answer?)? {
            (200, body) => Ok(body.to_vec()),
            (status, body) => Err(Error::Refused {
                status,
                code: error_code(&body),
            }),
        }
    }

    /// Sends a request that may be repeated, at most twice.
    fn send(&self, ask: &Ask<'_>, max: usize) -> Result<Vec<u8>, Error> {
        match self.send_once(ask, max) {
            Ok(body) => return Ok(body),
            // The operator may have replaced the credentials before their end.
            Err(Error::Refused {
                status: 400 | 401 | 403,
                ..
            }) => self.forget_credentials(),
            Err(
                e @ Error::Refused {
                    status: PRECONDITION_FAILED,
                    ..
                },
            ) => return Err(e),
            Err(Error::Refused { .. } | Error::Transport(_)) => {}
            Err(e @ (Error::Credentials(_) | Error::NoTime | Error::Answer(_))) => return Err(e),
        }
        self.send_once(ask, max)
    }
}

impl<T: Transport + Send> ObjectStore for Bucket<T> {
    fn put(&self, key: &str, body: &[u8], lock: Lock) -> Result<(), Error> {
        let ask = Ask::Put {
            key,
            body,
            lock,
            new: false,
        };
        self.send(&ask, MAX_ANSWER).map(|_| ())
    }

    fn create(&self, key: &str, body: &[u8]) -> Result<bool, Error> {
        let ask = Ask::Put {
            key,
            body,
            lock: Lock::Compliance,
            new: true,
        };
        match self.send(&ask, MAX_ANSWER) {
            Ok(_) => Ok(true),
            Err(Error::Refused {
                status: PRECONDITION_FAILED,
                ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

impl<T: Transport + Send> ObjectHistory for Bucket<T> {
    fn versions(&self, prefix: &str, after: &str) -> Result<Vec<Version>, Error> {
        let mut found = Vec::new();
        let mut marker = Version {
            key: after.to_string(),
            id: String::new(),
        };
        loop {
            let mut query = vec![
                ("versions", ""),
                ("prefix", prefix),
                ("key-marker", marker.key.as_str()),
            ];
            if !marker.id.is_empty() {
                query.push(("version-id-marker", marker.id.as_str()));
            }
            let ask = Ask::Get {
                key: "",
                query: aws::query(&query),
            };
            let page = Page::read(&self.send(&ask, MAX_LISTING)?)
                .ok_or(Error::Answer("a listing of versions"))?;
            if page.versions.iter().any(|v| !v.key.starts_with(prefix)) {
                return Err(Error::Answer("the versions asked for"));
            }
            found.extend(page.versions);
            match page.next {
                None => return Ok(found),
                Some(next) if next == marker => {
                    return Err(Error::Answer("the next page of a listing"));
                }
                Some(next) => marker = next,
            }
        }
    }

    fn get(&self, version: &Version) -> Result<Vec<u8>, Error> {
        let ask = Ask::Get {
            key: &version.key,
            query: aws::query(&[("versionId", &version.id)]),
        };
        self.send(&ask, MAX_OBJECT)
    }
}

/// One page of `ListObjectVersions`.
#[derive(Debug, PartialEq, Eq)]
struct Page {
    versions: Vec<Version>,
    /// Where the next page starts, when there is one.
    next: Option<Version>,
}

impl Page {
    /// Reads the XML of S3. The keys under `nodes/` and version ids need no unescaping; a text
    /// with an escape in it is refused, as is a page that does not say whether it is the last.
    fn read(body: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(body).ok()?;
        let (_, text) = text.split_once("<ListVersionsResult")?;
        let (text, _) = text.split_once("</ListVersionsResult>")?;
        let mut versions = Vec::new();
        for part in text.split("<Version>").skip(1) {
            let (version, _) = part.split_once("</Version>")?;
            versions.push(Version {
                key: element(version, "Key")?.to_string(),
                id: element(version, "VersionId")?.to_string(),
            });
        }
        let next = match element(text, "IsTruncated")? {
            "false" => None,
            "true" => Some(Version {
                key: element(text, "NextKeyMarker")?.to_string(),
                id: element(text, "NextVersionIdMarker")
                    .unwrap_or_default()
                    .to_string(),
            }),
            _ => return None,
        };
        Some(Self { versions, next })
    }
}

/// The text of the first element `name`, without markup or escapes in it.
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let (_, rest) = xml.split_once(&format!("<{name}>"))?;
    let (text, _) = rest.split_once(&format!("</{name}>"))?;
    (!text.contains(['<', '&'])).then_some(text)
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

/// What is asked of S3.
enum Ask<'a> {
    Put {
        key: &'a str,
        body: &'a [u8],
        lock: Lock,
        /// Only if there is no object under the key.
        new: bool,
    },
    /// An object, or the bucket itself when `key` is empty.
    Get { key: &'a str, query: String },
}

/// The bytes of one request, path-style.
fn request(
    bucket: &LogBucket,
    host: &str,
    credentials: &Credentials,
    now: u64,
    ask: &Ask<'_>,
) -> Option<Vec<u8>> {
    let (method, key, query, body) = match ask {
        Ask::Put { key, body, .. } => ("PUT", *key, "", *body),
        Ask::Get { key, query } => ("GET", *key, query.as_str(), &[][..]),
    };
    let digest = Sha256::digest(body);
    let payload = aws::hex(&digest);
    let date = aws::amz_date(now);
    let path = match key {
        "" => format!("/{}", bucket.bucket),
        key => format!("/{}/{key}", bucket.bucket),
    };
    let mut headers = vec![
        ("host", host.to_string()),
        ("x-amz-content-sha256", payload.clone()),
        ("x-amz-date", date.clone()),
        ("x-amz-expected-bucket-owner", bucket.account.clone()),
    ];
    if let Ask::Put { lock, new, .. } = ask {
        if *new {
            headers.push(("if-none-match", "*".into()));
        }
        headers.push(("content-type", "application/json".to_string()));
        headers.push(("x-amz-checksum-sha256", STANDARD.encode(digest)));
        headers.push(("x-amz-server-side-encryption", "AES256".into()));
        if *lock == Lock::Compliance {
            let until = now.saturating_add(RETENTION_DAYS.saturating_mul(DAY_MS));
            headers.push(("x-amz-object-lock-mode", "COMPLIANCE".into()));
            headers.push(("x-amz-object-lock-retain-until-date", aws::iso_date(until)));
        }
    }
    if !credentials.session_token.is_empty() {
        headers.push(("x-amz-security-token", credentials.session_token.clone()));
    }
    headers.sort_unstable_by_key(|(name, _)| *name);
    let authorization = aws::authorization(
        credentials,
        &bucket.region,
        (method, &path, query),
        &headers,
        &payload,
        &date,
    )?;
    let target = match query {
        "" => path,
        query => format!("{path}?{query}"),
    };
    let mut wire = format!("{method} {target} HTTP/1.1\r\n");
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const PAGE: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListVersionsResult \
        xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>b</Name><Prefix>n/</Prefix>\
        <KeyMarker>n/0</KeyMarker><VersionIdMarker></VersionIdMarker>\
        <NextKeyMarker>n/2</NextKeyMarker><NextVersionIdMarker>v3</NextVersionIdMarker>\
        <MaxKeys>1000</MaxKeys><IsTruncated>true</IsTruncated>\
        <DeleteMarker><Key>n/1</Key><VersionId>d1</VersionId><IsLatest>true</IsLatest></DeleteMarker>\
        <Version><Key>n/1</Key><VersionId>v1</VersionId><IsLatest>false</IsLatest></Version>\
        <Version><Key>n/2</Key><VersionId>v3</VersionId><IsLatest>true</IsLatest></Version>\
        </ListVersionsResult>";

    fn version(key: &str, id: &str) -> Version {
        Version {
            key: key.into(),
            id: id.into(),
        }
    }

    #[test]
    fn a_page_lists_what_a_delete_marker_hides() {
        let page = Page::read(PAGE.as_bytes()).unwrap();
        assert_eq!(page.versions, [version("n/1", "v1"), version("n/2", "v3")]);
        assert_eq!(page.next, Some(version("n/2", "v3")));
        let last = PAGE.replace(">true</IsTruncated>", ">false</IsTruncated>");
        assert_eq!(Page::read(last.as_bytes()).unwrap().next, None);
    }

    #[test]
    fn a_page_that_is_not_whole_is_not_an_empty_one() {
        for (from, to) in [
            ("</ListVersionsResult>", ""),
            ("<IsTruncated>true</IsTruncated>", ""),
            (">true</IsTruncated>", ">maybe</IsTruncated>"),
            ("<NextKeyMarker>n/2</NextKeyMarker>", ""),
            ("<VersionId>v1</VersionId>", ""),
            ("<Key>n/2</Key>", "<Key>n/&#50;</Key>"),
            ("ListVersionsResult", "ListBucketResult"),
        ] {
            assert_eq!(
                Page::read(PAGE.replace(from, to).as_bytes()),
                None,
                "{from}"
            );
        }
        for body in [&b""[..], b"<Error><Code>X</Code></Error>", &[0xff]] {
            assert_eq!(Page::read(body), None);
        }
    }
}
