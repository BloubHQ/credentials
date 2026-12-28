//! AWS Signature Version 4 for requests to S3, and the two forms of a time S3 reads.

use core::fmt::Write as _;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Credentials of the operator for the bucket. The host hands them to the node; they are no
/// secret from it, but they are kept out of messages.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    /// The access key id.
    pub access_key_id: String,
    /// The secret access key.
    pub secret_access_key: String,
    /// The session token; empty for credentials without a session.
    #[serde(default)]
    pub session_token: String,
    /// When they end, Unix milliseconds; `None` for credentials that do not end.
    #[serde(default)]
    pub expires_ms: Option<u64>,
}

impl core::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Credentials")
            .field("expires_ms", &self.expires_ms)
            .finish_non_exhaustive()
    }
}

/// Most bytes of an access key id, and of a secret access key.
const MAX_KEY: usize = 256;
/// Most bytes of a session token.
const MAX_TOKEN: usize = 8192;

impl Credentials {
    /// True when every value can stand in a header: printable ASCII without spaces, of a
    /// bounded length.
    pub fn is_valid(&self) -> bool {
        let printable = |text: &str| text.bytes().all(|b| b.is_ascii_graphic());
        (1..=MAX_KEY).contains(&self.access_key_id.len())
            && self
                .access_key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
            && (1..=MAX_KEY).contains(&self.secret_access_key.len())
            && printable(&self.secret_access_key)
            && self.session_token.len() <= MAX_TOKEN
            && printable(&self.session_token)
    }
}

/// Lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Year, month, day, hour, minute and second of a Unix time in milliseconds, UTC.
fn utc(ms: u64) -> [u64; 6] {
    const DAY: u64 = 86_400;
    let seconds = ms / 1000;
    let (days, rest) = (seconds / DAY, seconds % DAY);
    // Days since 0000-03-01, so a leap day is the last day of a year of the 400-year cycle.
    let shifted = days.saturating_add(719_468);
    let (era, doe) = (shifted / 146_097, shifted % 146_097);
    let yoe = (doe
        .saturating_sub(doe / 1_460)
        .saturating_add(doe / 36_524)
        .saturating_sub(doe / 146_096))
        / 365;
    let before = yoe
        .saturating_mul(365)
        .saturating_add(yoe / 4)
        .saturating_sub(yoe / 100);
    let doy = doe.saturating_sub(before);
    let mp = doy.saturating_mul(5).saturating_add(2) / 153;
    let day = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2) / 5)
        .saturating_add(1);
    let month = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = era
        .saturating_mul(400)
        .saturating_add(yoe)
        .saturating_add(u64::from(month <= 2));
    [year, month, day, rest / 3600, rest % 3600 / 60, rest % 60]
}

/// The value of `x-amz-date`: `YYYYMMDDTHHMMSSZ`.
pub fn amz_date(ms: u64) -> String {
    let [year, month, day, hour, minute, second] = utc(ms);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// An ISO 8601 time: `YYYY-MM-DDTHH:MM:SSZ`.
pub fn iso_date(ms: u64) -> String {
    let [year, month, day, hour, minute, second] = utc(ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Reads an ISO 8601 UTC time in whole seconds, as the AWS tools print the expiry of
/// credentials (`2026-12-31T23:59:59Z` or `+00:00`), as Unix milliseconds.
pub fn parse_iso_date(text: &str) -> Option<u64> {
    let text = text
        .strip_suffix('Z')
        .or_else(|| text.strip_suffix("+00:00"))?;
    let (date, time) = text.split_once('T')?;
    let numbers = |text: &str, by: char| -> Option<[u64; 3]> {
        let mut parts = text.split(by).map(|p| p.parse::<u64>().ok());
        let out = [parts.next()??, parts.next()??, parts.next()??];
        parts.next().is_none().then_some(out)
    };
    let [year, month, day] = numbers(date, '-')?;
    let [hour, minute, second] = numbers(time, ':')?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // The year starts in March, as in `utc`.
    let (y, m) = if month > 2 {
        (year, month.checked_sub(3)?)
    } else {
        (year.checked_sub(1)?, month.checked_add(9)?)
    };
    let days = y
        .checked_mul(365)?
        .checked_add(y / 4)?
        .checked_sub(y / 100)?
        .checked_add(y / 400)?
        .checked_add(m.checked_mul(153)?.checked_add(2)? / 5)?
        .checked_add(day)?
        .checked_sub(719_469)?;
    days.checked_mul(24)?
        .checked_add(hour)?
        .checked_mul(60)?
        .checked_add(minute)?
        .checked_mul(60)?
        .checked_add(second)?
        .checked_mul(1000)
}

fn hmac(key: &[u8], message: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    mac.update(message);
    Some(Zeroizing::new(mac.finalize().into_bytes().into()))
}

/// A query for S3: names and values escaped as Signature Version 4 wants them, sorted by name.
pub fn query(parameters: &[(&str, &str)]) -> String {
    let escape = |text: &str| {
        text.bytes().fold(String::new(), |mut out, byte| {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                out.push(char::from(byte));
            } else {
                let _ = write!(out, "%{byte:02X}");
            }
            out
        })
    };
    let mut pairs: Vec<String> = parameters
        .iter()
        .map(|(name, value)| format!("{}={}", escape(name), escape(value)))
        .collect();
    pairs.sort_unstable();
    pairs.join("&")
}

/// The value of `Authorization` for a request to S3 in `region`. `query` is from [`query`], or
/// empty. `path` is sent as it stands (it needs no escaping), `headers` are all signed: lowercase names, sorted.
/// `None` when they are not sorted.
pub fn authorization(
    credentials: &Credentials,
    region: &str,
    (method, path, query): (&str, &str, &str),
    headers: &[(&str, String)],
    payload_sha256: &str,
    amz_date: &str,
) -> Option<String> {
    if !headers.is_sorted_by(|a, b| a.0 < b.0) {
        return None;
    }
    let names = headers
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical = Sha256::new();
    canonical.update(format!("{method}\n{path}\n{query}\n"));
    for (name, value) in headers {
        canonical.update(name.as_bytes());
        canonical.update(b":");
        canonical.update(value.trim().as_bytes());
        canonical.update(b"\n");
    }
    canonical.update(format!("\n{names}\n{payload_sha256}"));
    let date = amz_date.get(..8)?;
    let scope = format!("{date}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&canonical.finalize())
    );
    let first = Zeroizing::new(format!("AWS4{}", credentials.secret_access_key));
    let mut key = hmac(first.as_bytes(), date.as_bytes())?;
    for part in [region, "s3", "aws4_request"] {
        key = hmac(key.as_slice(), part.as_bytes())?;
    }
    let signature = hmac(key.as_slice(), to_sign.as_bytes())?;
    Some(format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={names},Signature={}",
        credentials.access_key_id,
        hex(signature.as_slice())
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const DAY_MS: u64 = 86_400_000;

    /// The example "PUT Object" of the S3 documentation of Signature Version 4 (header-based
    /// authentication, single chunk).
    #[test]
    fn signs_the_published_example() {
        let credentials = Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: String::new(),
            expires_ms: None,
        };
        let payload = hex(&Sha256::digest(b"Welcome to Amazon S3."));
        assert_eq!(
            payload,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        let headers = [
            ("date", "Fri, 24 May 2013 00:00:00 GMT".to_string()),
            ("host", "examplebucket.s3.amazonaws.com".to_string()),
            ("x-amz-content-sha256", payload.clone()),
            ("x-amz-date", "20130524T000000Z".to_string()),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY".to_string()),
        ];
        let value = authorization(
            &credentials,
            "us-east-1",
            ("PUT", "/test%24file.text", ""),
            &headers,
            &payload,
            "20130524T000000Z",
        )
        .unwrap();
        assert!(
            value.ends_with(
                "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
            ),
            "{value}"
        );
        let mut unsorted = headers.to_vec();
        unsorted.reverse();
        assert!(
            authorization(
                &credentials,
                "us-east-1",
                ("PUT", "/a", ""),
                &unsorted,
                &payload,
                "20130524T000000Z"
            )
            .is_none()
        );
    }

    /// The example "GET Bucket (List Objects)" of the same documentation, with a query.
    #[test]
    fn signs_the_published_example_with_a_query() {
        let credentials = Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: String::new(),
            expires_ms: None,
        };
        let payload = hex(&Sha256::digest(b""));
        let headers = [
            ("host", "examplebucket.s3.amazonaws.com".to_string()),
            ("x-amz-content-sha256", payload.clone()),
            ("x-amz-date", "20130524T000000Z".to_string()),
        ];
        let value = authorization(
            &credentials,
            "us-east-1",
            ("GET", "/", &query(&[("prefix", "J"), ("max-keys", "2")])),
            &headers,
            &payload,
            "20130524T000000Z",
        )
        .unwrap();
        assert!(
            value.ends_with(
                "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
            ),
            "{value}"
        );
        assert_eq!(
            query(&[("versions", ""), ("a", "x/y z+~")]),
            "a=x%2Fy%20z%2B~&versions="
        );
    }

    #[test]
    fn dates() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(iso_date(951_782_399_000), "2000-02-28T23:59:59Z");
        assert_eq!(iso_date(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(iso_date(1_798_761_599_999), "2026-12-31T23:59:59Z");
        assert_eq!(iso_date(4_107_542_400_000), "2100-03-01T00:00:00Z");
        // Every day of 1970 to 2170, there and back.
        for day in 0..73_050u64 {
            let ms = day * DAY_MS + 45_296_000;
            assert_eq!(parse_iso_date(&iso_date(ms)), Some(ms));
        }
        assert_eq!(parse_iso_date("1970-01-01T00:00:00+00:00"), Some(0));
        for bad in [
            "",
            "2026-12-31",
            "2026-12-31T23:59:59",
            "2026-12-31T23:59:59+09:00",
            "2026-13-01T00:00:00Z",
            "2026-12-31T24:00:00Z",
            "1969-12-31T00:00:00Z",
        ] {
            assert_eq!(parse_iso_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn credentials_are_checked_and_not_printed() {
        let good = Credentials {
            access_key_id: "AKIA1".into(),
            secret_access_key: "hidden/value".into(),
            session_token: String::new(),
            expires_ms: Some(1),
        };
        assert!(good.is_valid());
        assert!(!format!("{good:?}").contains("hidden"));
        let with = |change: fn(&mut Credentials)| {
            let mut c = good.clone();
            change(&mut c);
            c.is_valid()
        };
        assert!(!with(|c| c.access_key_id.clear()));
        assert!(!with(|c| c.access_key_id = "A/B".into()));
        assert!(!with(|c| c.secret_access_key.clear()));
        assert!(!with(|c| c.session_token = "a\r\nx-amz-acl: public".into()));
        assert!(with(|c| c.session_token = "t".repeat(MAX_TOKEN)));
        assert!(!with(|c| c.session_token = "t".repeat(MAX_TOKEN + 1)));
        assert!(with(|c| c.secret_access_key = "s".repeat(MAX_KEY)));
        assert!(!with(|c| c.secret_access_key = "s".repeat(MAX_KEY + 1)));
    }
}
