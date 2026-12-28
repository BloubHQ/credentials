//! What a response may carry back: captured secrets are redacted, and a response that still
//! holds a secret is dropped.
//!
//! - A captured secret (a token the server just issued) of [`MIN_NEEDLE`] bytes or more is
//!   replaced with [`REDACTED`] wherever it appears raw, JSON-escaped (also with `\/`), or
//!   inside a JSON string written with any other escapes (`a`); a JSON string that holds
//!   it is replaced whole.
//! - A response that then still holds a secret fails with [`Error::Reflection`]: any captured
//!   one (one shorter than [`MIN_NEEDLE`] counts wherever it appears), a rendered value that
//!   holds a secret in reversible form, and a secret field from [`MIN_NEEDLE`] bytes. A field
//!   of [`MIN_ENCODED`] bytes or more is also searched in base64 (both alphabets, inside a
//!   longer value too), in hex, and, when it is not ASCII, as a reader of ISO 8859-1 writes
//!   it.
//!
//! The bytes are searched as they came and with up to three layers of escapes decoded: percent
//! escapes, JSON string escapes and character references of HTML and XML, in any order
//! (module `view`). So a secret, and its base64 or hex, is found under them whatever it holds and
//! whichever bytes an encoder chose to escape.
//!
//! A server that echoes a value in another form (split, compressed in the body, encrypted) is
//! not caught; see the README.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use zeroize::{Zeroize, Zeroizing};

use crate::fields::Fields;
use crate::policy::Policy;
use crate::primitives::{hex, json_escape, pct};
use crate::response::find;
use crate::{Error, Result};

mod delimit;
mod view;

pub use crate::response::REDACTED;
pub(crate) use delimit::Delimited;
use view::View;

/// Shortest secret searched raw.
pub const MIN_NEEDLE: usize = 4;
/// Shortest secret searched in its encoded forms.
pub const MIN_ENCODED: usize = 8;
/// The most bytes a stream search reads at a time: it holds what they read as several times.
const PIECE: usize = 16 * 1024;
/// Longest secret searched in percent, JSON and hex forms.
const ENCODED_LIMIT: usize = 1024 * 1024;

type Bytes = Zeroizing<Vec<u8>>;

/// The secrets of one operation.
pub(crate) struct Secrets<'a> {
    pub policy: &'a Policy,
    pub fields: &'a Fields,
    /// Values captured into secret fields or secret temporary values.
    pub captured: &'a [Bytes],
    /// Rendered values that hold a secret in reversible form.
    pub rendered: &'a [Bytes],
}

fn b64_with<E: Engine>(engine: &E, bytes: &[u8]) -> Result<Bytes> {
    let len = base64::encoded_len(bytes.len(), false).ok_or(Error::Encoding)?;
    let mut out = Zeroizing::new(vec![0u8; len]);
    let written = engine
        .encode_slice(bytes, out.as_mut_slice())
        .map_err(|_| Error::Encoding)?;
    out.truncate(written);
    Ok(out)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

/// `secret` JSON-escaped with every `/` written `\/`.
fn slashed(escaped: &[u8]) -> Bytes {
    let slashes = escaped.iter().filter(|b| **b == b'/').count();
    let mut out = Zeroizing::new(Vec::with_capacity(escaped.len() + slashes));
    for &b in escaped {
        if b == b'/' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out
}

fn replace_all(bytes: &mut Vec<u8>, needle: &[u8], with: &[u8]) {
    let count = memchr::memmem::find_iter(bytes.as_slice(), needle).count();
    if needle.is_empty() || count == 0 {
        return;
    }
    let len = bytes.len() - count * needle.len() + count * with.len();
    let mut out = Vec::with_capacity(len);
    let mut rest = bytes.as_slice();
    while let Some(at) = find(rest, needle) {
        out.extend_from_slice(rest.get(..at).unwrap_or_default());
        out.extend_from_slice(with);
        rest = rest.get(at + needle.len()..).unwrap_or_default();
    }
    out.extend_from_slice(rest);
    bytes.zeroize();
    *bytes = out;
}

/// The spans (with quotes) of the JSON strings in `bytes` that hold a backslash, with their
/// decoded text. Bytes that are not JSON yield what parses as a JSON string.
fn escaped_strings(bytes: &[u8]) -> Vec<(usize, usize, Bytes)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(start) = memchr::memchr(b'"', bytes.get(i..).unwrap_or_default()).map(|p| p + i)
    {
        let mut j = start + 1;
        let mut escaped = false;
        let mut has_escape = false;
        let mut end = None;
        while let Some(&b) = bytes.get(j) {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
                has_escape = true;
            } else if b == b'"' {
                end = Some(j + 1);
                break;
            }
            j += 1;
        }
        let Some(end) = end else {
            break;
        };
        let token = bytes.get(start..end).unwrap_or_default();
        if has_escape && let Ok(mut text) = serde_json::from_slice::<String>(token) {
            out.push((start, end, Zeroizing::new(text.as_bytes().to_vec())));
            text.zeroize();
        }
        i = end;
    }
    out
}

/// Replaces the captured secrets in `bytes` with [`REDACTED`].
pub(crate) fn redact(bytes: &mut Vec<u8>, captured: &[Bytes]) {
    let mut any = false;
    for secret in captured.iter().filter(|s| s.len() >= MIN_NEEDLE) {
        any = true;
        replace_all(bytes, secret, REDACTED);
        let escaped = json_escape(secret);
        replace_all(bytes, &escaped, REDACTED);
        if secret.contains(&b'/') {
            replace_all(bytes, &slashed(&escaped), REDACTED);
        }
    }
    if !any {
        return;
    }
    let spans: Vec<(usize, usize)> = escaped_strings(bytes)
        .into_iter()
        .filter(|(_, _, text)| {
            captured
                .iter()
                .filter(|s| s.len() >= MIN_NEEDLE)
                .any(|s| contains(text, s))
        })
        .map(|(start, end, _)| (start, end))
        .collect();
    if spans.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(bytes.len() + spans.len() * (REDACTED.len() + 2));
    let mut at = 0;
    for (start, end) in spans {
        out.extend_from_slice(bytes.get(at..start).unwrap_or_default());
        out.push(b'"');
        out.extend_from_slice(REDACTED);
        out.push(b'"');
        at = end;
    }
    out.extend_from_slice(bytes.get(at..).unwrap_or_default());
    bytes.zeroize();
    *bytes = out;
}

/// The base64 characters of `secret` in a longer value, where it starts `offset` bytes (0 to
/// 2) into a group of three: only the characters that the secret's bits alone decide, so the
/// first and last ones, which take bits of the bytes around it, are left out.
fn b64_aligned<E: Engine>(engine: &E, secret: &[u8], offset: usize) -> Result<Bytes> {
    let mut grouped = Zeroizing::new(Vec::with_capacity(offset + secret.len()));
    grouped.resize(offset, 0);
    grouped.extend_from_slice(secret);
    let all = b64_with(engine, &grouped)?;
    // Character k carries bits 6k to 6k + 6 of the value; the secret holds bits
    // 8 * offset to 8 * (offset + len).
    let first = (8 * offset).div_ceil(6);
    let last = (8 * (offset + secret.len())) / 6;
    Ok(Zeroizing::new(
        all.get(first..last).unwrap_or_default().to_vec(),
    ))
}

/// The needles of a search. Each is searched in every [`View`] of the bytes.
#[derive(Default)]
pub(crate) struct Search {
    /// Searched as they are.
    exact: Vec<Bytes>,
    /// Secrets with a space, written with `+` for it, as a form body does: searched with every
    /// space read as `+`.
    spaced: Vec<Bytes>,
    /// Lowercase hex, searched with ASCII letters lowercased.
    folded: Vec<Bytes>,
}

fn push_new(list: &mut Vec<Bytes>, needle: Bytes) {
    if !needle.is_empty() && !list.contains(&needle) {
        list.push(needle);
    }
}

/// `bytes` with every space as `+`.
fn plus(bytes: &[u8]) -> Bytes {
    let mut out = Zeroizing::new(bytes.to_vec());
    for b in out.iter_mut().filter(|b| **b == b' ') {
        *b = b'+';
    }
    out
}

/// `value` without the white space and control characters around it, which a server that reads
/// a header or a parameter often strips; `value` itself when little is left.
fn trimmed(value: &[u8]) -> &[u8] {
    let inner = |b: &u8| *b > b' ' && *b != 0x7f;
    let start = value.iter().position(inner).unwrap_or(0);
    let end = value.iter().rposition(inner).map_or(0, |at| at + 1);
    value
        .get(start..end)
        .filter(|left| left.len() >= MIN_NEEDLE)
        .unwrap_or(value)
}

/// `value` as a reader of ISO 8859-1 writes it in UTF-8: a character for each byte.
fn latin1(value: &[u8]) -> Bytes {
    let mut out = Zeroizing::new(Vec::with_capacity(value.len().saturating_mul(2)));
    let mut utf8 = [0u8; 4];
    for &b in value {
        out.extend_from_slice(char::from(b).encode_utf8(&mut utf8).as_bytes());
    }
    utf8.zeroize();
    out
}

impl Search {
    /// Searches for `value` as it is, wherever it stands.
    fn add(&mut self, value: &[u8]) {
        push_new(&mut self.exact, Zeroizing::new(value.to_vec()));
    }

    /// Searches for a secret field: raw from [`MIN_NEEDLE`] bytes, in its encoded forms from
    /// [`MIN_ENCODED`] bytes.
    pub(crate) fn add_field(&mut self, value: &[u8]) -> Result<()> {
        if value.len() < MIN_NEEDLE {
            return Ok(());
        }
        let value = trimmed(value);
        self.add(value);
        if value.contains(&b' ') {
            push_new(&mut self.spaced, plus(value));
        }
        if value.len() < MIN_ENCODED {
            return Ok(());
        }
        for offset in 0..3 {
            push_new(
                &mut self.exact,
                b64_aligned(&STANDARD_NO_PAD, value, offset)?,
            );
            push_new(
                &mut self.exact,
                b64_aligned(&URL_SAFE_NO_PAD, value, offset)?,
            );
        }
        if value.len() <= ENCODED_LIMIT {
            push_new(&mut self.folded, hex(value));
            if !value.is_ascii() {
                self.add(&latin1(value));
            }
        }
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.spaced.is_empty() && self.folded.is_empty()
    }

    /// The length of the longest needle.
    pub(crate) fn longest(&self) -> usize {
        self.exact
            .iter()
            .chain(&self.spaced)
            .chain(&self.folded)
            .map(|n| n.len())
            .max()
            .unwrap_or(0)
    }

    /// `text` as each set of needles is searched in it.
    fn readings<T>(
        &self,
        text: &[u8],
        mut each: impl FnMut(&[u8], &[Bytes]) -> Option<T>,
    ) -> Option<T> {
        if let Some(found) = each(text, &self.exact) {
            return Some(found);
        }
        if !self.spaced.is_empty()
            && let Some(found) = each(&plus(text), &self.spaced)
        {
            return Some(found);
        }
        if self.folded.is_empty() {
            return None;
        }
        each(&Zeroizing::new(text.to_ascii_lowercase()), &self.folded)
    }

    fn found_in(&self, text: &[u8]) -> bool {
        self.readings(text, |text, needles| {
            needles.iter().any(|n| contains(text, n)).then_some(())
        })
        .is_some()
    }

    /// Whether `bytes` hold a secret: as they are, or under layers of escapes.
    pub(crate) fn found(&self, bytes: &[u8]) -> bool {
        !self.is_empty() && view::any(bytes, &|text| self.found_in(text))
    }

    /// Whether an occurrence of a secret, in any of `views`, covers a byte of the raw bytes
    /// `start..end`.
    pub(crate) fn overlaps(&self, views: &[View], start: usize, end: usize) -> bool {
        let reach = self.longest().saturating_sub(1);
        views.iter().any(|view| {
            let from = view.first_past(start).saturating_sub(reach);
            // The byte that holds the last raw byte of the range, and what may follow it.
            let to = view
                .first_past(end)
                .saturating_add(reach.saturating_add(1))
                .min(view.bytes.len());
            let near = view.bytes.get(from..to).unwrap_or_default();
            self.readings(near, |text, needles| {
                needles.iter().find_map(|needle| {
                    let mut at = 0;
                    while let Some(i) = text.get(at..).and_then(|rest| find(rest, needle)) {
                        let (first, last) = view.raw_span(from + at + i, needle.len());
                        if first < end && last > start {
                            return Some(());
                        }
                        at += i + 1;
                    }
                    None
                })
            })
            .is_some()
        })
    }

    /// Whether bytes after the raw bytes of `views` could complete an occurrence of a secret
    /// that starts before `end`: the end of some view, from a byte before `end`, is the start
    /// of a needle, or an escape that more bytes could change starts before `end`.
    pub(crate) fn open(&self, views: &[View], end: usize) -> bool {
        let longest = self.longest();
        views.iter().any(|view| {
            let settled = view.settled();
            let from = settled.len().saturating_sub(longest);
            let text = settled.get(from..).unwrap_or_default();
            self.readings(text, |text, needles| {
                needles
                    .iter()
                    .any(|needle| view.raw_at(settled.len() - border(needle, text)) < end)
                    .then_some(())
            })
            .is_some()
        })
    }
}

/// The length of the longest proper prefix of `needle` that ends `text`.
fn border(needle: &[u8], text: &[u8]) -> usize {
    let m = needle.len();
    if m < 2 {
        return 0;
    }
    // A proper prefix is shorter than the needle: only the end of the text matters.
    let text = text
        .get(text.len().saturating_sub(m - 1)..)
        .unwrap_or_default();
    let mut fail: Zeroizing<Vec<usize>> = Zeroizing::new(vec![0; m]);
    let mut k = 0;
    for i in 1..m {
        let c = needle.get(i);
        while k > 0 && needle.get(k) != c {
            k = fail.get(k - 1).copied().unwrap_or(0);
        }
        if needle.get(k) == c {
            k += 1;
        }
        if let Some(slot) = fail.get_mut(i) {
            *slot = k;
        }
    }
    let mut k = 0;
    for c in text {
        while k > 0 && needle.get(k) != Some(c) {
            k = fail.get(k - 1).copied().unwrap_or(0);
        }
        if needle.get(k) == Some(c) {
            k += 1;
        }
        if k == m {
            k = fail.get(m - 1).copied().unwrap_or(0);
        }
    }
    k
}

/// The needles of the reflection check.
fn needles(s: &Secrets<'_>) -> Result<Search> {
    let mut out = Search::default();
    for value in s.captured {
        out.add(value);
    }
    for value in s.rendered.iter().filter(|r| r.len() >= MIN_NEEDLE) {
        out.add(value);
    }
    for (name, value) in s.fields.values() {
        if s.policy.is_secret(name) {
            out.add_field(value)?;
        }
    }
    Ok(out)
}

/// Fails with [`Error::Reflection`] when `bytes` holds a secret in a known form.
pub(crate) fn check(bytes: &[u8], s: &Secrets<'_>) -> Result<()> {
    if needles(s)?.found(bytes) {
        return Err(Error::Reflection);
    }
    Ok(())
}

/// Redacts and checks `bytes`; zeroizes them when the check fails.
pub(crate) fn release(mut bytes: Vec<u8>, s: &Secrets<'_>) -> Result<Vec<u8>> {
    redact(&mut bytes, s.captured);
    if let Err(error) = check(&bytes, s) {
        bytes.zeroize();
        return Err(error);
    }
    Ok(bytes)
}

/// The reflection search over a response that arrives in parts (a streamed body, the
/// messages of a WebSocket): the search of a whole response, of each part together with the
/// end of the bytes before it. A secret split across parts is found before any byte of it is
/// released.
///
/// What is held back is as much as a secret could need that more bytes complete: the bytes the
/// last `n - 1` bytes of each view come from, where `n` is the length of the longest form of a
/// secret. So it depends on the escapes in the response and on how long the secrets are, never
/// on what they are: a caller who has a guess echoed learns nothing from what is held back.
/// Captured secrets are not redacted in a stream: one stops it.
pub struct Scrubber {
    search: Search,
    tail: Bytes,
}

impl Scrubber {
    pub(crate) fn new(secrets: &Secrets<'_>) -> Result<Self> {
        Ok(Self::with_search(needles(secrets)?))
    }

    fn with_search(search: Search) -> Self {
        Self {
            search,
            tail: Zeroizing::new(Vec::new()),
        }
    }

    /// A scrubber that searches for these byte strings.
    pub fn with_needles(needles: Vec<Zeroizing<Vec<u8>>>) -> Self {
        let mut search = Search::default();
        for needle in needles {
            search.add(&needle);
        }
        Self::with_search(search)
    }

    /// A scrubber that searches for `secret` as for a secret field of a record: raw and in
    /// every encoded form the search knows.
    pub fn for_secret(secret: &[u8]) -> Result<Self> {
        let mut search = Search::default();
        search.add_field(secret)?;
        Ok(Self::with_search(search))
    }

    /// How many bytes of a text without escapes are held back.
    pub fn hold(&self) -> usize {
        self.search.longest().saturating_sub(1)
    }

    /// Searches `chunk` with the bytes held back before it, and releases what can no longer
    /// be part of a secret. Fails with [`Error::Reflection`] when a secret is found; nothing
    /// of the window is released then.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.search.is_empty() {
            return Ok(Zeroizing::new(chunk.to_vec()));
        }
        let mut released = Zeroizing::new(Vec::with_capacity(self.tail.len() + chunk.len()));
        for piece in chunk.chunks(PIECE) {
            let mut window = Zeroizing::new(Vec::with_capacity(self.tail.len() + piece.len()));
            window.extend_from_slice(&self.tail);
            window.extend_from_slice(piece);
            self.tail = Zeroizing::new(Vec::new());
            let views = View::all(&window);
            if views.iter().any(|view| self.search.found_in(&view.bytes)) {
                return Err(Error::Reflection);
            }
            let cut = view::cut_before(&views, None, self.search.longest());
            released.extend_from_slice(window.get(..cut).unwrap_or_default());
            self.tail = Zeroizing::new(window.get(cut..).unwrap_or_default().to_vec());
        }
        Ok(released)
    }

    /// The bytes still held back, at the end of the response (they were searched).
    pub fn finish(&mut self) -> Zeroizing<Vec<u8>> {
        core::mem::take(&mut self.tail)
    }

    /// Searches one whole message (a WebSocket message goes back whole or not at all) with
    /// the end of the messages before it, and keeps its end for the next one. A secret split
    /// across two messages is found when the second arrives; the first was released, but it
    /// held only part of the secret.
    pub fn message(&mut self, data: &[u8]) -> Result<()> {
        self.push(data).map(drop)
    }

    /// Searches for one more value from now on (a frame template rendered a secret).
    pub(crate) fn add(&mut self, needle: Zeroizing<Vec<u8>>) {
        self.search.add(&needle);
    }
}

/// Written forms of `secret` a server may echo, as common encoders write it alone (for tests
/// and the fuzz target): raw; from [`MIN_ENCODED`] bytes base64 in both alphabets, JSON
/// escaping, percent encoding in upper and lower case, and hex in lower, upper and mixed
/// case. [`Scrubber::for_secret`] finds each, inside a longer value too.
pub fn forms(secret: &[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let mut out = vec![Zeroizing::new(secret.to_vec())];
    if secret.len() >= MIN_ENCODED {
        out.push(b64_with(&STANDARD_NO_PAD, secret)?);
        out.push(b64_with(&URL_SAFE_NO_PAD, secret)?);
        let escaped = json_escape(secret);
        if escaped.as_slice() != secret {
            out.push(escaped);
        }
        let encoded = pct(secret);
        if encoded.as_slice() != secret {
            // The escapes in lower case, the rest as it is.
            let mut lower = Zeroizing::new(encoded.to_vec());
            let mut after = 0;
            for b in lower.iter_mut() {
                if *b == b'%' {
                    after = 2;
                } else if after > 0 {
                    after -= 1;
                    b.make_ascii_lowercase();
                }
            }
            out.push(encoded);
            push_new(&mut out, lower);
        }
        let lower = hex(secret);
        // Every other letter in upper case.
        let mut letters = 0usize;
        let mixed: Bytes = Zeroizing::new(
            lower
                .iter()
                .map(|c| {
                    if c.is_ascii_alphabetic() {
                        letters += 1;
                        if letters.is_multiple_of(2) {
                            return c.to_ascii_uppercase();
                        }
                    }
                    *c
                })
                .collect(),
        );
        out.push(Zeroizing::new(lower.to_ascii_uppercase()));
        out.push(lower);
        push_new(&mut out, mixed);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// `secret` with every byte written as a `\u00XX` JSON escape.
    fn u_escaped(secret: &[u8]) -> Vec<u8> {
        secret
            .iter()
            .flat_map(|b| format!("\\u{:04x}", b).into_bytes())
            .collect()
    }

    #[test]
    fn a_secret_split_at_every_offset_in_every_form_is_caught() {
        let secret = b"s3cr3t-T0KEN/+=\"value";
        let mut written = forms(secret).unwrap();
        assert_eq!(written.len(), 9);
        written.push(Zeroizing::new(u_escaped(secret)));
        // In the middle of an SSE stream: before and after it, other bytes.
        for (f, form) in written.iter().enumerate() {
            let mut stream = b"data: {\"a\":\"".to_vec();
            let start = stream.len();
            stream.extend_from_slice(form);
            stream.extend_from_slice(b"\"}\n\n");
            for split in 1..form.len() {
                let mut s = Scrubber::for_secret(secret).unwrap();
                let first = s.push(&stream[..start + split]).unwrap();
                // Nothing of the secret's form left with the first part.
                assert!(first.len() <= start, "released into the secret");
                assert_eq!(
                    s.push(&stream[start + split..]),
                    Err(Error::Reflection),
                    "form {f} split at {split} not caught"
                );
            }
        }
    }

    #[test]
    fn clean_streams_pass_whole_and_in_order() {
        let secret = b"0123456789abcdef";
        let mut s = Scrubber::with_needles(forms(secret).unwrap());
        let text: Vec<u8> = (0..5000u32)
            .flat_map(|i| format!("data: {i} \\u0041 \\\\ x\n").into_bytes())
            .collect();
        let mut out = Vec::new();
        for chunk in text.chunks(37) {
            out.extend_from_slice(&s.push(chunk).unwrap());
        }
        out.extend_from_slice(&s.finish());
        assert_eq!(out, text);
        assert_eq!(s.hold(), 32 - 1);
    }

    #[test]
    fn escapes_cut_at_the_hold_stay_in_step() {
        // An escaped backslash just before an escape of the secret's first byte: a decoding
        // that started between the two backslashes would miss it.
        let secret = b"ZZZZZZZZ";
        let mut stream = vec![b'x'; 200];
        stream.extend_from_slice(b"\\\\");
        stream.extend_from_slice(&u_escaped(secret));
        for split in 1..stream.len() {
            let mut s = Scrubber::with_needles(forms(secret).unwrap());
            let found = s
                .push(&stream[..split])
                .and_then(|_| s.push(&stream[split..]));
            assert_eq!(found, Err(Error::Reflection));
        }
    }

    #[test]
    fn redacts_every_written_form() {
        let secret = Zeroizing::new(b"abc/defghij".to_vec());
        // `a` as a JSON encoder may write it: backslash, u, 0061.
        let unicode_a = format!("{}u0061", char::from(0x5c));
        let mut bytes = format!(
            r#"{{"t":"abc/defghij","u":"abc\/defghij","v":"{unicode_a}bc/defghij","w":"x"}}"#
        )
        .into_bytes();
        redact(&mut bytes, &[secret]);
        assert_eq!(
            bytes,
            br#"{"t":"[redacted]","u":"[redacted]","v":"[redacted]","w":"x"}"#
        );
    }

    /// A secret field of 31 bytes (not a multiple of three) with reserved characters and
    /// spaces.
    const FIELD: &[u8] = b"p@ss/w0rd+key=1&x horse staple!";

    fn field_policy() -> (Policy, Fields) {
        let policy = Policy {
            item: None,
            fields: vec![crate::policy::FieldSpec::secret("key")],
            callers: vec![],
            operations: vec![],
        };
        let mut fields = Fields::new();
        fields.insert("key", FIELD.to_vec()).unwrap();
        (policy, fields)
    }

    fn found(bytes: &[u8]) -> bool {
        let (policy, fields) = field_policy();
        let secrets = Secrets {
            policy: &policy,
            fields: &fields,
            captured: &[],
            rendered: &[],
        };
        check(bytes, &secrets) == Err(Error::Reflection)
    }

    /// The written forms a server may echo the field in that are not the field alone, in
    /// one encoder's exact output: base64 inside a longer value at every alignment, percent
    /// encoding in lowercase, with `+` for spaces, or leaving reserved characters raw, and
    /// hex in mixed case.
    fn embedded_forms() -> Vec<(String, Vec<u8>)> {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE};
        let mut out = Vec::new();
        for (alphabet, engine) in [("standard", &STANDARD), ("url-safe", &URL_SAFE)] {
            for offset in 0..3usize {
                // Bytes before the field (so it starts `offset` bytes into a group of three)
                // and after it.
                let mut value = b"\xfb\xff"[..offset].to_vec();
                value.extend_from_slice(FIELD);
                value.extend_from_slice(b"\xff\xfe\xfd");
                let mut written = b"blob=".to_vec();
                written.extend_from_slice(engine.encode(&value).as_bytes());
                out.push((format!("{alphabet} base64 at offset {offset}"), written));
            }
        }
        let lower: Vec<u8> = pct(FIELD).to_ascii_lowercase();
        out.push(("lowercase percent".into(), lower));
        let mut plus = Vec::new();
        for &b in FIELD {
            match b {
                b' ' => plus.push(b'+'),
                b if b.is_ascii_alphanumeric() => plus.push(b),
                b => plus.extend_from_slice(format!("%{b:02X}").as_bytes()),
            }
        }
        out.push(("percent with + for spaces".into(), plus));
        let mut partial = Vec::new();
        for &b in FIELD {
            match b {
                b'@' | b' ' | b'&' => partial.extend_from_slice(format!("%{b:02x}").as_bytes()),
                b => partial.push(b),
            }
        }
        out.push(("percent leaving reserved characters raw".into(), partial));
        let mixed: Vec<u8> = hex(FIELD)
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if i % 3 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    *c
                }
            })
            .collect();
        out.push(("mixed-case hex".into(), mixed));
        out
    }

    #[test]
    fn a_field_inside_a_longer_encoded_value_is_found() {
        let mut missed = Vec::new();
        for (name, written) in embedded_forms() {
            let mut response = b"HTTP/1.1 200 OK\r\n\r\n{\"v\":\"".to_vec();
            response.extend_from_slice(&written);
            response.extend_from_slice(b"\"}");
            if !found(&response) {
                missed.push(name);
            }
        }
        assert!(missed.is_empty(), "not found: {missed:?}");
    }

    #[test]
    fn the_stream_search_finds_the_new_forms_split_at_every_offset() {
        let (policy, fields) = field_policy();
        let secrets = Secrets {
            policy: &policy,
            fields: &fields,
            captured: &[],
            rendered: &[],
        };
        let mut missed = Vec::new();
        for (name, written) in embedded_forms() {
            let mut stream = b"data: ".to_vec();
            let start = stream.len();
            stream.extend_from_slice(&written);
            stream.extend_from_slice(b"\n\n");
            for split in 1..written.len() {
                let mut s = Scrubber::new(&secrets).unwrap();
                let first = s.push(&stream[..start + split]);
                let caught = match first {
                    Err(_) => true,
                    Ok(released) => {
                        assert!(released.len() <= start, "{name}: released into the form");
                        s.push(&stream[start + split..]).is_err()
                    }
                };
                if !caught {
                    missed.push(format!("{name} split at {split}"));
                    break;
                }
            }
        }
        assert!(missed.is_empty(), "not found: {missed:?}");
    }

    #[test]
    fn encoded_text_without_the_field_passes() {
        use base64::engine::general_purpose::STANDARD;
        let mut response = b"q=a%2Fb+c%40d&h=DEADbeef00112233aabbCCdd&b=".to_vec();
        let other: Vec<u8> = (0u8..=255).collect();
        response.extend_from_slice(STANDARD.encode(&other).as_bytes());
        response.extend_from_slice(b"&p=%25%2B%2b+%zz%4");
        assert!(!found(&response));
        // The field's first bytes alone, in each form, are not the field.
        let short = &FIELD[..MIN_ENCODED - 1];
        let mut partial = pct(short).to_ascii_lowercase();
        partial.extend_from_slice(&hex(short));
        assert!(!found(&partial));
    }

    #[test]
    fn escaped_strings_are_decoded() {
        let text = format!(r#"a "b\"c" "plain" "{}u0041""#, char::from(0x5c));
        let found = escaped_strings(text.as_bytes());
        let texts: Vec<&[u8]> = found.iter().map(|(_, _, t)| t.as_slice()).collect();
        assert_eq!(texts, [&b"b\"c"[..], b"A"]);
    }

    fn percent_all(text: &[u8]) -> Vec<u8> {
        text.iter()
            .flat_map(|b| format!("%{b:02X}").into_bytes())
            .collect()
    }

    /// Escaped as an HTML writer does, with `reference` for the characters it must escape.
    fn html(text: &[u8], reference: fn(u8) -> String) -> Vec<u8> {
        text.iter()
            .flat_map(|&b| match b {
                b'&' | b'<' | b'>' | b'"' | b'\'' | b'=' | b'/' => reference(b).into_bytes(),
                b => vec![b],
            })
            .collect()
    }

    fn named(b: u8) -> String {
        match b {
            b'&' => "&amp;".into(),
            b'<' => "&lt;".into(),
            b'>' => "&gt;".into(),
            b'"' => "&quot;".into(),
            b'\'' => "&apos;".into(),
            b => format!("&#{b};"),
        }
    }

    fn numbered(b: u8) -> String {
        format!("&#x{b:02X};")
    }

    /// A field with a character of every kind an encoder escapes, spaces at its ends and a
    /// character outside ASCII.
    const LAYERED: &[u8] = b" s3cr3t&T0K'EN/+=\"\\v\xc3\xa9 x<y ";

    /// What a server may make of [`LAYERED`] with more than one encoder, or with one the
    /// single forms leave out.
    fn layered_forms() -> Vec<(&'static str, Vec<u8>)> {
        use base64::engine::general_purpose::STANDARD;
        let json = |text: &[u8]| json_escape(text).to_vec();
        let once = |text: &[u8]| pct(text).to_vec();
        let core = trimmed(LAYERED);
        let blob = STANDARD.encode([b"user:", LAYERED].concat()).into_bytes();
        vec![
            ("percent twice", once(&once(LAYERED))),
            ("percent three times", once(&once(&once(LAYERED)))),
            ("JSON in JSON", json(&json(LAYERED))),
            ("JSON in JSON in JSON", json(&json(&json(LAYERED)))),
            ("HTML, named", html(LAYERED, named)),
            ("HTML, numbered", html(LAYERED, numbered)),
            ("HTML twice", html(&html(LAYERED, named), named)),
            ("HTML in JSON", json(&html(LAYERED, numbered))),
            ("a URL in HTML in JSON", json(&html(&once(LAYERED), named))),
            ("JSON in a URL", percent_all(&json(LAYERED))),
            ("base64 in a URL", percent_all(&blob)),
            ("base64 with \\/", slashed(&blob).to_vec()),
            ("hex in a URL", percent_all(&hex(LAYERED))),
            ("without the spaces around it", core.to_vec()),
            (
                "base64 without the spaces",
                STANDARD.encode(core).into_bytes(),
            ),
            ("read as ISO 8859-1", latin1(LAYERED).to_vec()),
            ("read as ISO 8859-1, in JSON", json(&latin1(LAYERED))),
        ]
    }

    #[test]
    fn a_secret_under_layers_of_escapes_is_found_whole_and_split() {
        let mut missed = Vec::new();
        for (name, written) in layered_forms() {
            let mut stream = b"data: {\"a\":\"".to_vec();
            let start = stream.len();
            stream.extend_from_slice(&written);
            stream.extend_from_slice(b"\"}\n\n");
            let policy = Policy {
                item: None,
                fields: vec![crate::policy::FieldSpec::secret("key")],
                callers: vec![],
                operations: vec![],
            };
            let mut fields = Fields::new();
            fields.insert("key", LAYERED.to_vec()).unwrap();
            let secrets = Secrets {
                policy: &policy,
                fields: &fields,
                captured: &[],
                rendered: &[],
            };
            if check(&stream, &secrets) != Err(Error::Reflection) {
                missed.push(name.to_string());
                continue;
            }
            for split in 1..written.len() {
                let mut s = Scrubber::for_secret(LAYERED).unwrap();
                let caught = match s.push(&stream[..start + split]) {
                    Err(_) => true,
                    Ok(released) => {
                        assert!(
                            released.len() <= start,
                            "{name}: released into it at {split}"
                        );
                        s.push(&stream[start + split..]).is_err()
                    }
                };
                if !caught {
                    missed.push(format!("{name}, split at {split}"));
                    break;
                }
            }
        }
        assert!(missed.is_empty(), "not found: {missed:#?}");
    }

    /// Numbers that look random, the same in each run.
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as usize % n
        }
    }

    /// `text` after an encoder that escapes what it must and, at random, more.
    fn encoded_at_random(text: &[u8], numbers: &mut Numbers) -> Vec<u8> {
        let kind = view::Kind::ALL[numbers.below(3)];
        let more = numbers.below(4);
        let mut out = Vec::new();
        for c in String::from_utf8(text.to_vec()).unwrap().chars() {
            let must = match kind {
                view::Kind::Percent => c == '%' || c == ' ' || !c.is_ascii(),
                view::Kind::Json => c == '"' || c == '\\' || c.is_control(),
                view::Kind::Reference => c == '&' || c == '<' || c == '"',
            };
            let mut utf8 = [0; 4];
            let raw = c.encode_utf8(&mut utf8).as_bytes();
            if !must && numbers.below(4) >= more {
                out.extend_from_slice(raw);
                continue;
            }
            match kind {
                view::Kind::Percent => out.extend_from_slice(&percent_all(raw)),
                view::Kind::Json => {
                    for unit in c.encode_utf16(&mut [0; 2]) {
                        out.extend_from_slice(format!("\\u{unit:04x}").as_bytes());
                    }
                }
                view::Kind::Reference => {
                    out.extend_from_slice(format!("&#{};", u32::from(c)).as_bytes());
                }
            }
        }
        out
    }

    #[test]
    fn a_secret_under_any_three_encoders_is_found_in_any_pieces() {
        const PARTS: [&str; 16] = [
            "a",
            "Z",
            "0",
            "f",
            "%",
            "4",
            "1",
            "\\",
            "n",
            "u",
            "&",
            "#",
            ";",
            " ",
            "\u{e9}",
            "\u{1f600}",
        ];
        let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
        for round in 0..4_000 {
            let len = 4 + numbers.below(20);
            // Its ends are plain: what stands around it cannot join them into an escape.
            let inner: String = (0..len)
                .map(|_| PARTS[numbers.below(PARTS.len())])
                .collect();
            let secret = format!("K-{inner}-K").into_bytes();
            let mut written = secret.clone();
            for _ in 0..numbers.below(4) {
                written = encoded_at_random(&written, &mut numbers);
            }
            let mut stream = b"x %5C\\\\ &amp; ".to_vec();
            let start = stream.len();
            stream.extend_from_slice(&written);
            stream.extend_from_slice(b" y");
            let step = 1 + numbers.below(stream.len());
            let mut s = Scrubber::for_secret(&secret).unwrap();
            let mut released = 0;
            let mut caught = false;
            for piece in stream.chunks(step) {
                match s.push(piece) {
                    Ok(out) => released += out.len(),
                    Err(_) => {
                        caught = true;
                        break;
                    }
                }
            }
            let shown = String::from_utf8_lossy(&stream);
            assert!(caught, "round {round}, in steps of {step}: {shown}");
            assert!(released <= start, "round {round}: released into {shown}");
        }
    }

    #[test]
    fn what_a_stream_holds_back_tells_nothing_of_the_secret() {
        // The caller has a guess echoed: the right one and a wrong one look alike.
        let secret = b"0123456789abcdef";
        type Encoder = fn(&[u8]) -> Vec<u8>;
        let encoders: [Encoder; 5] = [
            <[u8]>::to_vec,
            percent_all,
            u_escaped,
            |t| hex(t).to_vec(),
            |t| percent_all(&u_escaped(t)),
        ];
        for encode in encoders {
            for len in 1..secret.len() {
                let released = |guess: &[u8]| {
                    let mut s = Scrubber::for_secret(secret).unwrap();
                    let mut text = vec![b'.'; 2000];
                    text.extend_from_slice(&encode(guess));
                    s.push(&text).unwrap().len()
                };
                let right = &secret[..len];
                let mut wrong = right.to_vec();
                wrong[len - 1] = b'!';
                // The same kinds of bytes, so the same number of escapes.
                assert_eq!(released(right), released(&wrong));
            }
        }
    }

    #[test]
    fn streams_full_of_escapes_come_out_whole() {
        let mut text = Vec::new();
        for i in 0..400u32 {
            text.extend_from_slice(
                format!(
                    "{i} %25%2{} \\\\\\\\u00e9 &amp;#x4{};&#60 %C3%A9\\",
                    i % 10,
                    i % 10
                )
                .as_bytes(),
            );
        }
        for step in [1, 2, 3, 7, 64, 1000] {
            let mut s = Scrubber::for_secret(LAYERED).unwrap();
            let mut out = Vec::new();
            for chunk in text.chunks(step) {
                out.extend_from_slice(&s.push(chunk).unwrap());
            }
            out.extend_from_slice(&s.finish());
            assert_eq!(out, text, "in steps of {step}");
        }
    }

    #[test]
    #[ignore = "a measurement: cargo test --release -p engine --lib reflection -- --ignored --nocapture"]
    fn how_fast_a_response_is_searched() {
        let plain: Vec<u8> = (0..60_000u32)
            .flat_map(|i| format!("{{\"id\":{i},\"n\":\"x y\"}}\n").into_bytes())
            .collect();
        let escaped: Vec<u8> = (0..60_000u32)
            .flat_map(|i| format!("{{\\\"id\\\":{i},%22n%22}}\n").into_bytes())
            .collect();
        let secret: Vec<u8> = (0..40u8).map(|i| b'A' + i % 26).collect();
        // Every kind of escape in every order: what a server that wants to cost time sends.
        let mut worst = Vec::new();
        for a in ["%25", "\\\\", "&amp;"] {
            for b in ["%25", "\\\\", "&amp;"] {
                worst.extend_from_slice(format!("{a}5c{b}23{a}amp;").as_bytes());
            }
        }
        let worst = worst.repeat(2_000_000 / worst.len());
        for (name, text) in [("plain", &plain), ("escaped", &escaped), ("worst", &worst)] {
            let rate =
                |start: std::time::Instant| text.len() as f64 / 1e6 / start.elapsed().as_secs_f64();
            let policy = Policy {
                item: None,
                fields: vec![crate::policy::FieldSpec::secret("key")],
                callers: vec![],
                operations: vec![],
            };
            let mut fields = Fields::new();
            fields.insert("key", secret.clone()).unwrap();
            let secrets = Secrets {
                policy: &policy,
                fields: &fields,
                captured: &[],
                rendered: &[],
            };
            let start = std::time::Instant::now();
            for _ in 0..20 {
                check(text, &secrets).unwrap();
            }
            let whole = rate(start) * 20.0;
            for step in [100, 4096] {
                let mut s = Scrubber::for_secret(&secret).unwrap();
                let start = std::time::Instant::now();
                for chunk in text.chunks(step) {
                    s.push(chunk).unwrap();
                }
                println!("{name}: stream in {step}: {:.0} MB/s", rate(start));
            }
            println!("{name}: whole {whole:.0} MB/s");
        }
    }
}
