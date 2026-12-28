//! Reading responses: the parts a capture names, and the response handed back.
//!
//! A response is parsed into status, headers, a decoded body and trailers before anything is
//! captured or handed back, so a secret cannot hide in the framing: interim `1xx` responses
//! are skipped, a chunked body is joined, and a body the engine cannot read as plain bytes
//! (`Content-Encoding` other than `identity`, a partial `Content-Range`, a transfer coding
//! other than `chunked`) is refused. The caller gets the parsed response ([`Response`]), never
//! the bytes of the wire. A response read as it arrives goes through the same rules, part by
//! part ([`BodyDecoder`]).

use serde_json::value::RawValue;
use zeroize::{Zeroize, Zeroizing};

use crate::policy::{BodyProjection, Projection, Source};
use crate::{Error, Result};

/// Longest response the engine reads, in bytes.
pub const MAX_RESPONSE: usize = 16 * 1024 * 1024;
/// Longest status line and headers of one response, in bytes; also the longest trailers.
pub const MAX_HEAD: usize = 64 * 1024;
/// Most headers of one response; also the most trailers.
pub const MAX_RESPONSE_HEADERS: usize = 128;
/// Longest captured value, in bytes.
pub const MAX_CAPTURE: usize = 64 * 1024;
/// Longest chunk size line, in bytes.
const MAX_CHUNK_LINE: usize = 1024;
/// What replaces a captured secret in a response handed back.
pub const REDACTED: &[u8] = b"[redacted]";

fn invalid(rule: &'static str) -> Error {
    Error::ResponseInvalid { rule }
}

pub(crate) type Fields = Vec<(String, Zeroizing<Vec<u8>>)>;

/// The response of an operation, as the caller gets it: after redaction and the reflection
/// check. The body is decoded (no chunked framing); `Content-Length` and `Transfer-Encoding`
/// are not among the headers. Trailers (gRPC's `grpc-status`, say) come apart from the
/// headers.
///
/// In JSON, header values and the body are base64url.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub(crate) status: u16,
    #[serde(with = "crate::encoding::b64_pairs")]
    pub(crate) headers: Vec<(String, Vec<u8>)>,
    #[serde(with = "crate::encoding::b64_vec")]
    pub(crate) body: Vec<u8>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "crate::encoding::b64_pairs"
    )]
    pub(crate) trailers: Vec<(String, Vec<u8>)>,
    pub(crate) log_seqs: Vec<u64>,
}

impl Response {
    /// The status code.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The value of the first header with this name (case does not matter).
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// All headers, in order.
    pub fn headers(&self) -> &[(String, Vec<u8>)] {
        &self.headers
    }

    /// The value of the first trailer with this name (case does not matter).
    pub fn trailer(&self, name: &str) -> Option<&[u8]> {
        self.trailers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// All trailers the projection lets back, in order.
    pub fn trailers(&self) -> &[(String, Vec<u8>)] {
        &self.trailers
    }

    /// The body.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The sequence numbers of the log entries of the requests of the operation.
    pub fn log_seqs(&self) -> &[u64] {
        &self.log_seqs
    }

    /// The response as HTTP/1.1 bytes with a `Content-Length`; trailers follow the body as
    /// field lines, so the reflection search covers them too.
    pub fn to_bytes(&self) -> Vec<u8> {
        let len = 32
            + self
                .headers
                .iter()
                .chain(&self.trailers)
                .map(|(n, v)| n.len() + v.len() + 4)
                .sum::<usize>()
            + self.body.len();
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(format!("HTTP/1.1 {}\r\n", self.status).as_bytes());
        for (name, value) in &self.headers {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", self.body.len()).as_bytes());
        out.extend_from_slice(&self.body);
        for (name, value) in &self.trailers {
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
        }
        out
    }

    fn wipe(&mut self) {
        self.body.zeroize();
        for (_, value) in self.headers.iter_mut().chain(self.trailers.iter_mut()) {
            value.zeroize();
        }
    }
}

impl Drop for Response {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Reads one complete HTTP/1.1 response to a request that is not HEAD, for a program that
/// sends a request of its own over a [`Transport`](crate::egress::Transport): the status and
/// the body.
pub fn read_reply(bytes: &[u8]) -> Result<(u16, Zeroizing<Vec<u8>>)> {
    Http::parse_reply(bytes, false).map(|http| (http.status, http.body))
}

/// An HTTP/1.1 response, parsed.
pub(crate) struct Http {
    pub status: u16,
    pub headers: Fields,
    pub body: Zeroizing<Vec<u8>>,
    pub trailers: Fields,
}

pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    memchr::memmem::find(haystack, needle)
}

/// The size of a chunk from its size line (extensions after `;` are ignored).
fn chunk_size(line: &[u8]) -> Result<usize> {
    let size_text = line.split(|b| *b == b';').next().unwrap_or_default();
    let size_text = core::str::from_utf8(size_text).map_err(|_| invalid("chunk size"))?;
    usize::from_str_radix(size_text.trim(), 16).map_err(|_| invalid("chunk size"))
}

/// Reads the trailer section after the last chunk: field lines up to an empty line (or the
/// end of the bytes).
fn trailer_fields(rest: &[u8]) -> Result<Fields> {
    let mut trailers = Vec::new();
    let mut rest = rest.get(..rest.len().min(MAX_HEAD)).unwrap_or_default();
    while let Some(end) = find(rest, b"\r\n") {
        let (line, tail) = rest.split_at(end);
        if line.is_empty() {
            break;
        }
        push_field(&mut trailers, line)?;
        rest = tail.get(2..).unwrap_or_default();
    }
    Ok(trailers)
}

fn dechunk(mut rest: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Fields)> {
    let mut out = Zeroizing::new(Vec::with_capacity(rest.len()));
    loop {
        let line_end = find(rest, b"\r\n").ok_or(invalid("chunk size line"))?;
        let (line, tail) = rest.split_at(line_end);
        let size = chunk_size(line)?;
        let tail = tail.get(2..).ok_or(invalid("chunk size line"))?;
        if size == 0 {
            return Ok((out, trailer_fields(tail)?));
        }
        let chunk = tail
            .get(..size)
            .ok_or(invalid("chunk shorter than its size"))?;
        if tail.get(size..size + 2) != Some(b"\r\n") {
            return Err(invalid("chunk not followed by CRLF"));
        }
        out.extend_from_slice(chunk);
        rest = tail.get(size + 2..).ok_or(invalid("chunk framing"))?;
    }
}

fn is_header_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

/// Parses one field line into `fields`.
fn push_field(fields: &mut Fields, line: &[u8]) -> Result<()> {
    if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
        return Err(invalid("folded header"));
    }
    let colon = line
        .iter()
        .position(|b| *b == b':')
        .ok_or(invalid("header line"))?;
    let (name, value) = line.split_at(colon);
    if !is_header_name(name) {
        return Err(invalid("header name"));
    }
    let name = String::from_utf8(name.to_vec()).map_err(|_| invalid("header name"))?;
    let value = value.get(1..).unwrap_or_default().trim_ascii();
    fields.push((name, Zeroizing::new(value.to_vec())));
    if fields.len() > MAX_RESPONSE_HEADERS {
        return Err(invalid("too many headers"));
    }
    Ok(())
}

/// The status and fields of a head (the bytes before its empty line, which may be given).
fn head_fields(head: &[u8]) -> Result<(u16, Fields)> {
    let head = head.strip_suffix(b"\r\n\r\n").unwrap_or(head);
    let mut lines = head
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status = parse_status(lines.next().ok_or(invalid("status line"))?)?;
    let mut headers = Vec::new();
    for line in lines {
        push_field(&mut headers, line)?;
    }
    Ok((status, headers))
}

/// The status and headers of a response head. `None` for an interim `1xx` response, which is
/// skipped; `101` is refused.
pub(crate) fn parse_head(head: &[u8]) -> Result<Option<(u16, Fields)>> {
    let (status, headers) = head_fields(head)?;
    if (100..200).contains(&status) {
        if status == 101 {
            return Err(invalid("protocol switch"));
        }
        return Ok(None);
    }
    Ok(Some((status, headers)))
}

/// The head of the answer to a WebSocket handshake: any status (the caller checks `101`).
pub(crate) fn parse_upgrade(head: &[u8]) -> Result<(u16, Fields)> {
    head_fields(head)
}

fn named(headers: &Fields, name: &str) -> Vec<Vec<u8>> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.to_vec())
        .collect()
}

/// How a body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    /// `Content-Length`.
    Length(usize),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Until the connection ends.
    Close,
}

/// True when `wire`, a request in HTTP/1.1 form, is a `HEAD` request: its response has no
/// body, whatever its length headers say.
// Methods are case-sensitive (RFC 9110 section 9.1) and the node writes the request line
// from `policy::Method`, whose only spelling is upper case.
pub fn is_head_request(wire: &[u8]) -> bool {
    wire.starts_with(b"HEAD ")
}

/// The framing of a body, under the rules every response follows: no content coding but
/// `identity`, no partial body, no transfer coding but `chunked`, one length at most. A
/// response to `HEAD` (`head`) and any `204` or `304` has no body, whatever its length
/// headers say (RFC 9112 section 6.3).
pub(crate) fn framing(status: u16, headers: &Fields, head: bool) -> Result<Framing> {
    if head || status == 204 || status == 304 {
        return Ok(Framing::Length(0));
    }
    if named(headers, "content-encoding")
        .iter()
        .any(|v| !v.trim_ascii().eq_ignore_ascii_case(b"identity"))
    {
        return Err(invalid("encoded body"));
    }
    if status == 206 || !named(headers, "content-range").is_empty() {
        return Err(invalid("partial body"));
    }
    let codings = named(headers, "transfer-encoding");
    let lengths = named(headers, "content-length");
    match codings.as_slice() {
        [] => match lengths.as_slice() {
            [] => Ok(Framing::Close),
            [one] => crate::encoding::digits::<usize>(one)
                .map(Framing::Length)
                .ok_or(invalid("content length")),
            _ => Err(invalid("several content lengths")),
        },
        [one] if one.trim_ascii().eq_ignore_ascii_case(b"chunked") => Ok(Framing::Chunked),
        _ => Err(invalid("transfer coding other than chunked")),
    }
}

/// Where a [`BodyDecoder`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    /// So many bytes of a `Content-Length` body left.
    Length(usize),
    /// Up to the end of the connection.
    Close,
    /// A chunk size line.
    Size,
    /// So many bytes of a chunk left.
    Data(usize),
    /// The CRLF after a chunk.
    DataEnd,
    /// The trailer section.
    Trailers,
    /// The body ended; what follows is ignored.
    Done,
}

/// Decodes a body as it arrives, under the same framing rules as a whole response, and
/// collects its trailers.
pub struct BodyDecoder {
    part: Part,
    buf: Zeroizing<Vec<u8>>,
    trailers: Fields,
    trailer_bytes: usize,
}

impl BodyDecoder {
    pub(crate) fn new(framing: Framing) -> Self {
        Self {
            part: match framing {
                Framing::Length(0) => Part::Done,
                Framing::Length(n) => Part::Length(n),
                Framing::Chunked => Part::Size,
                Framing::Close => Part::Close,
            },
            buf: Zeroizing::new(Vec::new()),
            trailers: Vec::new(),
            trailer_bytes: 0,
        }
    }

    /// A decoder of a chunked body (for tests and the fuzz target).
    pub fn chunked() -> Self {
        Self::new(Framing::Chunked)
    }

    /// True once the body ended by its framing.
    pub fn is_done(&self) -> bool {
        self.part == Part::Done
    }

    /// The trailers read so far, as name and value.
    pub fn trailers(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.trailers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_slice()))
    }

    pub(crate) fn take_trailers(&mut self) -> Fields {
        core::mem::take(&mut self.trailers)
    }

    /// Decodes the bytes that arrived; returns the body bytes they complete.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::new());
        match self.part {
            Part::Done => return Ok(out),
            Part::Close => {
                out.extend_from_slice(bytes);
                return Ok(out);
            }
            Part::Length(left) => {
                let take = left.min(bytes.len());
                out.extend_from_slice(bytes.get(..take).unwrap_or_default());
                self.part = match left - take {
                    0 => Part::Done,
                    n => Part::Length(n),
                };
                return Ok(out);
            }
            _ => {}
        }
        self.buf.extend_from_slice(bytes);
        let mut at = 0usize;
        loop {
            let rest = self.buf.get(at..).unwrap_or_default();
            match self.part {
                Part::Size => {
                    let Some(end) = find(rest, b"\r\n") else {
                        if rest.len() > MAX_CHUNK_LINE {
                            return Err(invalid("chunk size line"));
                        }
                        break;
                    };
                    let size = chunk_size(rest.get(..end).unwrap_or_default())?;
                    at += end + 2;
                    self.part = if size == 0 {
                        Part::Trailers
                    } else {
                        Part::Data(size)
                    };
                }
                Part::Data(left) => {
                    if rest.is_empty() {
                        break;
                    }
                    let take = left.min(rest.len());
                    out.extend_from_slice(rest.get(..take).unwrap_or_default());
                    at += take;
                    self.part = match left - take {
                        0 => Part::DataEnd,
                        n => Part::Data(n),
                    };
                }
                Part::DataEnd => match rest.get(..2) {
                    None => {
                        if rest.first().is_some_and(|b| *b != b'\r') {
                            return Err(invalid("chunk not followed by CRLF"));
                        }
                        break;
                    }
                    Some(b"\r\n") => {
                        at += 2;
                        self.part = Part::Size;
                    }
                    Some(_) => return Err(invalid("chunk not followed by CRLF")),
                },
                Part::Trailers => {
                    let Some(end) = find(rest, b"\r\n") else {
                        if self.trailer_bytes.saturating_add(rest.len()) > MAX_HEAD {
                            return Err(invalid("trailers too long"));
                        }
                        break;
                    };
                    let line = rest.get(..end).unwrap_or_default();
                    self.trailer_bytes = self.trailer_bytes.saturating_add(end + 2);
                    if self.trailer_bytes > MAX_HEAD {
                        return Err(invalid("trailers too long"));
                    }
                    at += end + 2;
                    if line.is_empty() {
                        self.part = Part::Done;
                    } else {
                        push_field(&mut self.trailers, line)?;
                    }
                }
                Part::Done | Part::Close | Part::Length(_) => break,
            }
        }
        let rest = if self.part == Part::Done {
            Vec::new()
        } else {
            self.buf.get(at..).unwrap_or_default().to_vec()
        };
        self.buf = Zeroizing::new(rest);
        Ok(out)
    }

    /// The connection ended: fine for a body delimited by the end, or one already complete.
    /// A chunked body may end right after its last chunk, without the empty line after its
    /// trailers, as a whole response may.
    pub fn end(&mut self) -> Result<()> {
        match self.part {
            Part::Close | Part::Done => {
                self.part = Part::Done;
                Ok(())
            }
            Part::Trailers => {
                // A last trailer line without its CRLF is dropped, as the whole parser does.
                self.buf = Zeroizing::new(Vec::new());
                self.part = Part::Done;
                Ok(())
            }
            Part::Length(_) => Err(invalid("body shorter than its length")),
            _ => Err(invalid("chunk framing")),
        }
    }
}

impl Http {
    /// Parses a response; `head` when it answers a `HEAD` request, so it has no body.
    pub fn parse_reply(mut bytes: &[u8], to_head: bool) -> Result<Self> {
        if bytes.len() > MAX_RESPONSE {
            return Err(Error::transport(
                crate::error::TransportKind::TooLarge,
                true,
            ));
        }
        loop {
            let window = bytes.get(..bytes.len().min(MAX_HEAD + 4)).unwrap_or(bytes);
            let split = find(window, b"\r\n\r\n").ok_or(invalid("head missing or too long"))?;
            let (head, rest) = bytes.split_at(split);
            let rest = rest.get(4..).unwrap_or_default();
            match parse_head(head)? {
                None => bytes = rest,
                Some((status, headers)) => return Self::framed(status, headers, rest, to_head),
            }
        }
    }

    fn framed(status: u16, mut headers: Fields, raw_body: &[u8], head: bool) -> Result<Self> {
        let (body, trailers) = match framing(status, &headers, head)? {
            Framing::Close => (Zeroizing::new(raw_body.to_vec()), Vec::new()),
            Framing::Length(length) => (
                Zeroizing::new(
                    raw_body
                        .get(..length)
                        .ok_or(invalid("body shorter than its length"))?
                        .to_vec(),
                ),
                Vec::new(),
            ),
            Framing::Chunked => dechunk(raw_body)?,
        };
        headers.retain(|(n, _)| {
            !n.eq_ignore_ascii_case("transfer-encoding")
                && !n.eq_ignore_ascii_case("content-length")
        });
        Ok(Self {
            status,
            headers,
            body,
            trailers,
        })
    }

    fn headers_named<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'s [u8]> + 's {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// The value a source names, if the response has it.
    pub fn capture(&self, source: &Source) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let value = match source {
            Source::Status => Some(Zeroizing::new(self.status.to_string().into_bytes())),
            Source::Header { name } => self
                .headers_named(name)
                .next()
                .map(|v| Zeroizing::new(v.to_vec())),
            Source::Trailer { name } => self
                .trailers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
                .or_else(|| {
                    self.headers_named(name)
                        .next()
                        .map(|v| Zeroizing::new(v.to_vec()))
                }),
            Source::HeaderParam {
                name,
                param,
                scheme,
            } => self
                .headers_named(name)
                .find_map(|v| header_param(v, param, scheme.as_deref())),
            Source::Cookie { name } => self
                .headers_named("set-cookie")
                .find_map(|v| set_cookie(v, name)),
            Source::Json { pointer } => json_pointer(&self.body, pointer)?,
            Source::Between { start, end } => between(&self.body, start, end),
            Source::Html {
                selector,
                attribute,
            } => crate::extract::html(&self.body, selector, attribute.as_deref())?,
            Source::Regex { pattern, group } => crate::extract::regex(&self.body, pattern, *group)?,
            Source::All => Some(self.body.clone()),
        };
        limit(value)
    }

    /// The parts of the response `projection` lets back to the caller: the status, the
    /// headers and trailers it names and the body as it says (nothing without a projection or
    /// a body rule).
    pub fn project(
        mut self,
        projection: Option<&Projection>,
        log_seqs: Vec<u64>,
    ) -> Result<Response> {
        let headers = projection.map_or(&[][..], |p| p.headers.as_slice());
        self.headers
            .retain(|(n, _)| headers.iter().any(|h| h.eq_ignore_ascii_case(n)));
        let trailers = projection.map_or(&[][..], |p| p.trailers.as_slice());
        self.trailers
            .retain(|(n, _)| trailers.iter().any(|h| h.eq_ignore_ascii_case(n)));
        let body = match projection.and_then(|p| p.body.as_ref()) {
            None => Zeroizing::new(Vec::new()),
            Some(BodyProjection::All | BodyProjection::Stream) => core::mem::take(&mut self.body),
            Some(BodyProjection::Json(pointers)) => project_json(&self.body, pointers)?,
        };
        self.body = body;
        Ok(self.into_response(log_seqs))
    }

    /// The parsed response, for the caller.
    pub fn into_response(mut self, log_seqs: Vec<u64>) -> Response {
        Response {
            status: self.status,
            headers: plain(core::mem::take(&mut self.headers)),
            body: self.body.to_vec(),
            trailers: plain(core::mem::take(&mut self.trailers)),
            log_seqs,
        }
    }
}

fn plain(fields: Fields) -> Vec<(String, Vec<u8>)> {
    fields.into_iter().map(|(n, v)| (n, v.to_vec())).collect()
}

/// The projected head of a response read as it arrives: the status and the headers the
/// projection names, no body (it goes back in parts).
pub(crate) fn project_head(
    status: u16,
    mut headers: Fields,
    projection: Option<&Projection>,
    log_seqs: Vec<u64>,
) -> Response {
    let names = projection.map_or(&[][..], |p| p.headers.as_slice());
    headers.retain(|(n, _)| names.iter().any(|h| h.eq_ignore_ascii_case(n)));
    Response {
        status,
        headers: plain(headers),
        body: Vec::new(),
        trailers: Vec::new(),
        log_seqs,
    }
}

/// The trailers a projection names, at the end of a response read as it arrives.
pub(crate) fn project_trailers(
    mut trailers: Fields,
    projection: Option<&Projection>,
) -> Vec<(String, Vec<u8>)> {
    let names = projection.map_or(&[][..], |p| p.trailers.as_slice());
    trailers.retain(|(n, _)| names.iter().any(|h| h.eq_ignore_ascii_case(n)));
    plain(trailers)
}

fn parse_status(line: &[u8]) -> Result<u16> {
    let mut parts = line.splitn(3, |b| *b == b' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !version.starts_with(b"HTTP/1.") || code.len() != 3 {
        return Err(invalid("status line"));
    }
    core::str::from_utf8(code)
        .ok()
        .and_then(|c| c.parse().ok())
        .filter(|c| (100..600).contains(c))
        .ok_or(invalid("status line"))
}

fn limit(value: Option<Zeroizing<Vec<u8>>>) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match value {
        Some(v) if v.len() > MAX_CAPTURE => Err(invalid("captured value too large")),
        other => Ok(other),
    }
}

/// The value a stream source (`between`, `regex` or `all`) names in bytes read from a stream.
pub(crate) fn capture_bytes(bytes: &[u8], source: &Source) -> Result<Option<Zeroizing<Vec<u8>>>> {
    limit(match source {
        Source::Between { start, end } => between(bytes, start, end),
        Source::Regex { pattern, group } => crate::extract::regex(bytes, pattern, *group)?,
        Source::All => Some(Zeroizing::new(bytes.to_vec())),
        _ => return Err(invalid("source not available on a stream")),
    })
}

fn between(bytes: &[u8], start: &str, end: &str) -> Option<Zeroizing<Vec<u8>>> {
    let from = find(bytes, start.as_bytes())? + start.len();
    let rest = bytes.get(from..)?;
    let to = find(rest, end.as_bytes())?;
    Some(Zeroizing::new(rest.get(..to)?.to_vec()))
}

/// Splits a header value on commas outside double quotes.
fn split_params(value: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, b) in value.iter().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b',' if !quoted => {
                out.extend(value.get(start..i));
                start = i + 1;
            }
            _ => {}
        }
    }
    out.extend(value.get(start..));
    out
}

fn unquote(raw: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    Some(
        match raw.strip_prefix(b"\"").and_then(|r| r.strip_suffix(b"\"")) {
            Some(inner) => {
                let mut out = Zeroizing::new(Vec::with_capacity(inner.len()));
                let mut iter = inner.iter();
                while let Some(&b) = iter.next() {
                    out.push(if b == b'\\' { *iter.next()? } else { b });
                }
                out
            }
            None => Zeroizing::new(raw.to_vec()),
        },
    )
}

/// A parameter of the challenges in a header value. A part that starts with a scheme
/// (`Digest realm="x"`) opens a challenge; with `scheme`, only its challenges are read.
fn header_param(value: &[u8], param: &str, scheme: Option<&str>) -> Option<Zeroizing<Vec<u8>>> {
    let mut current: Option<&[u8]> = None;
    for part in split_params(value) {
        let part = part.trim_ascii();
        let Some(eq) = part.iter().position(|b| *b == b'=') else {
            // A scheme without parameters (`Negotiate`) opens a challenge too.
            if !part.is_empty() && !part.contains(&b' ') {
                current = Some(part);
            }
            continue;
        };
        let (key, rest) = part.split_at(eq);
        let key = match key.iter().position(|b| *b == b' ') {
            Some(space) => {
                current = key.get(..space);
                key.get(space + 1..).unwrap_or_default().trim_ascii()
            }
            None => key.trim_ascii(),
        };
        let scheme_ok =
            scheme.is_none_or(|s| current.is_some_and(|c| c.eq_ignore_ascii_case(s.as_bytes())));
        if scheme_ok && key.eq_ignore_ascii_case(param.as_bytes()) {
            return unquote(rest.get(1..)?.trim_ascii());
        }
    }
    None
}

fn set_cookie(value: &[u8], name: &str) -> Option<Zeroizing<Vec<u8>>> {
    let pair = value.split(|b| *b == b';').next()?;
    let eq = pair.iter().position(|b| *b == b'=')?;
    let (key, rest) = pair.split_at(eq);
    if key.trim_ascii() != name.as_bytes() {
        return None;
    }
    Some(Zeroizing::new(rest.get(1..)?.trim_ascii().to_vec()))
}

/// One step of a JSON pointer: the member or element `token` of an object or array, borrowed
/// from the document. The other members and elements are skipped, not collected, so a large
/// document costs no more memory than its bytes.
struct Pick<'t>(&'t str);

impl<'de> serde::de::Visitor<'de> for Pick<'_> {
    type Value = Option<&'de RawValue>;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a JSON object or array")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> core::result::Result<Self::Value, A::Error> {
        let mut found = None;
        while let Some(mut key) = map.next_key::<String>()? {
            if found.is_none() && key == self.0 {
                found = Some(map.next_value::<&'de RawValue>()?);
            } else {
                map.next_value::<serde::de::IgnoredAny>()?;
            }
            key.zeroize();
        }
        Ok(found)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> core::result::Result<Self::Value, A::Error> {
        let index = self
            .0
            .parse::<usize>()
            .ok()
            .filter(|_| self.0 == "0" || !self.0.starts_with('0'));
        let mut found = None;
        let mut i = 0usize;
        loop {
            if Some(i) == index {
                match seq.next_element::<&'de RawValue>()? {
                    Some(value) => found = Some(value),
                    None => break,
                }
            } else if seq.next_element::<serde::de::IgnoredAny>()?.is_none() {
                break;
            }
            i = i.saturating_add(1);
        }
        Ok(found)
    }
}

/// The JSON text of the value at `tokens`, or of every value a `*` token reaches (as an
/// array), or `None` when nothing is there.
fn resolve(raw: &RawValue, tokens: &[String]) -> Result<Option<Zeroizing<String>>> {
    use serde::Deserializer as _;
    let bad = || invalid("body is not JSON");
    let Some((token, rest)) = tokens.split_first() else {
        return Ok(Some(Zeroizing::new(raw.get().trim().to_string())));
    };
    let text = raw.get().trim_start();
    if token == "*" {
        if !text.starts_with('[') {
            return Ok(None);
        }
        let items: Vec<&RawValue> = serde_json::from_str(text).map_err(|_| bad())?;
        let mut out = Zeroizing::new(String::from("["));
        let mut first = true;
        for item in items {
            if let Some(value) = resolve(item, rest)? {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&value);
                if out.len() > MAX_RESPONSE {
                    return Err(invalid("projected body too large"));
                }
            }
        }
        out.push(']');
        return Ok(Some(out));
    }
    if !text.starts_with('{') && !text.starts_with('[') {
        return Ok(None);
    }
    let mut de = serde_json::Deserializer::from_str(text);
    match de.deserialize_any(Pick(token)).map_err(|_| bad())? {
        Some(next) => resolve(next, rest),
        None => Ok(None),
    }
}

/// A JSON object from each pointer to the value it reaches; pointers that reach nothing are
/// left out.
fn project_json(body: &[u8], pointers: &[String]) -> Result<Zeroizing<Vec<u8>>> {
    let root: &RawValue = serde_json::from_slice(body).map_err(|_| invalid("body is not JSON"))?;
    let mut out = Zeroizing::new(String::from("{"));
    let mut first = true;
    for pointer in pointers {
        let tokens: Vec<String> = pointer
            .split('/')
            .skip(1)
            .map(|t| t.replace("~1", "/").replace("~0", "~"))
            .collect();
        if let Some(value) = resolve(root, &tokens)? {
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(&serde_json::to_string(pointer).map_err(|_| Error::Encoding)?);
            out.push(':');
            out.push_str(&value);
            if out.len() > MAX_RESPONSE {
                return Err(invalid("projected body too large"));
            }
        }
    }
    out.push('}');
    Ok(Zeroizing::new(out.as_bytes().to_vec()))
}

/// Follows a JSON pointer one level at a time over borrowed raw values. Strings come back
/// unescaped, other scalars as written.
fn json_pointer(body: &[u8], pointer: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    use serde::Deserializer as _;
    let bad = || invalid("body is not JSON");
    let mut current: &RawValue = serde_json::from_slice(body).map_err(|_| bad())?;
    if !pointer.is_empty() {
        for token in pointer.split('/').skip(1) {
            let token = token.replace("~1", "/").replace("~0", "~");
            let text = current.get().trim_start();
            if !text.starts_with('{') && !text.starts_with('[') {
                return Ok(None);
            }
            let mut de = serde_json::Deserializer::from_str(text);
            match de.deserialize_any(Pick(&token)).map_err(|_| bad())? {
                Some(next) => current = next,
                None => return Ok(None),
            }
        }
    }
    let text = current.get().trim();
    Ok(match text.as_bytes().first() {
        Some(b'"') => {
            let mut s: String = serde_json::from_str(text).map_err(|_| bad())?;
            let out = Zeroizing::new(s.as_bytes().to_vec());
            s.zeroize();
            Some(out)
        }
        Some(b'{' | b'[') | None => None,
        Some(_) if text == "null" => None,
        Some(_) => Some(Zeroizing::new(text.as_bytes().to_vec())),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const RESPONSE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n\
HTTP/1.1 401 Unauthorized\r\n\
WWW-Authenticate: Bearer realm=\"api\", error=\"invalid_token\"\r\n\
WWW-Authenticate: Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", nonce=\"dcd98b\", opaque=\"5ccc\"\r\n\
Set-Cookie: theme=dark; Path=/\r\n\
Set-Cookie: sid=abc123def456; HttpOnly\r\n\
Transfer-Encoding: chunked\r\n\r\n\
7\r\n{\"a\":{\"\r\ne\r\nb\":\"x/y\",\"n\":1\r\nb\r\n.50,\"l\":[7]\r\n2\r\n}}\r\n0\r\n\r\n";

    fn get(source: Source) -> Option<Vec<u8>> {
        Http::parse_reply(RESPONSE, false)
            .unwrap()
            .capture(&source)
            .unwrap()
            .map(|v| v.to_vec())
    }

    #[test]
    fn only_the_upper_case_head_method_exists() {
        assert_eq!(crate::policy::Method::Head.as_str(), "HEAD");
        assert!(serde_json::from_str::<crate::policy::Method>("\"HEAD\"").is_ok());
        assert!(serde_json::from_str::<crate::policy::Method>("\"head\"").is_err());
        assert!(is_head_request(b"HEAD / HTTP/1.1\r\n"));
        assert!(!is_head_request(b"head / HTTP/1.1\r\n"));
    }

    #[test]
    fn captures_each_source() {
        assert_eq!(get(Source::Status).unwrap(), b"401");
        let param = |p: &str, s: Option<&str>| Source::HeaderParam {
            name: "www-authenticate".into(),
            param: p.into(),
            scheme: s.map(Into::into),
        };
        assert_eq!(get(param("realm", None)).unwrap(), b"api");
        assert_eq!(
            get(param("realm", Some("digest"))).unwrap(),
            b"testrealm@host.com"
        );
        assert_eq!(get(param("qop", Some("Digest"))).unwrap(), b"auth,auth-int");
        assert_eq!(get(param("opaque", Some("Digest"))).unwrap(), b"5ccc");
        assert_eq!(get(param("error", Some("Digest"))), None);
        assert_eq!(
            get(Source::Cookie { name: "sid".into() }).unwrap(),
            b"abc123def456"
        );
        let json = |p: &str| Source::Json { pointer: p.into() };
        assert_eq!(get(json("/a/b")).unwrap(), b"x/y");
        assert_eq!(get(json("/a/n")).unwrap(), b"1.50");
        assert_eq!(get(json("/a/l/0")).unwrap(), b"7");
        assert_eq!(get(json("/a/l/01")), None);
        assert_eq!(get(json("/a")), None);
        assert_eq!(
            get(Source::Cookie {
                name: "none".into()
            }),
            None
        );
    }

    #[test]
    fn refuses_hidden_bodies() {
        for (bytes, rule) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nxx"[..],
                "encoded body",
            ),
            (
                b"HTTP/1.1 206 Partial\r\nContent-Range: bytes 0-1/9\r\n\r\nxx",
                "partial body",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                "transfer coding other than chunked",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxx",
                "several content lengths",
            ),
            (b"HTTP/1.1 101 Switching\r\n\r\n", "protocol switch"),
            (b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\n\r\n", "folded header"),
        ] {
            assert_eq!(
                Http::parse_reply(bytes, false).map(|_| ()),
                Err(Error::ResponseInvalid { rule }),
                "{rule}"
            );
        }
    }

    #[test]
    fn hands_back_the_decoded_response() {
        let response = Http::parse_reply(RESPONSE, false)
            .unwrap()
            .into_response(vec![3]);
        assert_eq!(response.status(), 401);
        assert_eq!(response.body(), br#"{"a":{"b":"x/y","n":1.50,"l":[7]}}"#);
        assert!(response.header("transfer-encoding").is_none());
        assert!(
            response.to_bytes().ends_with(
                b"Content-Length: 34\r\n\r\n{\"a\":{\"b\":\"x/y\",\"n\":1.50,\"l\":[7]}}"
            )
        );
    }
}
