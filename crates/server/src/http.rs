//! The server side of HTTP/1.1 for the node: one request per connection, read under a
//! deadline with a bounded head and body, answered with `Connection: close`.
//!
//! A slow client holds only its own connection thread (the number of them is capped by the
//! server), never a worker that runs acts, and loses the connection when its deadline passes.
//!
//! It speaks over any [`Connection`]: a TCP stream, or a vsock stream inside a Nitro Enclave.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A connection a client opened: a byte stream with timeouts that can be half closed.
pub trait Connection: Read + Write {
    /// Sets how long a read may block (`None`: forever).
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Sets how long a write may block (`None`: forever).
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;

    /// Closes the sending direction: the client reads the end of the response.
    fn shutdown_write(&self) -> io::Result<()>;
}

impl Connection for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

/// Largest request line and headers.
pub const MAX_HEAD: usize = 16 * 1024;

/// How long a single read or write may block.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a client has to send its whole request (head and body).
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// A request the server read in full.
pub struct Request {
    /// The method, such as `GET`.
    pub method: String,
    /// The path, without the query.
    pub path: String,
    /// The query, without the `?` (empty without one).
    pub query: String,
    /// The body (empty without `Content-Length`).
    pub body: Vec<u8>,
}

impl Request {
    /// The value of the first parameter `name` of the query, as sent (not percent-decoded).
    pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query
            .split('&')
            .filter_map(|pair| pair.split_once('=').or(Some((pair, ""))))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    }
}

/// Why no request was read.
#[derive(Debug)]
pub enum ReadError {
    /// Answer with this status and message, then close.
    Reply(u16, String),
    /// The client went away or broke the connection: close without an answer.
    Gone,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Reads more bytes into `buf` before `deadline`. `Ok(false)` when the client closed.
fn read_more<C: Connection>(
    stream: &mut C,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> Result<bool, ReadError> {
    let timeout = || ReadError::Reply(408, "the request was not received in time".into());
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout());
    }
    stream
        .set_read_timeout(Some(remaining.min(IO_TIMEOUT)))
        .map_err(|_| ReadError::Gone)?;
    let mut chunk = [0u8; 8192];
    match stream.read(&mut chunk) {
        Ok(0) => Ok(false),
        Ok(n) => {
            buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
            Ok(true)
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Err(timeout()),
        Err(e) if e.kind() == ErrorKind::Interrupted => Ok(true),
        Err(_) => Err(ReadError::Gone),
    }
}

/// What the head says about the body.
struct Head {
    method: String,
    path: String,
    query: String,
    content_length: Option<usize>,
}

fn parse_head(head: &[u8]) -> Result<Head, ReadError> {
    let bad = |m: &str| ReadError::Reply(400, m.to_string());
    let head = std::str::from_utf8(head).map_err(|_| bad("the request head is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("malformed request line"));
    };
    if !version.starts_with("HTTP/1.") || method.is_empty() || !target.starts_with('/') {
        return Err(bad("malformed request line"));
    }
    let mut content_length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad("malformed header"));
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ReadError::Reply(
                501,
                "Transfer-Encoding is not supported; send Content-Length".into(),
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let n: usize = engine::encoding::digits(value.trim().as_bytes())
                .ok_or_else(|| bad("Content-Length is not a number"))?;
            if content_length.is_some_and(|old| old != n) {
                return Err(bad("conflicting Content-Length headers"));
            }
            content_length = Some(n);
        }
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Ok(Head {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        content_length,
    })
}

/// The bytes of request bodies a server holds at once, across all its connections (#70). A
/// body is counted from before it is read until its request is answered.
#[derive(Debug)]
pub struct BodyBudget {
    held: AtomicUsize,
    max: usize,
}

/// Bytes taken from a [`BodyBudget`], given back when dropped.
#[derive(Debug)]
pub struct Held<'a> {
    budget: &'a BodyBudget,
    bytes: usize,
}

impl BodyBudget {
    /// A budget of `max` bytes.
    pub fn new(max: usize) -> Self {
        Self {
            held: AtomicUsize::new(0),
            max,
        }
    }

    /// Takes `bytes`, if that many are left.
    pub fn take(&self, bytes: usize) -> Option<Held<'_>> {
        self.held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held.checked_add(bytes).filter(|total| *total <= self.max)
            })
            .ok()
            .map(|_| Held {
                budget: self,
                bytes,
            })
    }

    /// The bytes taken now.
    pub fn held(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.budget.held.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// Reads one request: the head (at most [`MAX_HEAD`] bytes), then a body of at most
/// `max_body` bytes announced by `Content-Length`, all within [`REQUEST_DEADLINE`]. A body
/// too large is refused before it is read, and so is one the budget has no room for (503):
/// the bytes it holds stay taken until the [`Held`] is dropped.
pub fn read_request<'b, C: Connection>(
    stream: &mut C,
    max_body: usize,
    budget: &'b BodyBudget,
) -> Result<(Request, Held<'b>), ReadError> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut buf = Vec::new();
    let end = loop {
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            break end;
        }
        if buf.len() > MAX_HEAD {
            return Err(ReadError::Reply(431, "request head too large".into()));
        }
        if !read_more(stream, &mut buf, deadline)? {
            return Err(ReadError::Gone);
        }
    };
    if end > MAX_HEAD {
        return Err(ReadError::Reply(431, "request head too large".into()));
    }
    let head = parse_head(buf.get(..end).unwrap_or(&[]))?;
    let length = match head.content_length {
        Some(n) => n,
        None if head.method == "POST" => {
            return Err(ReadError::Reply(411, "a POST needs Content-Length".into()));
        }
        None => 0,
    };
    if length > max_body {
        return Err(ReadError::Reply(
            413,
            format!("body larger than {max_body} bytes"),
        ));
    }
    let mut body = buf.split_off(end.saturating_add(4).min(buf.len()));
    // Room for the whole body is taken before any of it is read past the head. Without room,
    // the body is read and dropped, a chunk at a time, so the client gets the answer rather
    // than a connection cut while it still sends.
    let Some(held) = budget.take(length) else {
        let mut read = body.len();
        while read < length {
            body.clear();
            if !read_more(stream, &mut body, deadline)? {
                break;
            }
            read = read.saturating_add(body.len());
        }
        return Err(ReadError::Reply(
            503,
            "the server holds as many request bodies as it may; retry shortly".into(),
        ));
    };
    body.reserve_exact(length.saturating_sub(body.len()));
    while body.len() < length {
        if !read_more(stream, &mut body, deadline)? {
            return Err(ReadError::Reply(400, "the body ended early".into()));
        }
    }
    body.truncate(length);
    Ok((
        Request {
            method: head.method,
            path: head.path,
            query: head.query,
            body,
        },
        held,
    ))
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Writes a JSON response and closes the connection. What the client still sends is read
/// and dropped for a moment first, so the close does not reset the connection before the
/// client read the answer.
pub fn respond<C: Connection>(stream: &mut C, status: u16, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reason(status),
        body.len()
    );
    let written = stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .and_then(|()| stream.write_all(head.as_bytes()))
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush());
    if let Err(e) = written {
        eprintln!("error: cannot send the response: {e}");
        return;
    }
    let _ = stream.shutdown_write();
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = io::copy(&mut Read::by_ref(stream).take(256 * 1024), &mut io::sink());
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn length(value: &str) -> Result<Option<usize>, ReadError> {
        let head = format!("POST /call HTTP/1.1\r\nHost: n\r\nContent-Length: {value}");
        parse_head(head.as_bytes()).map(|h| h.content_length)
    }

    #[test]
    fn a_content_length_is_digits_only() {
        assert!(matches!(length("5"), Ok(Some(5))));
        assert!(matches!(length(" 5 "), Ok(Some(5))));
        for bad in ["+5", "-5", "5a", "", "0x5", "5 5"] {
            match length(bad) {
                Err(ReadError::Reply(400, _)) => {}
                _ => panic!("{bad:?} was taken as a length"),
            }
        }
    }

    /// A connection that reads from bytes in memory.
    struct Bytes(io::Cursor<Vec<u8>>);

    impl Read for Bytes {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Bytes {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Connection for Bytes {
        fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Ok(())
        }

        fn set_write_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Ok(())
        }

        fn shutdown_write(&self) -> io::Result<()> {
            Ok(())
        }
    }

    fn post(body: usize) -> Bytes {
        let mut bytes =
            format!("POST /call HTTP/1.1\r\nContent-Length: {body}\r\n\r\n").into_bytes();
        bytes.resize(bytes.len() + body, b'x');
        Bytes(io::Cursor::new(bytes))
    }

    #[test]
    fn bodies_are_held_within_the_budget_until_answered() {
        let budget = BodyBudget::new(100);
        let (first, held) = read_request(&mut post(60), 1000, &budget).unwrap();
        assert_eq!(first.body.len(), 60);
        assert_eq!(budget.held(), 60);
        // No room for a second body of 60 while the first is held: refused, its body read
        // to the end and dropped, and nothing more held.
        let mut second = post(60);
        match read_request(&mut second, 1000, &budget) {
            Err(ReadError::Reply(503, _)) => {}
            other => panic!("{:?}", other.map(|(r, _)| r.body.len())),
        }
        assert_eq!(second.0.position(), second.0.get_ref().len() as u64);
        assert_eq!(budget.held(), 60);
        // Room for 40, and a request without a body takes nothing.
        let (_, small) = read_request(&mut post(40), 1000, &budget).unwrap();
        assert_eq!(budget.held(), 100);
        let (_, empty) = read_request(&mut post(0), 1000, &budget).unwrap();
        drop((held, small, empty));
        assert_eq!(budget.held(), 0);
        assert!(read_request(&mut post(60), 1000, &budget).is_ok());
    }
}
