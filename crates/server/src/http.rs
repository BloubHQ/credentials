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

/// How long a client has to send the head of its request.
pub const HEAD_DEADLINE: Duration = Duration::from_secs(2);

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
/// body is counted as its buffer grows with the bytes that arrive, until its request is
/// answered: what is held is what was sent, not what a `Content-Length` announced.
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

impl Held<'_> {
    /// Takes `bytes` more, if that many are left.
    fn grow(&mut self, bytes: usize) -> bool {
        match self.budget.take(bytes) {
            Some(more) => {
                // The two become one: `more` is not given back on its own.
                self.bytes = self.bytes.saturating_add(more.bytes);
                core::mem::forget(more);
                true
            }
            None => false,
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.budget.held.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// Reads one request: the head (at most [`MAX_HEAD`] bytes), then a body of at most
/// `max_body` bytes announced by `Content-Length`, the head within [`HEAD_DEADLINE`] and all of
/// it within [`REQUEST_DEADLINE`]. A body
/// too large is refused before it is read. The budget is charged as the body's buffer grows,
/// so a client holds only what it sent; a body the budget has no room for is read to its end
/// and refused (503). What the body holds stays taken until the [`Held`] is dropped.
pub fn read_request<'b, C: Connection>(
    stream: &mut C,
    max_body: usize,
    budget: &'b BodyBudget,
) -> Result<(Request, Held<'b>), ReadError> {
    let start = Instant::now();
    let deadline = start + REQUEST_DEADLINE;
    let mut buf = Vec::new();
    let end = loop {
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            break end;
        }
        if buf.len() > MAX_HEAD {
            return Err(ReadError::Reply(431, "request head too large".into()));
        }
        if !read_more(stream, &mut buf, start + HEAD_DEADLINE)? {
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
    body.truncate(length);
    body.shrink_to_fit();
    let refused = || {
        ReadError::Reply(
            503,
            "the server holds as many request bodies as it may; retry shortly".into(),
        )
    };
    let Some(mut held) = budget.take(body.capacity()) else {
        drain(stream, body.len(), length, deadline)?;
        return Err(refused());
    };
    let mut chunk = Vec::new();
    while body.len() < length {
        chunk.clear();
        if !read_more(stream, &mut chunk, deadline)? {
            return Err(ReadError::Reply(400, "the body ended early".into()));
        }
        let take = chunk.len().min(length.saturating_sub(body.len()));
        let needed = body.len().saturating_add(take);
        if needed > body.capacity() {
            // The buffer doubles, up to the announced length, and the budget is charged for
            // what it grows by: without room, the rest is read and dropped, and the client
            // gets the answer rather than a connection cut while it still sends.
            let capacity = needed.max(body.capacity().saturating_mul(2)).min(length);
            if !held.grow(capacity.saturating_sub(body.capacity())) {
                let read = needed;
                drop((body, held));
                drain(stream, read, length, deadline)?;
                return Err(refused());
            }
            body.reserve_exact(capacity.saturating_sub(body.len()));
        }
        body.extend_from_slice(chunk.get(..take).unwrap_or_default());
    }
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

/// Reads and drops what is left of a body of `length` bytes, `read` of them read already.
fn drain<C: Connection>(
    stream: &mut C,
    mut read: usize,
    length: usize,
    deadline: Instant,
) -> Result<(), ReadError> {
    let mut chunk = Vec::new();
    while read < length {
        chunk.clear();
        if !read_more(stream, &mut chunk, deadline)? {
            break;
        }
        read = read.saturating_add(chunk.len());
    }
    Ok(())
}

/// How long [`is_gone`] looks at the connection.
const GONE_WAIT: Duration = Duration::from_millis(1);

/// True when the client closed the connection (or its sending side) after its request: it no
/// longer waits for the answer. Bytes after the request are dropped, as they always are.
pub fn is_gone<C: Connection>(stream: &mut C) -> bool {
    if stream.set_read_timeout(Some(GONE_WAIT)).is_err() {
        return true;
    }
    match stream.read(&mut [0u8; 64]) {
        Ok(read) => read == 0,
        Err(e) => !matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
        ),
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        421 => "Misdirected Request",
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

    /// A client and the server's end of its connection.
    fn connected() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (client, listener.accept().unwrap().0)
    }

    #[test]
    fn a_client_that_waits_is_told_from_one_that_left() {
        let (mut client, mut server) = connected();
        assert!(!is_gone(&mut server));
        client.write_all(b"more than its request").unwrap();
        assert!(!is_gone(&mut server));
        drop(client);
        let start = Instant::now();
        while !is_gone(&mut server) {
            assert!(start.elapsed() < Duration::from_secs(5), "never noticed");
        }
    }

    #[test]
    fn a_head_has_less_time_than_a_body() {
        let budget = BodyBudget::new(1024);
        // The head never ends: over after its deadline, not after the one of the request.
        let (mut client, mut server) = connected();
        client.write_all(b"POST /call HTTP/1.1\r\n").unwrap();
        let start = Instant::now();
        let read = read_request(&mut server, 1024, &budget);
        assert!(matches!(read, Err(ReadError::Reply(408, _))));
        assert!(start.elapsed() >= HEAD_DEADLINE);
        assert!(start.elapsed() < REQUEST_DEADLINE);
        // A body may take longer than a head.
        let (mut client, mut server) = connected();
        client
            .write_all(b"POST /call HTTP/1.1\r\nContent-Length: 2\r\n\r\na")
            .unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(HEAD_DEADLINE + Duration::from_millis(200));
                client.write_all(b"b").unwrap();
                std::thread::sleep(Duration::from_millis(200));
            });
            let (request, _held) = read_request(&mut server, 1024, &budget).ok().unwrap();
            assert_eq!(request.body, b"ab");
        });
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

    /// A client that sends `per_read` bytes at a time, noting what the budget holds before
    /// each read.
    struct Trickle<'a> {
        bytes: io::Cursor<Vec<u8>>,
        per_read: usize,
        budget: &'a BodyBudget,
        seen: Vec<(u64, usize)>,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.seen.push((self.bytes.position(), self.budget.held()));
            let n = buf.len().min(self.per_read);
            self.bytes.read(buf.get_mut(..n).unwrap_or_default())
        }
    }

    impl Write for Trickle<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Connection for Trickle<'_> {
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

    #[test]
    fn a_body_is_charged_as_it_arrives_not_as_announced() {
        let budget = BodyBudget::new(1 << 20);
        let head = "POST /call HTTP/1.1\r\nContent-Length: 100000\r\n\r\n";
        let mut bytes = head.as_bytes().to_vec();
        bytes.resize(head.len() + 100_000, b'x');
        let mut client = Trickle {
            bytes: io::Cursor::new(bytes),
            per_read: 1000,
            budget: &budget,
            seen: Vec::new(),
        };
        let (request, held) = read_request(&mut client, 1 << 20, &budget).unwrap();
        assert_eq!(request.body.len(), 100_000);
        assert_eq!(budget.held(), 100_000);
        // Before each read, at most twice what the client had sent (the buffer doubles).
        for (sent, holding) in &client.seen {
            let body_sent = (*sent as usize).saturating_sub(head.len());
            assert!(
                holding <= &(2 * body_sent).max(1000),
                "{holding} after {body_sent}"
            );
        }
        drop(held);
        // A client that announces 100000 bytes and sends 3000 then stops held at most 6000.
        let mut bytes = head.as_bytes().to_vec();
        bytes.resize(head.len() + 3000, b'x');
        let mut client = Trickle {
            bytes: io::Cursor::new(bytes),
            per_read: 1000,
            budget: &budget,
            seen: Vec::new(),
        };
        match read_request(&mut client, 1 << 20, &budget) {
            Err(ReadError::Reply(400, _)) => {}
            other => panic!("{:?}", other.map(|(r, _)| r.body.len())),
        }
        assert!(
            client.seen.iter().all(|(_, holding)| *holding <= 6000),
            "{:?}",
            client.seen
        );
        assert_eq!(budget.held(), 0);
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
