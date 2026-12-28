//! The host of a standby watches the node, and tells the standby when it is gone.
//!
//! A wrong guess costs a stop, not a second node: the standby takes the place through the log
//! bucket, which then takes nothing from the node before (crate `lockedlog`).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// How often the host asks the node.
pub const INTERVAL: Duration = Duration::from_secs(2);
/// How long one question may take.
const TIMEOUT: Duration = Duration::from_secs(3);
/// How long the host waits for a standby it told to take the place before it tells it again:
/// it must wait for the writes of the node before, and read the end of the log.
pub const TAKES: Duration = Duration::from_secs(90);

/// Whether the node behind `address` (host:port of its `credentials host`) answers
/// `GET /identity` with 200. A host whose enclave is gone answers 502.
pub fn answers(address: &str) -> bool {
    let ask = || -> std::io::Result<bool> {
        let to = address
            .to_socket_addrs()?
            .next()
            .ok_or(std::io::ErrorKind::NotFound)?;
        let mut stream = TcpStream::connect_timeout(&to, TIMEOUT)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let request =
            format!("GET /identity HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes())?;
        let mut status = [0u8; 12];
        stream.read_exact(&mut status)?;
        Ok(status.starts_with(b"HTTP/1.") && status.ends_with(b" 200"))
    };
    ask().unwrap_or(false)
}

/// Decides that a node is gone: when it answered nothing for `after`, and did before. One that
/// never answered may be well and only unreachable from here, behind a wrong address or a PROXY
/// protocol it expects.
#[derive(Debug)]
pub struct Watch {
    after: Duration,
    answered: bool,
    silent_since: Option<Instant>,
}

impl Watch {
    /// A watch that finds a node gone once it was silent for `after`.
    pub fn new(after: Duration) -> Self {
        Self {
            after,
            answered: false,
            silent_since: None,
        }
    }

    /// Takes in whether the node answered at `now`; returns whether it is gone.
    pub fn is_gone(&mut self, answered: bool, now: Instant) -> bool {
        if answered {
            self.answered = true;
            self.silent_since = None;
        }
        if answered || !self.answered {
            return false;
        }
        let since = *self.silent_since.get_or_insert(now);
        now.saturating_duration_since(since) >= self.after
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn a_node_is_gone_after_a_silence_without_a_break() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mut watch = Watch::new(Duration::from_secs(15));
        assert!(!watch.is_gone(true, at(0)));
        assert!(!watch.is_gone(false, at(2)));
        assert!(!watch.is_gone(false, at(16)));
        assert!(!watch.is_gone(true, at(16)));
        assert!(!watch.is_gone(false, at(18)));
        assert!(!watch.is_gone(false, at(32)));
        assert!(watch.is_gone(false, at(33)));
        assert!(watch.is_gone(false, at(35)));

        let mut never = Watch::new(Duration::from_secs(15));
        assert!(!never.is_gone(false, at(0)));
        assert!(!never.is_gone(false, at(100)));
    }

    #[test]
    fn only_a_node_that_answers_200_is_there() {
        for (answer, there) in [
            ("HTTP/1.1 200 OK\r\n\r\n{}", true),
            ("HTTP/1.1 502 Bad Gateway\r\n\r\n", false),
            ("HTTP/1.1 503 Service Unavailable\r\n\r\n", false),
            ("", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 13];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"GET /identity");
                stream.write_all(answer.as_bytes()).unwrap();
            });
            assert_eq!(answers(&address), there, "{answer}");
            server.join().unwrap();
            assert!(!answers(&address), "nobody listens any more");
        }
    }
}
