//! The client connections the host forwards: how many are open, in all and by address, and the
//! address a load balancer states in the PROXY protocol (versions 1 and 2).
//!
//! The node never sees addresses: they are the host's to count, and only its availability
//! depends on them.

use std::collections::HashMap;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The start of a version 2 header.
const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// The start of a version 1 header.
const V1_START: &[u8] = b"PROXY ";
/// The longest version 1 header, with its line end.
const MAX_V1: usize = 107;
/// The longest address part of a version 2 header accepted (the extensions of a load balancer
/// included).
pub const MAX_V2: usize = 4096;

/// Why a connection is not forwarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// As many connections as the host takes are open.
    Full,
    /// This client has as many open as one client may.
    Client,
    /// The host is stopping.
    Draining,
}

#[derive(Default)]
struct Open {
    total: usize,
    clients: HashMap<IpAddr, usize>,
    draining: bool,
}

/// The open connections.
pub struct Clients {
    open: Mutex<Open>,
    max: usize,
    per_client: Option<usize>,
}

/// One open connection, counted until it is dropped.
pub struct Counted {
    clients: Arc<Clients>,
    address: Option<IpAddr>,
}

impl Clients {
    /// At most `max` connections at once, and `per_client` from one address.
    pub fn new(max: usize, per_client: Option<usize>) -> Arc<Self> {
        Arc::new(Self {
            open: Mutex::default(),
            max: max.max(1),
            per_client,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts a connection whose client is not known yet.
    pub fn accept(self: &Arc<Self>) -> Result<Counted, Refused> {
        let mut open = self.lock();
        if open.draining {
            return Err(Refused::Draining);
        }
        if open.total >= self.max {
            return Err(Refused::Full);
        }
        open.total = open.total.saturating_add(1);
        Ok(Counted {
            clients: Arc::clone(self),
            address: None,
        })
    }
}

/// How long nothing may be open before the host counts as drained: an act of the node whose
/// client left ends with its last egress connection, then writes its last log entry.
const QUIET: Duration = Duration::from_secs(2);
/// How often a stopping host looks whether its connections ended.
const DRAIN_POLL: Duration = Duration::from_millis(20);

/// What a stopping host waits for.
pub struct Drain {
    /// The connections of clients.
    pub clients: Arc<Clients>,
    /// The connections the node opened through the host.
    pub egress: Arc<Clients>,
}

impl Drain {
    /// Takes no new client and waits at most `limit` until neither a client nor the node had a
    /// connection open for two seconds. The node may still open connections meanwhile. Gives
    /// the number still open.
    pub fn drain(&self, limit: Duration) -> usize {
        let start = Instant::now();
        self.clients.lock().draining = true;
        let mut quiet_since = None;
        loop {
            let clients = self.clients.lock().total;
            let open = clients.saturating_add(self.egress.lock().total);
            if open > 0 {
                quiet_since = None;
            } else if quiet_since.get_or_insert_with(Instant::now).elapsed() >= QUIET {
                return 0;
            }
            if start.elapsed() >= limit {
                return open;
            }
            std::thread::sleep(DRAIN_POLL);
        }
    }
}

impl Counted {
    /// Counts the connection for the client at `address`.
    pub fn of(&mut self, address: IpAddr) -> Result<(), Refused> {
        let Some(most) = self.clients.per_client else {
            return Ok(());
        };
        if self.address.is_some() {
            return Ok(());
        }
        let client = client_of(address);
        let mut open = self.clients.lock();
        let count = open.clients.entry(client).or_insert(0);
        if *count >= most {
            return Err(Refused::Client);
        }
        *count = count.saturating_add(1);
        self.address = Some(client);
        Ok(())
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut open = self.clients.lock();
        open.total = open.total.saturating_sub(1);
        if let Some(address) = self.address
            && let Some(count) = open.clients.get_mut(&address)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.clients.remove(&address);
            }
        }
    }
}

/// What counts as one client: an IPv4 address, or the /64 of an IPv6 address, which one client
/// has to itself.
fn client_of(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

fn bad(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Reads a PROXY protocol header, and not a byte past it. `None` when it states no address (a
/// health check of the load balancer itself). A connection without a header is an error.
pub fn read_proxy_header(stream: &mut impl Read) -> io::Result<Option<IpAddr>> {
    // No header of either version is shorter.
    let mut start = [0u8; 12];
    stream.read_exact(&mut start)?;
    if start == *V2_SIGNATURE {
        return read_v2(stream);
    }
    if !start.starts_with(V1_START) {
        return Err(bad("no PROXY protocol header"));
    }
    let mut line = start.to_vec();
    while !line.ends_with(b"\r\n") {
        if line.len() >= MAX_V1 {
            return Err(bad("the PROXY header is too long"));
        }
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        line.extend_from_slice(&byte);
    }
    let line = std::str::from_utf8(&line).map_err(|_| bad("the PROXY header is not text"))?;
    let mut words = line.trim_end_matches("\r\n").split(' ').skip(1);
    let family = words.next().unwrap_or_default();
    let source = words.next().unwrap_or_default();
    let address = match family {
        "UNKNOWN" => return Ok(None),
        "TCP4" => source.parse::<Ipv4Addr>().map(IpAddr::V4),
        "TCP6" => source.parse::<Ipv6Addr>().map(IpAddr::V6),
        _ => return Err(bad("unknown family in the PROXY header")),
    };
    address
        .map(Some)
        .map_err(|_| bad("invalid address in the PROXY header"))
}

fn read_v2(stream: &mut impl Read) -> io::Result<Option<IpAddr>> {
    let mut rest = [0u8; 4];
    stream.read_exact(&mut rest)?;
    let [command, family, high, low] = rest;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes([high, low]))];
    if body.len() > MAX_V2 {
        return Err(bad("the PROXY header is too long"));
    }
    stream.read_exact(&mut body)?;
    match command {
        // LOCAL: the load balancer speaks for itself.
        0x20 => return Ok(None),
        0x21 => {}
        _ => return Err(bad("unknown PROXY version or command")),
    }
    let short = || bad("the PROXY header ends early");
    match family >> 4 {
        1 => {
            let source: [u8; 4] = body
                .get(..4)
                .and_then(|b| b.try_into().ok())
                .filter(|_| body.len() >= 12)
                .ok_or_else(short)?;
            Ok(Some(IpAddr::from(source)))
        }
        2 => {
            let source: [u8; 16] = body
                .get(..16)
                .and_then(|b| b.try_into().ok())
                .filter(|_| body.len() >= 36)
                .ok_or_else(short)?;
            Ok(Some(IpAddr::from(source)))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn one_client_holds_its_share_and_gives_it_back() {
        let clients = Clients::new(4, Some(2));
        let take = |address: &str| {
            let mut counted = clients.accept()?;
            counted.of(ip(address)).map(|()| counted)
        };
        let first = take("192.0.2.1").unwrap();
        let _second = take("::ffff:192.0.2.1").unwrap();
        assert_eq!(take("192.0.2.1").err(), Some(Refused::Client));
        // Two addresses of one /64 are one client.
        let _a = take("2001:db8::1").unwrap();
        let _b = take("2001:db8::ffff:1").unwrap();
        // The refused one above gave its place back; the host is full only now.
        assert_eq!(take("192.0.2.9").err(), Some(Refused::Full));
        drop(first);
        assert!(take("192.0.2.1").is_ok());
        let open = clients.open.lock().unwrap();
        assert_eq!((open.total, open.clients.len()), (3, 2));
    }

    #[test]
    fn without_a_bound_per_client_only_the_total_counts() {
        let clients = Clients::new(3, None);
        let held: Vec<_> = (0..3)
            .map(|_| {
                let mut counted = clients.accept().unwrap();
                counted.of(ip("192.0.2.1")).unwrap();
                counted
            })
            .collect();
        assert_eq!(clients.accept().err(), Some(Refused::Full));
        drop(held);
        assert!(clients.accept().is_ok());
    }

    #[test]
    fn a_stopping_host_waits_for_its_clients_and_for_the_node() {
        let drain = Drain {
            clients: Clients::new(4, None),
            egress: Clients::new(usize::MAX, None),
        };
        let (client, egress) = (
            drain.clients.accept().unwrap(),
            drain.egress.accept().unwrap(),
        );
        assert_eq!(drain.drain(Duration::from_millis(30)), 2);
        assert_eq!(drain.clients.accept().err(), Some(Refused::Draining));
        // The node still reaches its destinations.
        drop(drain.egress.accept().unwrap());
        std::thread::scope(|scope| {
            scope.spawn(move || {
                drop(client);
                std::thread::sleep(Duration::from_millis(100));
                drop(egress);
            });
            let start = Instant::now();
            assert_eq!(drain.drain(QUIET * 4), 0);
            assert!(start.elapsed() >= QUIET + Duration::from_millis(100));
        });
    }

    /// The address, and what is left of the stream.
    fn read(bytes: &[u8]) -> io::Result<(Option<IpAddr>, Vec<u8>)> {
        let mut stream = bytes;
        read_proxy_header(&mut stream).map(|address| (address, stream.to_vec()))
    }

    fn v2(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
        let mut out = V2_SIGNATURE.to_vec();
        out.extend([command, family]);
        out.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        out.extend(body);
        out.extend(b"GET /");
        out
    }

    #[test]
    fn both_versions_of_the_proxy_protocol_are_read_to_their_end() {
        let left = b"GET /".to_vec();
        for (header, address) in [
            (
                "PROXY TCP4 203.0.113.7 192.0.2.1 5000 443\r\n",
                Some("203.0.113.7"),
            ),
            (
                "PROXY TCP6 2001:db8::7 ::1 5000 443\r\n",
                Some("2001:db8::7"),
            ),
            ("PROXY UNKNOWN\r\n", None),
        ] {
            let wire = [header.as_bytes(), &left].concat();
            assert_eq!(read(&wire).unwrap(), (address.map(ip), left.clone()));
        }
        let mut four = vec![203, 0, 113, 7, 192, 0, 2, 1, 0, 80, 1, 187];
        // Extensions after the addresses are skipped.
        four.extend([0x04, 0, 1, 0]);
        assert_eq!(
            read(&v2(0x21, 0x11, &four)).unwrap(),
            (Some(ip("203.0.113.7")), left.clone())
        );
        let mut six = [0u8; 36];
        six[15] = 1;
        assert_eq!(
            read(&v2(0x21, 0x21, &six)).unwrap(),
            (Some(ip("::1")), left.clone())
        );
        assert_eq!(read(&v2(0x20, 0, &[])).unwrap(), (None, left));
    }

    #[test]
    fn a_stream_without_a_whole_header_is_refused() {
        let long = format!("PROXY TCP4 {}\r\n", "1".repeat(MAX_V1));
        for wire in [
            b"GET /identity HTTP/1.1\r\n\r\n".to_vec(),
            b"PROXY TCP4 203.0.113.7".to_vec(),
            b"PROXY TCP4 not-an-address 192.0.2.1 1 2\r\n".to_vec(),
            b"PROXY SCTP 203.0.113.7 192.0.2.1 1 2\r\n".to_vec(),
            long.into_bytes(),
            v2(0x21, 0x11, &[203, 0, 113]),
            v2(0x31, 0x11, &[0; 12]),
            v2(0x21, 0x11, &[0; MAX_V2 + 1]),
        ] {
            assert!(read(&wire).is_err(), "{wire:?}");
        }
    }
}
