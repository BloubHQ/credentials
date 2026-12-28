//! `credentials host`: the program on the parent instance of a Nitro Enclave that runs the
//! `enclave` node. It
//!
//! - forwards each TCP connection of a client to the HTTP port of the enclave (vsock);
//! - relays the egress of the node: it connects only to the `host:port` the node asks for
//!   (and, with `--allow`, only to those listed), and carries bytes it cannot read (TLS ends
//!   inside the enclave);
//! - writes the log of the node: one JSONL file per node key in `--log-dir`, each entry
//!   synced before the node is told it is stored (the semantics of `credentials serve`'s
//!   log file), and the latest checkpoint next to it.
//!
//! The wire is described in the `relay` crate. Only Linux has vsock; elsewhere [`run`]
//! returns [`Error::Unsupported`].

// The log writer and the checks are used by the Linux program (and the tests) only.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

pub mod clients;
pub mod credentials;
pub mod standby;

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use engine::grant::LogBucket;
use engine::keys::NodePublicKey;
use engine::log::{KeyRecord, LogSink, SignedEntry, SignedHead};
use relay::LogStore;
use server::Sink;
use server::logfile::{self, FileSink, head_path};

/// Why the host program could not start or stopped.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// This system has no vsock: the host runs only on the Linux parent instance.
    #[error(
        "`credentials host` runs on the Linux parent instance of an AWS Nitro Enclave (it \
         needs vsock); run a node elsewhere with `credentials serve`"
    )]
    Unsupported,
    /// A file, a directory or a socket failed; `context` says which and what was done.
    #[error("{context}: {source}")]
    Io {
        /// What was done, and with what.
        context: String,
        /// The failure.
        source: io::Error,
    },
}

/// Settings of `credentials host`.
pub struct Config {
    /// TCP address clients connect to.
    pub listen: String,
    /// The vsock CID of the enclave.
    pub enclave_cid: u32,
    /// The vsock port of the node server in the enclave.
    pub http_port: u32,
    /// The vsock port of the egress relay on this host.
    pub egress_port: u32,
    /// The vsock port of the log writer on this host.
    pub log_port: u32,
    /// Where the logs go.
    pub log_dir: PathBuf,
    /// The bucket the node must store its log in under Object Lock, with the source of the
    /// credentials that may write there.
    pub log_bucket: Option<(LogBucket, credentials::Source)>,
    /// The only `host:port` the relay connects to over TCP, and `udp/host:port` it relays
    /// datagrams to; empty: whatever the node asks.
    pub allow: Vec<String>,
    /// Most client connections open at once.
    pub max_connections: usize,
    /// Most of them from one client address; `None`: no bound of its own.
    pub max_per_client: Option<usize>,
    /// Every connection starts with a PROXY protocol header (version 1 or 2) of the load
    /// balancer in front of this host, which states the client address.
    pub proxy_protocol: bool,
    /// The enclave starts as a standby and takes the place of the node behind this address
    /// (host:port) once that was silent for this long.
    pub standby_of: Option<(String, Duration)>,
}

/// Whether the relay may connect to `host:port` over TCP: any destination with an empty
/// list, else only one listed (the host compared without case).
pub fn allowed(allow: &[String], host: &str, port: u16) -> bool {
    allow.is_empty() || allow.iter().any(|entry| names(entry, host, port))
}

/// Whether the relay may send datagrams to `host:port`: any destination with an empty list,
/// else only one listed as `udp/host:port`. A TCP entry does not allow datagrams, nor a UDP
/// entry a TCP connection.
pub fn allowed_datagrams(allow: &[String], host: &str, port: u16) -> bool {
    allow.is_empty()
        || allow.iter().any(|entry| {
            entry
                .strip_prefix(UDP_PREFIX)
                .is_some_and(|entry| names(entry, host, port))
        })
}

/// The prefix of an `--allow` entry for datagrams.
const UDP_PREFIX: &str = "udp/";

fn names(entry: &str, host: &str, port: u16) -> bool {
    entry
        .rsplit_once(':')
        .is_some_and(|(h, p)| h.eq_ignore_ascii_case(host) && p.parse::<u16>().ok() == Some(port))
}

/// Checks an `--allow` value: `host:port`, or `udp/host:port` for datagrams.
pub fn parse_allow(entry: &str) -> Result<String, String> {
    let target = entry.strip_prefix(UDP_PREFIX).unwrap_or(entry);
    match target.rsplit_once(':') {
        Some((host, port))
            if relay::valid_host(host) && port.parse::<u16>().is_ok_and(|p| p > 0) =>
        {
            Ok(entry.to_string())
        }
        _ => Err(format!("{entry:?} is not host:port or udp/host:port")),
    }
}

/// The logs of the nodes this host ran: `<dir>/<node log key>.jsonl`, with the checkpoint in
/// `<dir>/<node log key>.jsonl.head.json`.
pub struct LogDir {
    dir: PathBuf,
    open: Mutex<HashMap<NodePublicKey, FileSink>>,
    bucket: Option<(LogBucket, credentials::Source)>,
    standby: bool,
}

impl LogDir {
    /// The logs in `dir`, which is created when missing.
    pub fn new(dir: &Path) -> Result<Self, Error> {
        std::fs::create_dir_all(dir).map_err(|source| Error::Io {
            context: dir.display().to_string(),
            source,
        })?;
        Ok(Self {
            dir: dir.to_path_buf(),
            open: Mutex::new(HashMap::new()),
            bucket: None,
            standby: false,
        })
    }

    /// Has the nodes store their log in this bucket first; the files here are a copy then.
    pub fn with_bucket(mut self, bucket: Option<(LogBucket, credentials::Source)>) -> Self {
        self.bucket = bucket;
        self
    }

    /// Has an enclave that starts now wait as a standby.
    pub fn with_standby(mut self, standby: bool) -> Self {
        self.standby = standby;
        self
    }

    /// The log file of `node`.
    pub fn path(&self, node: &NodePublicKey) -> PathBuf {
        self.dir.join(format!("{}.jsonl", node.to_b64()))
    }
}

impl LogStore for LogDir {
    fn open(&self, node: &NodePublicKey) -> Result<Option<SignedEntry>, String> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sink) = open.get_mut(node) {
            return sink
                .stored()
                .ok_or_else(|| "the end of the log file is unknown after a failed write".into());
        }
        let path = self.path(node);
        let (sink, stored) = FileSink::open(&path).map_err(|e| e.to_string())?;
        let entries = stored.entries;
        eprintln!(
            "log of node {}: {} ({} entries)",
            node.to_b64(),
            path.display(),
            entries.len()
        );
        open.insert(*node, sink);
        Ok(entries.last().cloned())
    }

    fn append(&self, node: &NodePublicKey, entry: &SignedEntry) -> Result<(), String> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let sink = open
            .get_mut(node)
            .ok_or_else(|| "the log of this node is not open".to_string())?;
        sink.append(entry).map_err(|e| e.to_string())
    }

    fn put_key(&self, node: &NodePublicKey, key: &KeyRecord) -> Result<(), String> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let sink = open
            .get_mut(node)
            .ok_or_else(|| "the log of this node is not open".to_string())?;
        sink.put_key(key).map_err(|e| e.to_string())
    }

    fn checkpoint(&self, node: &NodePublicKey, head: &SignedHead) -> Result<(), String> {
        logfile::write_json_atomic(&head_path(&self.path(node)), head).map_err(|e| e.to_string())
    }

    fn bucket(&self) -> Option<LogBucket> {
        self.bucket.as_ref().map(|(bucket, _)| bucket.clone())
    }

    fn standby(&self) -> bool {
        self.standby
    }

    fn credentials(&self) -> Result<lockedlog::Credentials, String> {
        let (_, source) = self.bucket.as_ref().ok_or("this host has no log bucket")?;
        source
            .fetch()
            .inspect_err(|e| eprintln!("error: no credentials for the log bucket: {e}"))
    }
}

#[cfg(target_os = "linux")]
pub use linux::run;

/// Runs the host program: only on the Linux parent instance of an enclave.
#[cfg(not(target_os = "linux"))]
pub fn run(_: &Config, _: impl FnOnce(clients::Drain) + Send + 'static) -> Result<(), Error> {
    Err(Error::Unsupported)
}

/// Where the successor of a hand-over runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum To {
    /// An enclave of this parent instance, by its vsock CID.
    Cid(u32),
    /// Another instance, as host:port: [`receive_hand_over`] listens there.
    Address(String),
}

/// How long a hand-over to another instance waits for an answer of it.
#[cfg(target_os = "linux")]
const PEER_TIMEOUT: Duration = Duration::from_secs(120);

/// Carries the hand-over protocol between two enclaves: `from_cid` on this parent instance
/// hands its state to `to`, on vsock port [`continuity::wire::HANDOVER_PORT`] of each. With a
/// successor `statement`, to a newer release; without one, to a node of the same image. The
/// enclaves check everything: the host only relays (see [`continuity::wire::drive`]).
#[cfg(target_os = "linux")]
pub fn hand_over(
    from_cid: u32,
    to: &To,
    statement: Option<&continuity::SignedStatement>,
) -> Result<engine::node::TakenOver, HandOverError> {
    use continuity::wire::drive;
    let mut old = to_enclave(from_cid)?;
    Ok(match to {
        To::Cid(cid) => drive(&mut old, &mut to_enclave(*cid)?, statement)?,
        To::Address(address) => drive(&mut old, &mut to_instance(address)?, statement)?,
    })
}

#[cfg(target_os = "linux")]
fn to_enclave(cid: u32) -> Result<relay::vsock::Vsock, Error> {
    let port = continuity::wire::HANDOVER_PORT;
    relay::vsock::Vsock::connect(cid, port).map_err(|source| Error::Io {
        context: format!("cannot reach the enclave (cid {cid}, port {port})"),
        source,
    })
}

#[cfg(target_os = "linux")]
fn to_instance(address: &str) -> Result<std::net::TcpStream, Error> {
    std::net::TcpStream::connect(address)
        .and_then(|stream| {
            stream.set_read_timeout(Some(PEER_TIMEOUT))?;
            stream.set_write_timeout(Some(PEER_TIMEOUT))?;
            Ok(stream)
        })
        .map_err(|source| Error::Io {
            context: format!("cannot reach {address}"),
            source,
        })
}

/// Has the node in the enclave `cid` admit the enclave `to`, started as a standby
/// ([`Config::standby_of`]), which then follows it (see [`continuity::wire::admit`]).
#[cfg(target_os = "linux")]
pub fn admit_standby(cid: u32, to: &To) -> Result<(), HandOverError> {
    use continuity::wire::admit;
    let mut node = to_enclave(cid)?;
    match to {
        To::Cid(cid) => admit(&mut node, &mut to_enclave(*cid)?)?,
        To::Address(address) => admit(&mut node, &mut to_instance(address)?)?,
    }
    Ok(())
}

/// Only on the Linux parent instance of the enclave.
#[cfg(not(target_os = "linux"))]
pub fn admit_standby(_: u32, _: &To) -> Result<(), HandOverError> {
    Err(HandOverError::Host(Error::Unsupported))
}

/// Has the node in the enclave `cid` start nothing new, or start again. Gives how many
/// operations wait there for a code or an approval.
#[cfg(target_os = "linux")]
pub fn close(cid: u32, closed: bool) -> Result<usize, HandOverError> {
    Ok(continuity::wire::close(&mut to_enclave(cid)?, closed)?)
}

/// Only on the Linux parent instance of the enclave.
#[cfg(not(target_os = "linux"))]
pub fn close(_: u32, _: bool) -> Result<usize, HandOverError> {
    Err(HandOverError::Host(Error::Unsupported))
}

/// Tells the standby in the enclave `cid` to take the place of the node it follows. The node
/// takes no act from then on, also if it still runs.
#[cfg(target_os = "linux")]
pub fn take_place(cid: u32) -> Result<(), HandOverError> {
    Ok(continuity::wire::take_place(&mut to_enclave(cid)?)?)
}

/// Only on the Linux parent instance of the enclave.
#[cfg(not(target_os = "linux"))]
pub fn take_place(_: u32) -> Result<(), HandOverError> {
    Err(HandOverError::Host(Error::Unsupported))
}

/// Carries the hand-over protocol: only on the Linux parent instance of the enclaves.
#[cfg(not(target_os = "linux"))]
pub fn hand_over(
    _: u32,
    _: &To,
    _: Option<&continuity::SignedStatement>,
) -> Result<engine::node::TakenOver, HandOverError> {
    Err(HandOverError::Host(Error::Unsupported))
}

/// On the instance of the successor: takes one TCP connection on `listen`, from
/// [`hand_over`] with [`To::Address`], and carries it to the enclave `to_cid`.
///
/// Whoever reaches `listen` first can hand the new node a state of its own, if it runs an
/// enclave of an allowed image: let only the other instance reach it.
#[cfg(target_os = "linux")]
pub fn receive_hand_over(listen: &str, to_cid: u32) -> Result<(), Error> {
    linux::receive(listen, to_cid, continuity::wire::HANDOVER_PORT)
}

/// Only on the Linux parent instance of the enclave.
#[cfg(not(target_os = "linux"))]
pub fn receive_hand_over(_: &str, _: u32) -> Result<(), Error> {
    Err(Error::Unsupported)
}

/// Why a hand-over did not complete.
#[derive(Debug, thiserror::Error)]
pub enum HandOverError {
    /// The host could not reach an enclave.
    #[error(transparent)]
    Host(#[from] Error),
    /// An enclave refused, or the protocol failed.
    #[error(transparent)]
    Protocol(#[from] continuity::Error),
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use relay::datagram::{self, Egress};
    use relay::vsock::{self, Vsock};
    use relay::{answer_tunnel, serve_log, splice};
    use transport::Socket;

    use super::clients::{Clients, Drain, Refused, read_proxy_header};
    use super::standby::{self, Watch};
    use super::{Config, Error, LogDir, allowed, allowed_datagrams};

    /// How long the relay waits to connect to a destination.
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    /// How long a load balancer has to send its PROXY protocol header.
    const PROXY_TIMEOUT: Duration = Duration::from_secs(2);
    /// How long a relayed connection may stay silent (the node gives up after 120 s).
    const IDLE_TIMEOUT: Duration = Duration::from_secs(130);

    fn spawn(name: &str, work: impl FnOnce() + Send + 'static) {
        if let Err(e) = thread::Builder::new().name(name.into()).spawn(work) {
            eprintln!("error: cannot start a {name} thread: {e}");
        }
    }

    fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no address for the host");
        for address in (host, port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn pair<S: Socket + 'static>(
        stream: S,
        clone: io::Result<S>,
    ) -> io::Result<(Box<dyn Socket>, Box<dyn Socket>)> {
        let clone = clone?;
        stream.set_timeouts(Some(IDLE_TIMEOUT))?;
        Ok((Box::new(stream), Box::new(clone)))
    }

    fn egress(mut link: Vsock, allow: &[String]) {
        let _ = link.0.set_read_timeout(Some(CONNECT_TIMEOUT));
        let (kind, host, port) = match datagram::read_egress_request(&mut link) {
            Ok(target) => target,
            Err(e) => {
                eprintln!("egress: {e}");
                return;
            }
        };
        if kind == Egress::Datagram {
            datagrams(link, allow, &host, port);
            return;
        }
        if !allowed(allow, &host, port) {
            eprintln!("egress: refused {host}:{port} (not in --allow)");
            let _ = answer_tunnel(&mut link, Err("destination not allowed by the host"));
            return;
        }
        let tcp = match connect_tcp(&host, port) {
            Ok(tcp) => tcp,
            Err(e) => {
                eprintln!("egress: cannot connect to {host}:{port}: {e}");
                let _ = answer_tunnel(&mut link, Err("cannot connect"));
                return;
            }
        };
        if answer_tunnel(&mut link, Ok(())).is_err() {
            return;
        }
        eprintln!("egress: {host}:{port}");
        let clone = link.try_clone();
        let tcp_clone = tcp.try_clone();
        match (pair(link, clone), pair(tcp, tcp_clone)) {
            (Ok((a, a2)), Ok((b, b2))) => splice(a, a2, b, b2),
            _ => eprintln!("egress: cannot set up the relay of {host}:{port}"),
        }
    }

    /// Relays the datagrams of a `DATAGRAM` link to `host:port`.
    fn datagrams(mut link: Vsock, allow: &[String], host: &str, port: u16) {
        if !allowed_datagrams(allow, host, port) {
            eprintln!("egress: refused udp/{host}:{port} (not in --allow)");
            let _ = answer_tunnel(&mut link, Err("destination not allowed by the host"));
            return;
        }
        let udp = match datagram::connect_udp(host, port) {
            Ok(udp) => udp,
            Err(e) => {
                eprintln!("egress: cannot open udp/{host}:{port}: {e}");
                let _ = answer_tunnel(&mut link, Err("cannot connect"));
                return;
            }
        };
        if answer_tunnel(&mut link, Ok(())).is_err() {
            return;
        }
        eprintln!("egress: udp/{host}:{port}");
        let clone = link.try_clone();
        match pair(link, clone) {
            Ok((a, a2)) => {
                if let Err(e) = datagram::serve_datagrams(a, a2, udp, datagram::IDLE) {
                    eprintln!("egress: udp/{host}:{port}: {e}");
                }
            }
            Err(_) => eprintln!("egress: cannot set up the relay of udp/{host}:{port}"),
        }
    }

    fn forward(client: TcpStream, cid: u32, port: u32) {
        let enclave = match Vsock::connect(cid, port) {
            Ok(enclave) => enclave,
            Err(e) => {
                eprintln!("error: cannot reach the enclave (cid {cid}, port {port}): {e}");
                let mut client = client;
                let body = br#"{"error":"the enclave is not reachable"}"#;
                server::http::respond(&mut client, 502, body);
                return;
            }
        };
        let client_clone = client.try_clone();
        let enclave_clone = enclave.try_clone();
        match (pair(client, client_clone), pair(enclave, enclave_clone)) {
            (Ok((a, a2)), Ok((b, b2))) => splice(a, a2, b, b2),
            _ => eprintln!("error: cannot set up the forwarding of a connection"),
        }
    }

    /// Forwards the first connection on `listen` to `port` of the enclave `cid`, until it ends.
    pub(super) fn receive(listen: &str, cid: u32, port: u32) -> Result<(), Error> {
        let failed = |source| Error::Io {
            context: format!("cannot listen on {listen}"),
            source,
        };
        let listener = TcpListener::bind(listen).map_err(failed)?;
        eprintln!("waiting for the hand-over on {listen}, for the enclave cid {cid}");
        let (client, from) = listener.accept().map_err(failed)?;
        // Nobody else gets in.
        drop(listener);
        eprintln!("hand-over connection from {from}");
        forward(client, cid, port);
        Ok(())
    }

    /// Waits until the node behind `address` was silent for `after`, and has the standby in the
    /// enclave `cid` take its place, until that serves as the node on `port`.
    fn stand_by(address: &str, after: Duration, cid: u32, port: u32) {
        let serves = || Vsock::connect(cid, port).is_ok();
        let mut watch = Watch::new(after);
        eprintln!("standby: watching the node at {address}");
        loop {
            thread::sleep(standby::INTERVAL);
            if serves() {
                eprintln!("standby: the enclave is a node; nothing is watched");
                return;
            }
            if !watch.is_gone(standby::answers(address), Instant::now()) {
                continue;
            }
            eprintln!("standby: the node at {address} is gone; its place is taken");
            match super::take_place(cid) {
                Ok(()) => {
                    let until = Instant::now() + standby::TAKES;
                    while Instant::now() < until {
                        thread::sleep(standby::INTERVAL);
                        if serves() {
                            eprintln!("standby: the enclave is the node now");
                            return;
                        }
                    }
                }
                Err(e) => eprintln!("standby: the enclave did not take the place: {e}"),
            }
        }
    }

    fn refuse(client: &mut TcpStream, refused: Refused) {
        let (status, body): (u16, &[u8]) = match refused {
            Refused::Full => (
                503,
                br#"{"error":"too many connections; try again later","code":"unavailable"}"#,
            ),
            Refused::Draining => (
                503,
                br#"{"error":"the host is stopping; it takes no new connection","code":"draining"}"#,
            ),
            Refused::Client => (
                429,
                br#"{"error":"too many connections from this address","code":"rate_limited"}"#,
            ),
        };
        server::http::respond(client, status, body);
    }

    /// The address of the client: of the connection, or as the load balancer states it.
    fn client_address(client: &mut TcpStream, proxied: bool) -> io::Result<Option<IpAddr>> {
        if !proxied {
            return client.peer_addr().map(|address| Some(address.ip()));
        }
        client.set_read_timeout(Some(PROXY_TIMEOUT))?;
        read_proxy_header(client)
    }

    /// Runs the host program until the TCP listener fails. `stop` runs on a thread of its own:
    /// it waits until the program is to end, drains it and ends it.
    pub fn run(config: &Config, stop: impl FnOnce(Drain) + Send + 'static) -> Result<(), Error> {
        let clients = Clients::new(config.max_connections, config.max_per_client);
        let links = Clients::new(usize::MAX, None);
        let drain = Drain {
            clients: Arc::clone(&clients),
            egress: Arc::clone(&links),
        };
        let logs = LogDir::new(&config.log_dir)?
            .with_bucket(config.log_bucket.clone())
            .with_standby(config.standby_of.is_some());
        let store = Arc::new(logs);
        let bind = |port: u32| {
            vsock::listen(port).map_err(|source| Error::Io {
                context: format!("cannot listen on vsock port {port}"),
                source,
            })
        };
        let log_listener = bind(config.log_port)?;
        let egress_listener = bind(config.egress_port)?;
        let listener = TcpListener::bind(config.listen.as_str()).map_err(|source| Error::Io {
            context: format!("cannot listen on {}", config.listen),
            source,
        })?;

        spawn("log", move || {
            for link in log_listener.incoming() {
                let Ok(link) = link else { continue };
                let store = Arc::clone(&store);
                spawn("log link", move || {
                    let mut link = Vsock(link);
                    if let Err(e) = serve_log(&mut link, store.as_ref()) {
                        eprintln!("log: {e}");
                    }
                });
            }
        });
        let mut allow = config.allow.clone();
        if let (false, Some((bucket, _))) = (allow.is_empty(), &config.log_bucket) {
            allow.push(format!("{}:443", lockedlog::s3::host(bucket)));
        }
        let allow = Arc::new(allow);
        spawn("egress", move || {
            for link in egress_listener.incoming() {
                let Ok(link) = link else { continue };
                let Ok(counted) = links.accept() else {
                    continue;
                };
                let allow = Arc::clone(&allow);
                spawn("egress link", move || {
                    egress(Vsock(link), &allow);
                    drop(counted);
                });
            }
        });

        eprintln!(
            "forwarding http://{} to enclave cid {} port {}; egress on vsock port {}, log on \
             vsock port {} into {}",
            config.listen,
            config.enclave_cid,
            config.http_port,
            config.egress_port,
            config.log_port,
            config.log_dir.display()
        );
        spawn("stop", move || stop(drain));
        if let Some((node, after)) = config.standby_of.clone() {
            let (cid, port) = (config.enclave_cid, config.http_port);
            spawn("standby", move || stand_by(&node, after, cid, port));
        }
        let proxied = config.proxy_protocol;
        let (cid, port) = (config.enclave_cid, config.http_port);
        for client in listener.incoming() {
            let Ok(mut client) = client else { continue };
            let mut counted = match clients.accept() {
                Ok(counted) => counted,
                Err(refused) => {
                    refuse(&mut client, refused);
                    continue;
                }
            };
            spawn("forward", move || {
                let address = match client_address(&mut client, proxied) {
                    Ok(address) => address,
                    Err(e) => {
                        eprintln!("refused a connection: {e}");
                        return;
                    }
                };
                if let Some(address) = address
                    && let Err(refused) = counted.of(address)
                {
                    refuse(&mut client, refused);
                    return;
                }
                forward(client, cid, port);
                drop(counted);
            });
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use engine::grant::GrantTerms;
    use engine::keys::{DeviceKey, NodeKey, UserKey};
    use engine::log::MemorySink;
    use engine::node::{Node, SystemClock};

    use super::*;

    #[test]
    fn allow_list() {
        let allow = vec!["api.example.com:443".to_string()];
        assert!(allowed(&allow, "API.example.com", 443));
        assert!(!allowed(&allow, "api.example.com", 80));
        assert!(!allowed(&allow, "other.example.com", 443));
        assert!(allowed(&[], "anything", 1));
        assert!(parse_allow("api.example.com:443").is_ok());
        assert!(parse_allow("api.example.com").is_err());
        assert!(parse_allow("api.example.com:0").is_err());
        assert!(parse_allow("bad host:443").is_err());
        // Datagrams need their own entries.
        assert!(parse_allow("udp/radius.example.com:1812").is_ok());
        let allow = vec![
            "udp/radius.example.com:1812".to_string(),
            "api.example.com:443".to_string(),
        ];
        assert!(allowed_datagrams(&allow, "RADIUS.example.com", 1812));
        assert!(!allowed_datagrams(&allow, "radius.example.com", 1813));
        assert!(!allowed_datagrams(&allow, "api.example.com", 443));
        assert!(!allowed(&allow, "radius.example.com", 1812));
        assert!(allowed_datagrams(&[], "anything", 53));
        assert!(parse_allow("udp/radius.example.com").is_err());
        assert!(parse_allow("tcp/radius.example.com:1812").is_err());
    }

    #[test]
    fn log_dir_keeps_one_file_per_node() {
        let dir = std::env::temp_dir().join(format!(
            "host-logs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        let store = LogDir::new(&dir).expect("a log directory");
        let node = Node::new(NodeKey::generate(), MemorySink::new(), SystemClock);
        let device = DeviceKey::generate();
        let terms = GrantTerms::new("alice", Duration::from_secs(60));
        let sealed = device.grant(&UserKey::generate(), &node.identity(), terms);
        assert!(sealed.is_ok_and(|sealed| node.grant(&sealed).is_ok()));
        let entries = node.with_sink(|sink| sink.entries().to_vec());
        let key = node.public_key();

        let first = entries.first().expect("the grant is logged");
        assert!(store.append(&key, first).is_err(), "not open yet");
        assert_eq!(store.open(&key), Ok(None));
        for entry in &entries {
            assert_eq!(store.append(&key, entry), Ok(()));
        }
        assert_eq!(store.open(&key), Ok(entries.last().cloned()));
        let head = node.checkpoint();
        assert!(head.is_ok_and(|head| store.checkpoint(&key, &head).is_ok()));
        assert!(head_path(&store.path(&key)).exists());

        // A second writer is refused while this one holds the log (#54) ...
        let rival = LogDir::new(&dir);
        assert!(rival.is_ok_and(|rival| rival.open(&key).is_err()));
        // ... and a new host process, once this one is gone, reads the file back.
        drop(store);
        let again = LogDir::new(&dir);
        assert!(again.is_ok_and(|again| again.open(&key) == Ok(entries.last().cloned())));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
