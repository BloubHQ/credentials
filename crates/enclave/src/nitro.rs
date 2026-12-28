//! The program inside a Nitro Enclave (Linux only): the NSM, the checks at boot, and the node
//! server on vsock.
//!
//! Parts adapted from pickle-com/credential-enclave (`enclave/src/platform/nitro.rs`,
//! Apache-2.0): the check of the kernel random source, the NSM descriptor held for the life
//! of the process, and the `CONNECT` preamble of the egress relay.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_nitro_enclaves_nsm_api::api::{Request, Response};
use aws_nitro_enclaves_nsm_api::driver::{nsm_exit, nsm_init, nsm_process_request};
use continuity::wire::{HANDOVER_PORT, Service, Standby};
use engine::grant::LogBucket;
use engine::keys::{NodeKey, NodePublicKey};
use engine::log::{KeyRecord, LogSink, SignedEntry};
use engine::node::{Clock, Node};
use lockedlog::{Bucket, FollowError, Follower, HistoryError, LockedSink, Stops, TERM_WAIT};
use relay::datagram::RelayDatagramConnector;
use relay::vsock::{self, Vsock};
use relay::{
    EGRESS_PORT, HTTP_PORT, LOG_PORT, LogLink, PARENT_CID, RelayConnector, RelayError, RelaySink,
    SharedLink,
};
use server::{Options, Server, Sink};
use transport::{Socket, TlsTransport};

use crate::attestation::{AttestError, Attester, EnclaveHooks, ForHandOver};
use crate::clock::{CORRECTION_INTERVAL, TrustedClock};

/// The kernel file that names the active hardware random source.
const RNG_CURRENT: &str = "/sys/class/misc/hw_random/rng_current";
/// The hardware random source of the Nitro Secure Module.
const RNG_NSM: &str = "nsm-hwrng";

/// How long the log bucket may stay silent, and how long one write may take in all.
const LOG_STORE_IO: Duration = Duration::from_secs(5);
const LOG_STORE_TOTAL: Duration = Duration::from_secs(7);
/// How often a standby asks for new entries.
const FOLLOW_INTERVAL: Duration = Duration::from_secs(2);
/// How long a connection to a standby may be silent: an admission waits for the node, which
/// first keeps what the standby needs.
const STANDBY_IO: Duration = Duration::from_secs(120);

/// Why the enclave program stopped.
#[derive(Debug, thiserror::Error)]
pub enum NitroError {
    /// The kernel random source is not the NSM: the node key would not come from it.
    #[error("the active hardware random source is {0:?}, not nsm-hwrng")]
    Entropy(String),
    /// The NSM could not be used.
    #[error(transparent)]
    Nsm(#[from] AttestError),
    /// The log writer of the host could not be reached, or refused.
    #[error("log writer of the host: {0}")]
    Log(#[from] RelayError),
    /// The log the host holds for this new node is not empty.
    #[error("the host already holds entries for this new node key; refusing to start")]
    LogNotEmpty,
    /// The first write to the log bucket failed.
    #[error("log bucket: {0}")]
    LogBucket(#[from] lockedlog::Error),
    /// The host named a log bucket that cannot be one.
    #[error("log bucket: {0}")]
    LogBucketName(#[from] engine::Error),
    /// This enclave cannot be a standby.
    #[error("standby: {0}")]
    Standby(String),
    /// The standby cannot go on.
    #[error(transparent)]
    Follow(#[from] FollowError),
    /// A socket failed.
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// The descriptor of `/dev/nsm`, closed when dropped. Requests take turns.
pub struct Nsm {
    fd: Mutex<i32>,
}

impl Nsm {
    /// Opens `/dev/nsm`.
    pub fn open() -> Result<Self, AttestError> {
        let fd = nsm_init();
        if fd < 0 {
            return Err(AttestError::Open);
        }
        Ok(Self { fd: Mutex::new(fd) })
    }

    fn request(&self, request: Request) -> Response {
        let fd = self.fd.lock().unwrap_or_else(PoisonError::into_inner);
        nsm_process_request(*fd, request)
    }

    /// Whether the enclave runs in debug mode: PCR0 is all zero then, and the parent instance
    /// can read the memory of the enclave. An attestation from it proves nothing, and a
    /// verifier refuses its zero PCRs.
    pub fn debug_mode(&self) -> Result<bool, AttestError> {
        match self.request(Request::DescribePCR { index: 0 }) {
            Response::DescribePCR { data, .. } => Ok(data.iter().all(|b| *b == 0)),
            Response::Error(code) => Err(AttestError::Nsm(format!("{code:?}"))),
            _ => Err(AttestError::Nsm("unexpected answer to DescribePCR".into())),
        }
    }
}

impl Drop for Nsm {
    fn drop(&mut self) {
        let fd = self.fd.lock().unwrap_or_else(PoisonError::into_inner);
        nsm_exit(*fd);
    }
}

impl Attester for Nsm {
    fn attest(&self, user_data: &[u8], nonce: &[u8]) -> Result<Vec<u8>, AttestError> {
        let request = Request::Attestation {
            user_data: Some(user_data.to_vec().into()),
            nonce: Some(nonce.to_vec().into()),
            public_key: None,
        };
        match self.request(request) {
            Response::Attestation { document } => Ok(document),
            Response::Error(code) => Err(AttestError::Nsm(format!("{code:?}"))),
            _ => Err(AttestError::Nsm("unexpected answer to Attestation".into())),
        }
    }
}

/// Refuses to start unless the kernel draws its randomness from the NSM: the node key is
/// generated from it.
pub fn check_entropy() -> Result<(), NitroError> {
    let current = std::fs::read_to_string(RNG_CURRENT)
        .map_err(|e| NitroError::Entropy(format!("unreadable ({e})")))?;
    if current.trim() != RNG_NSM {
        return Err(NitroError::Entropy(current.trim().to_string()));
    }
    Ok(())
}

fn dial(port: u32) -> io::Result<Box<dyn Socket>> {
    Ok(Box::new(Vsock::connect(PARENT_CID, port)?))
}

type Clocked = Arc<TrustedClock<Arc<Nsm>>>;
type Store = Bucket<TlsTransport>;
type Running = Node<Box<dyn Sink>, Clocked>;

/// The link to the log writer of the host, for `node`.
fn log_link(node: NodePublicKey) -> Result<(SharedLink, Option<SignedEntry>), NitroError> {
    let (link, last) = LogLink::connect(|| dial(LOG_PORT), node)?;
    Ok((Arc::new(Mutex::new(link)), last))
}

/// The bucket of the log, reached through the egress relay with the credentials of the host.
fn store(bucket: LogBucket, clock: &Clocked, link: &SharedLink) -> Result<Arc<Store>, NitroError> {
    let (tls_clock, sign_clock) = (Arc::clone(clock), Arc::clone(clock));
    let credentials = Arc::clone(link);
    Ok(Arc::new(Bucket::new(
        bucket,
        move || {
            let clock = Arc::clone(&tls_clock);
            TlsTransport::new()
                .timeouts(LOG_STORE_IO, LOG_STORE_IO, LOG_STORE_TOTAL)
                .clock(move || clock.checked_now_ms())
                .connector(RelayConnector::new(|| dial(EGRESS_PORT)))
        },
        move || sign_clock.checked_now_ms(),
        move || {
            credentials
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .credentials()
                .map_err(|e| e.to_string())
        },
    )?))
}

/// Boots the node and serves until the listener fails.
pub fn run() -> Result<(), NitroError> {
    check_entropy()?;
    let nsm = Nsm::open()?;
    if nsm.debug_mode()? {
        eprintln!(
            "warning: the enclave runs in debug mode: its PCRs are zero and no owner should \
             grant to it"
        );
    }
    // No sealed storage: every boot is a new node with a new key, or a standby that gets the
    // key of the node it follows.
    let key = NodeKey::generate();
    let (link, last) = log_link(key.public())?;
    if last.is_some() {
        return Err(NitroError::LogNotEmpty);
    }
    let nsm = Arc::new(nsm);
    // Grants, calls and certificates are judged by the time of the NSM, not the system clock.
    let clock = Arc::new(TrustedClock::start(Arc::clone(&nsm))?);
    let corrected = Arc::clone(&clock);
    // Not scoped: the program ends when the listener fails, whatever this thread does.
    std::thread::Builder::new()
        .name("clock".into())
        .spawn(move || {
            loop {
                std::thread::sleep(CORRECTION_INTERVAL);
                if let Err(e) = corrected.correct() {
                    eprintln!("warning: the clock was not corrected: {e}");
                }
            }
        })?;
    // Read once: the identity names the bucket from here on, and the node writes nowhere else.
    let (bucket, standby) = {
        let link = link.lock().unwrap_or_else(PoisonError::into_inner);
        (link.bucket().cloned(), link.standby())
    };
    let copy = RelaySink::new(Arc::clone(&link), None);
    let (node, link) = match bucket {
        Some(bucket) if standby => stand_by(key, copy, bucket, &nsm, &clock, &link)?,
        None if standby => return Err(NitroError::Standby("it needs a log bucket".into())),
        None => {
            let sink: Box<dyn Sink> = Box::new(copy);
            (Node::new(key, sink, Arc::clone(&clock)), link)
        }
        Some(bucket) => {
            let id = bucket.id();
            let store = store(bucket, &clock, &link)?;
            let stops = Stops::new(Arc::clone(&store))?;
            let sink: Box<dyn Sink> = Box::new(LockedSink::start(store, key.public(), copy)?);
            let node = Node::new(key, sink, Arc::clone(&clock))
                .with_log_bucket(id)
                .with_stops(Arc::new(stops));
            (node, link)
        }
    };
    serve(node, nsm, &clock, link)
}

/// Waits until a node admits this enclave as its standby, follows the log of that node, and
/// returns the node once the host says that it is gone and this enclave took its place.
fn stand_by(
    key: NodeKey,
    copy: RelaySink,
    bucket: LogBucket,
    nsm: &Arc<Nsm>,
    clock: &Clocked,
    link: &SharedLink,
) -> Result<(Running, SharedLink), NitroError> {
    let checks = crate::hand_over_checks().map_err(NitroError::Standby)?;
    let id = bucket.id();
    let store = store(bucket, clock, link)?;
    let lends = Node::new(key, copy, Arc::clone(clock)).with_log_bucket(id);
    let service = Standby::new(&lends, ForHandOver(Arc::clone(nsm)), checks);
    let listener = vsock::listen(HANDOVER_PORT)?;
    eprintln!("standby started: it waits until a node admits it");
    let begin = |key: NodeKey, log: NodePublicKey| {
        eprintln!("standby of node {}", log.to_b64());
        let stops = Stops::new(Arc::clone(&store))?;
        let sink: Box<dyn Sink> = Box::new(NoSink);
        let node = Node::new(key, sink, Arc::clone(clock))
            .with_log_bucket(id)
            .with_stops(Arc::new(stops));
        Ok((node, Follower::new(Arc::clone(&store), log)))
    };
    let mut follows: Option<Followed> = None;
    loop {
        std::thread::scope(|scope| {
            scope.spawn(|| answer_until_called(&service, &listener));
            while !service.is_called() {
                if let Err(e) = step(&service, &mut follows, &begin) {
                    // The thread that answers would go on: the program ends here.
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
                std::thread::sleep(FOLLOW_INTERVAL);
            }
        });
        let Some((node, follower)) = &follows else {
            service.follow_on();
            continue;
        };
        let taken = log_link(node.public_key()).and_then(|(link, last)| {
            let copy = RelaySink::new(Arc::clone(&link), last);
            follower.take_place(node, &lends.identity(), copy, TERM_WAIT, |sink| {
                Box::new(sink) as Box<dyn Sink>
            })?;
            Ok(link)
        });
        match (taken, follows.take()) {
            (Ok(link), Some((node, _))) => return Ok((node, link)),
            // The bucket or the host did not answer: the host asks again.
            (Err(NitroError::Follow(FollowError::History(e))), kept) => {
                eprintln!("error: the place was not taken: {e}");
                follows = kept;
                service.follow_on();
            }
            (Err(e), _) => return Err(e),
            (Ok(_), None) => service.follow_on(),
        }
    }
}

/// The node a standby will be, and the reader of its log.
type Followed = (Running, Follower<Store>);

/// One step of a standby: takes its seat, or the new entries. A bucket that does not answer is
/// asked again later.
fn step<S: LogSink, C: Clock, A: continuity::Attester>(
    service: &Standby<'_, S, C, A>,
    follows: &mut Option<Followed>,
    begin: &impl Fn(NodeKey, NodePublicKey) -> Result<Followed, NitroError>,
) -> Result<(), NitroError> {
    if let Some((key, node)) = service.seat() {
        *follows = Some(begin(key, node.log_key)?);
    }
    let Some((node, follower)) = follows else {
        return Ok(());
    };
    match follower.catch_up(node) {
        Err(FollowError::History(HistoryError::Unknown(e))) => {
            eprintln!("warning: the standby cannot read the log now: {e}");
            Ok(())
        }
        result => {
            result?;
            Ok(())
        }
    }
}

/// Serves the protocol of a standby, one connection at a time, until the host calls it.
fn answer_until_called<S: LogSink, C: Clock, A: continuity::Attester>(
    service: &Standby<'_, S, C, A>,
    listener: &vsock::VsockListener,
) {
    for stream in listener.incoming() {
        let result = stream
            .map(Vsock)
            .and_then(|stream| {
                stream.set_timeouts(Some(STANDBY_IO))?;
                Ok(stream)
            })
            .map_err(|e| continuity::Error::Transport(e.to_string()))
            .and_then(|mut stream| service.serve(&mut stream));
        if let Err(e) = result {
            eprintln!("warning: standby connection: {e}");
        }
        if service.is_called() {
            return;
        }
    }
}

/// The sink of a node that is still a standby: it takes nothing.
struct NoSink;

impl LogSink for NoSink {
    fn append(&mut self, _: &SignedEntry) -> engine::Result<()> {
        Err(engine::Error::LogUnconfirmed)
    }

    fn put_key(&mut self, _: &KeyRecord) -> engine::Result<()> {
        Err(engine::Error::LogUnconfirmed)
    }
}

impl Sink for NoSink {
    fn confirmed(&self) -> u64 {
        0
    }

    fn stored(&mut self) -> Option<Option<SignedEntry>> {
        None
    }
}

/// Serves `node` until the listener fails.
fn serve(
    node: Running,
    nsm: Arc<Nsm>,
    clock: &Clocked,
    link: SharedLink,
) -> Result<(), NitroError> {
    let tls_clock = Arc::clone(clock);
    let server = Server::new(
        node,
        move || {
            let clock = Arc::clone(&tls_clock);
            TlsTransport::new()
                .clock(move || clock.checked_now_ms())
                .connector(RelayConnector::new(|| dial(EGRESS_PORT)))
                .datagrams(RelayDatagramConnector::new(|| dial(EGRESS_PORT)))
        },
        Options::default(),
        EnclaveHooks::new(Arc::clone(&nsm), link),
    );
    server.checkpoint();
    let listener = vsock::listen(HTTP_PORT)?;
    eprintln!(
        "node {} started; listening on vsock port {HTTP_PORT}",
        server.node().public_key().to_b64()
    );
    std::thread::scope(|scope| {
        match crate::hand_over_checks() {
            Ok(checks) => match vsock::listen(HANDOVER_PORT) {
                Ok(handover) => {
                    let service = Service::new(server.node(), ForHandOver(nsm), checks);
                    scope.spawn(move || serve_hand_over(&service, &handover));
                }
                Err(e) => eprintln!("warning: no hand-over port: {e}"),
            },
            Err(reason) => eprintln!("hand-over disabled: {reason}"),
        }
        server.run(listener.incoming().map(|stream| stream.map(Vsock)));
    });
    Ok(())
}

/// Serves the hand-over protocol, one connection of the host at a time.
fn serve_hand_over<C: Clock, A: continuity::Attester>(
    service: &Service<'_, Box<dyn Sink>, C, A>,
    listener: &vsock::VsockListener,
) {
    for stream in listener.incoming() {
        let result = stream
            .map_err(|e| continuity::Error::Transport(e.to_string()))
            .and_then(|stream| service.serve(&mut Vsock(stream)));
        if let Err(e) = result {
            eprintln!("warning: hand-over connection: {e}");
        }
    }
}
