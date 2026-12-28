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
use continuity::wire::{HANDOVER_PORT, Service};
use engine::keys::NodeKey;
use engine::node::{Clock, Node};
use lockedlog::{Bucket, LockedSink, Stops};
use relay::datagram::RelayDatagramConnector;
use relay::vsock::{self, Vsock};
use relay::{
    EGRESS_PORT, HTTP_PORT, LOG_PORT, LogLink, PARENT_CID, RelayConnector, RelayError, RelaySink,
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
    // No sealed storage: every boot is a new node with a new key. Owners grant again.
    let key = NodeKey::generate();
    let (link, last) = LogLink::connect(|| dial(LOG_PORT), key.public())?;
    if last.is_some() {
        return Err(NitroError::LogNotEmpty);
    }
    let link = Arc::new(Mutex::new(link));
    let nsm = Arc::new(nsm);
    // Grants, calls and certificates are judged by the time of the NSM, not the system clock.
    let clock = Arc::new(TrustedClock::start(Arc::clone(&nsm))?);
    let copy = RelaySink::new(Arc::clone(&link), None);
    // Read once: the identity names the bucket from here on, and the node writes nowhere else.
    let bucket = link
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .bucket()
        .cloned();
    let (sink, shared): (Box<dyn Sink>, _) = match bucket {
        None => (Box::new(copy), None),
        Some(bucket) => {
            let id = bucket.id();
            let (tls_clock, sign_clock) = (Arc::clone(&clock), Arc::clone(&clock));
            let credentials = Arc::clone(&link);
            let store = Bucket::new(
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
            )?;
            let store = Arc::new(store);
            let stops = Stops::new(Arc::clone(&store))?;
            let sink = LockedSink::start(store, key.public(), copy)?;
            (Box::new(sink), Some((id, stops)))
        }
    };
    let mut node = Node::new(key, sink, Arc::clone(&clock));
    if let Some((bucket, stops)) = shared {
        node = node.with_log_bucket(bucket).with_stops(Arc::new(stops));
    }
    let tls_clock = Arc::clone(&clock);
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
    // Not scoped: the program ends when the listener fails, whatever this thread does.
    std::thread::Builder::new()
        .name("clock".into())
        .spawn(move || {
            loop {
                std::thread::sleep(CORRECTION_INTERVAL);
                if let Err(e) = clock.correct() {
                    eprintln!("warning: the clock was not corrected: {e}");
                }
            }
        })?;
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
