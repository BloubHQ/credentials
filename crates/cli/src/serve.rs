//! `credentials serve`: a [`Node`] behind the HTTP server of the `server` crate, with its log
//! in an append-only JSONL file (one [`SignedEntry`] per line).
//!
//! There is no authentication of the connection: every act is authorized by what it carries
//! (a sealed grant, a device signature, a signed call). TLS termination, and any limit on who
//! may connect, is the deployer's job.

use std::net::{TcpListener, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use engine::Error;
use engine::grant::LogBucket;
use engine::keys::NodeKey;
use engine::log::{KeyRecord, LogSink, SignedEntry, SignedHead};
use engine::node::{Node, Shares, SystemClock, now_ms};
use engine::stops::StopStore;
use host::credentials::Source;
use lockedlog::{Bucket, LockedSink, Stops};
use server::logfile::{FileSink, HeadFile, head_path};
use server::{Options, Server, Sink};
use transport::TlsTransport;

use crate::files::{self, Failure, Res};
use crate::stop::Stop;

pub use server::{DEFAULT_MAX_BODY, DEFAULT_MAX_BUFFERED, DEFAULT_MAX_CONNECTIONS};

/// How long a stop waits for what runs: a call may take 120 seconds in all.
pub const DEFAULT_DRAIN_SECS: u64 = 130;

/// A sink that stores nothing; for a node used only to compute its identity.
pub struct NoSink;

impl LogSink for NoSink {
    fn append(&mut self, _: &SignedEntry) -> engine::Result<()> {
        Err(Error::LogUnconfirmed)
    }

    fn put_key(&mut self, _: &KeyRecord) -> engine::Result<()> {
        Err(Error::LogUnconfirmed)
    }
}

/// Settings of `credentials serve`.
pub struct Config {
    /// The node key file.
    pub key: PathBuf,
    /// The JSONL log.
    pub log: PathBuf,
    /// The bucket the log is stored in before each act, and the credentials for it.
    pub log_bucket: Option<(LogBucket, Source)>,
    /// How long a stop waits for the requests that run.
    pub drain_timeout: Duration,
    /// Address to listen on.
    pub listen: String,
    /// The checkpoint the log must reach.
    pub anchor: Option<PathBuf>,
    /// Requests that run acts at once (each with its own TLS transport).
    pub threads: usize,
    /// Streaming calls at once.
    pub streams: usize,
    /// Calls and open connections one owner may hold at once.
    pub shares: Shares,
    /// Most connections open at once.
    pub max_connections: usize,
    /// Largest request body, in bytes.
    pub max_body: usize,
    /// Bytes of request bodies held at once, across connections.
    pub max_buffered: usize,
}

/// Reads a node key file.
pub fn node_key(path: &Path) -> Res<NodeKey> {
    let mut bytes = files::read_key32(path)?;
    Ok(NodeKey::from_bytes(&mut bytes))
}

fn warn_if_exposed(listen: &str) {
    let loopback = listen
        .to_socket_addrs()
        .map(|mut addrs| addrs.all(|a| a.ip().is_loopback()))
        .unwrap_or(false);
    if !loopback {
        eprintln!(
            "warning: listening on {listen}, which is not only loopback. The server does not \
             authenticate connections (only the signed grants and calls they carry) and speaks \
             plain HTTP: terminate TLS in front of it and limit who can reach it."
        );
    }
}

/// The sink of a log that is stored in `bucket` first; `entries` are those of `file`, and get
/// the ones only the bucket holds.
fn in_bucket(
    bucket: &LogBucket,
    source: &Source,
    key: &NodeKey,
    file: FileSink,
    entries: &mut Vec<SignedEntry>,
) -> Res<(LockedSink<FileSink>, Arc<dyn StopStore>)> {
    let failed = |e: String| Failure::io(format!("log bucket {}: {e}", bucket.bucket));
    let source = source.clone();
    let store = Bucket::new(
        bucket.clone(),
        TlsTransport::new,
        || Some(now_ms()),
        move || source.fetch(),
    )
    .map_err(|e| failed(e.to_string()))?;
    let store = Arc::new(store);
    let stops = Stops::new(Arc::clone(&store)).map_err(|e| failed(e.to_string()))?;
    let (sink, added) =
        lockedlog::resume(store, key.public(), file, entries).map_err(|e| failed(e.to_string()))?;
    if added > 0 {
        eprintln!(
            "warning: the log lacked {added} entries that the bucket holds, and has them again: \
             it was an older copy, or the server ended while it wrote"
        );
    }
    Ok((sink, Arc::new(stops)))
}

/// Runs the node server until the process ends.
pub fn serve(config: &Config) -> Res<()> {
    let stop = Stop::hold()?;
    let key = node_key(&config.key)?;
    let (sink, stored) = FileSink::open(&config.log).map_err(|e| Failure::io(e.to_string()))?;
    let (mut entries, keys) = (stored.entries, &stored.keys);
    let mut shared = None;
    let sink: Box<dyn Sink> = match &config.log_bucket {
        None => Box::new(sink),
        Some((bucket, source)) => {
            let (sink, stops) = in_bucket(bucket, source, &key, sink, &mut entries)?;
            shared = Some((bucket.id(), stops));
            Box::new(sink)
        }
    };
    let entries = &entries;
    let restored = match &config.anchor {
        Some(path) => {
            let anchor: SignedHead = files::read_json(path)?;
            Node::restore_anchored(key, sink, SystemClock, entries, keys, &anchor)
        }
        None => Node::restore(key, sink, SystemClock, entries, keys),
    };
    let mut node = restored.map_err(|e| {
        Failure::io(format!(
            "cannot restore the node from {}: {e}",
            config.log.display()
        ))
    })?;
    if let Some((id, stops)) = shared {
        node = node.with_log_bucket(id).with_stops(stops);
    }
    let server = Arc::new(Server::new(
        node,
        TlsTransport::new,
        Options {
            threads: config.threads,
            max_connections: config.max_connections,
            max_body: config.max_body,
            max_buffered: config.max_buffered,
            streams: config.streams,
            shares: config.shares,
            ..Options::default()
        },
        HeadFile(head_path(&config.log)),
    ));
    server.checkpoint();
    warn_if_exposed(&config.listen);
    let listener = TcpListener::bind(config.listen.as_str())
        .map_err(|e| Failure::io(format!("cannot listen on {}: {e}", config.listen)))?;
    let address = listener
        .local_addr()
        .map_or_else(|_| config.listen.clone(), |a| a.to_string());
    eprintln!(
        "node {} restored {} log entries; listening on http://{address}",
        server.node().public_key().to_b64(),
        entries.len()
    );
    let (draining, limit) = (Arc::clone(&server), config.drain_timeout);
    std::thread::Builder::new()
        .name("stop".into())
        .spawn(move || stop.drain_and_exit(limit, |limit| draining.drain(limit)))
        .map_err(|e| Failure::io(format!("cannot start a thread: {e}")))?;
    server.run(listener.incoming());
    Ok(())
}
