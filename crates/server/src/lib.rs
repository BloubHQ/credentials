//! The server of a credentials node: a [`Node`] behind a small HTTP/1.1 server.
//!
//! `credentials serve` runs it over TCP with its log in a JSONL file; the `enclave` program
//! runs it over vsock inside an AWS Nitro Enclave with its log on the parent instance. Both
//! give it:
//!
//! - a [`Sink`]: where log entries go, which tells how far the log got;
//! - a transport for each act that may run at once (TLS to the destinations of operations);
//! - [`Hooks`]: where checkpoints are kept, and any endpoint of their own (the enclave answers
//!   `GET /attestation`).
//!
//! There is no authentication of the connection: every act is authorized by what it carries
//! (a sealed grant, a device signature, a signed call). TLS termination, and any limit on who
//! may connect, is the deployer's job.
//!
//! The endpoints: `GET /identity`, `GET /checkpoint`, and `POST /grant`, `/revoke`, `/pin`,
//! `/device/add`, `/device/retire`, `/call`, `/answer` (a code for a challenge, sealed by a
//! device of the owner), `/approve` (the owner's approval of a waiting operation),
//! `/limits` (spending limits a device of the owner signed), `/delegate` (a delegation of a
//! record to another owner's callers, with the record) and `/delegation/change` (a device
//! cancels a request of emergency access or revokes a delegation). Bodies and answers are
//! JSON.

pub mod http;
pub mod logfile;
pub mod stream;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use engine::Error;
use engine::approval::Approval;
use engine::call::{Output, SignedCall};
use engine::delegation::{DelegationChange, DelegationRequest};
use engine::egress::Transport;
use engine::encoding::to_b64;
use engine::grant::{NodeIdentity, Revocation, SealedGrant};
use engine::keys::{Endorsement, Retirement};
use engine::limits::SpendingLimits;
use engine::log::{LogSink, SignedEntry, SignedHead};
use engine::node::{Clock, Node, Shares, SystemClock};
use engine::record::Pin;
use engine::session::SealedAnswer;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

pub use http::{BodyBudget, Connection, Held, ReadError, Request};

/// Largest request body by default: a call with a 1 MiB input (base64url in JSON) and a
/// record of up to about 2 MiB.
pub const DEFAULT_MAX_BODY: usize = 4 * 1024 * 1024;

/// Bytes of request bodies held at once, across connections, by default: eight bodies of the
/// largest size. Past it a request is answered 503 before its body is read (#70).
pub const DEFAULT_MAX_BUFFERED: usize = 8 * DEFAULT_MAX_BODY;

/// Most connections open at once by default; beyond it the server answers 503.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// Calls (`/call`) that run at once by default.
pub const DEFAULT_THREADS: usize = 4;

/// How long a call waits for a free transport by default. Past it the call is answered 503
/// and was not run: it does not start long after its caller gave up and sent another.
pub const DEFAULT_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);

/// Browser fills that run at once by default. A fill may take minutes, so it has transports of
/// its own and does not hold up other calls.
pub const DEFAULT_FILLS: usize = 4;

/// Streaming calls (`/stream`) that run at once by default, each with its own transport.
pub const DEFAULT_STREAMS: usize = 16;

/// Calls and log entries of one owner per second by default: some 60 calls of one request each,
/// for as long as it likes. A call is remembered for six minutes at most; with the five an owner
/// may use at once, that is less than a fifth of the recent calls a node keeps
/// ([`engine::node::MAX_NONCES`]).
pub const DEFAULT_OWNER_ENTRIES: u32 = 200;
const _: () = assert!(DEFAULT_OWNER_ENTRIES as usize * 660 <= engine::node::MAX_NONCES / 5);

/// Half of `threads`, `streams` (at least one of each) and `buffered` bytes: what one owner may
/// hold at once by default, so one owner cannot stop the others.
pub const fn half(threads: usize, streams: usize, buffered: usize) -> Shares {
    const fn halved(n: usize) -> usize {
        if n < 2 { 1 } else { n / 2 }
    }
    Shares {
        calls: halved(threads),
        connections: halved(streams),
        waiting: halved(buffered),
        entries: DEFAULT_OWNER_ENTRIES,
    }
}

/// The path under which a server answers for one node: `/node/<its key>/call` is `/call` of
/// that node, so a proxy in front of several can choose by the path.
pub const NODE_PATH: &str = "/node/";

/// The node key and the rest of a path under [`NODE_PATH`].
fn addressed(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix(NODE_PATH)?;
    let at = rest.find('/')?;
    Some(rest.split_at(at))
}

/// The request without the address of this node (`key`), if it has it.
fn at_node(mut request: Request, key: &str) -> Request {
    if let Some((node, rest)) = addressed(&request.path)
        && node == key
    {
        request.path = rest.to_string();
    }
    request
}

/// Whether `path` is under the address of a node that is not this one.
fn names_another(path: &str, key: &str) -> bool {
    addressed(path).is_some_and(|(node, _)| node != key)
}

fn other_node() -> Value {
    json!({
        "error": "this address names another node; the call was not run",
        "code": "other_node",
    })
}

/// How often a stopping server looks whether its requests ended.
const DRAIN_POLL: Duration = Duration::from_millis(20);

/// A status and a JSON body.
pub type Reply = (u16, Value);

/// Where the log of a served node goes.
pub trait Sink: LogSink + Send {
    /// A number that grows with every entry taken (the length of a file, a count): an
    /// act that left it as it was appended nothing, so it needs no new checkpoint.
    fn confirmed(&self) -> u64;

    /// The last entry the store holds (`Some(None)` when it is empty), or `None` when that is
    /// unknown. A halted log is reconciled with it.
    fn stored(&mut self) -> Option<Option<SignedEntry>>;
}

impl<S: Sink + ?Sized> Sink for Box<S> {
    fn confirmed(&self) -> u64 {
        (**self).confirmed()
    }

    fn stored(&mut self) -> Option<Option<SignedEntry>> {
        (**self).stored()
    }
}

/// What a deployment adds to the server.
pub trait Hooks: Send + Sync {
    /// Keeps a checkpoint of the log: called at the start and after every act that appended.
    /// A real deployment keeps it where the operator cannot roll it back.
    fn checkpoint(&self, head: &SignedHead) {
        let _ = head;
    }

    /// Answers a request the node has no endpoint for; `None` gives 404.
    fn route(&self, request: &Request, identity: &NodeIdentity) -> Option<Reply> {
        let _ = (request, identity);
        None
    }
}

/// No hooks: checkpoints are not kept and there is no endpoint of its own.
pub struct NoHooks;

impl Hooks for NoHooks {}

/// Limits of the server.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Calls that run at once, each with its own transport. The other acts (`/revoke`,
    /// `/approve`, ...) send nothing, take no transport and never wait for one.
    pub threads: usize,
    /// How long a call waits for a free transport before it is answered 503, not run.
    pub queue_timeout: Duration,
    /// Most connections open at once; beyond it the server answers 503.
    pub max_connections: usize,
    /// Largest request body, in bytes.
    pub max_body: usize,
    /// Bytes of request bodies held at once, across connections; past it a request is
    /// answered 503 before its body is read.
    pub max_buffered: usize,
    /// Browser fills (`/call`) that run at once, each with its own transport; they wait and
    /// are refused as calls are.
    pub fills: usize,
    /// Streaming calls that run at once, each with its own transport; beyond it `/stream`
    /// answers 503 (the node bounds them per caller and owner too).
    pub streams: usize,
    /// What one owner may hold of these at once; past it a call is answered 429.
    pub shares: Shares,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            threads: DEFAULT_THREADS,
            queue_timeout: DEFAULT_QUEUE_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_body: DEFAULT_MAX_BODY,
            max_buffered: DEFAULT_MAX_BUFFERED,
            fills: DEFAULT_FILLS,
            streams: DEFAULT_STREAMS,
            shares: half(DEFAULT_THREADS, DEFAULT_STREAMS, DEFAULT_MAX_BUFFERED),
        }
    }
}

/// The node of a server, by the system clock unless it is given another.
pub type ServerNode<S, C = SystemClock> = Node<S, C>;

/// A node behind an HTTP server.
///
/// ```
/// use std::io::{Read, Write};
/// use std::net::{TcpListener, TcpStream};
///
/// use engine::keys::NodeKey;
/// use engine::log::{KeyRecord, LogSink, MemorySink, SignedEntry};
/// use engine::node::{Node, SystemClock};
/// use server::{NoHooks, Options, Server, Sink};
/// use transport::TlsTransport;
///
/// /// The log in memory. `credentials serve` keeps it in a JSONL file instead
/// /// (`server::logfile::FileSink`).
/// struct Memory(MemorySink);
///
/// impl LogSink for Memory {
///     fn append(&mut self, entry: &SignedEntry) -> engine::Result<()> {
///         self.0.append(entry)
///     }
///
///     fn put_key(&mut self, key: &KeyRecord) -> engine::Result<()> {
///         self.0.put_key(key)
///     }
/// }
///
/// impl Sink for Memory {
///     fn confirmed(&self) -> u64 {
///         self.0.entries().len() as u64
///     }
///
///     fn stored(&mut self) -> Option<Option<SignedEntry>> {
///         Some(self.0.entries().last().cloned())
///     }
/// }
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // A node, and a TLS transport for each act that may run at once.
/// let node = Node::new(NodeKey::generate(), Memory(MemorySink::new()), SystemClock);
/// let server = Server::new(node, TlsTransport::new, Options::default(), NoHooks);
///
/// let listener = TcpListener::bind("127.0.0.1:0")?;
/// let address = listener.local_addr()?;
/// std::thread::spawn(move || server.run(listener.incoming()));
///
/// // The node identity, which owners seal their grants to.
/// let mut connection = TcpStream::connect(address)?;
/// connection.write_all(b"GET /identity HTTP/1.1\r\nHost: node\r\nConnection: close\r\n\r\n")?;
/// let mut reply = String::new();
/// connection.read_to_string(&mut reply)?;
/// assert!(reply.starts_with("HTTP/1.1 200"));
/// assert!(reply.contains("seal_key"));
/// # Ok(())
/// # }
/// ```
pub struct Server<S: Sink, T, C: Clock = SystemClock> {
    shared: Arc<Shared<S, T, C>>,
}

struct Shared<S: Sink, T, C: Clock> {
    node: ServerNode<S, C>,
    hooks: Box<dyn Hooks>,
    /// Held while a checkpoint is handed over: the [`Sink::confirmed`] the last one covers.
    head_lock: Mutex<u64>,
    pool: Pool<T>,
    /// The transports of browser fills.
    fills: Pool<T>,
    /// The transports of streaming calls: they stay open, so they do not hold up acts.
    streams: Pool<T>,
    open: Arc<AtomicUsize>,
    /// Set once the server stops: it takes no request any more.
    draining: AtomicBool,
    /// The bytes of request bodies held now.
    bodies: BodyBudget,
    options: Options,
}

/// A request id: 64 random bits in hex. It ties a reply to its log line and tells nothing
/// else: not when the server started, nor how many requests it served (a counter in the
/// reply would let anyone who gets two error replies count the node's traffic between them).
fn request_id() -> String {
    let mut bytes = [0u8; 8];
    match getrandom::fill(&mut bytes) {
        Ok(()) => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        // No randomness: no id, rather than a guessable one.
        Err(_) => String::new(),
    }
}

impl<S, T, C> Server<S, T, C>
where
    S: Sink + 'static,
    T: Transport + Send + 'static,
    C: Clock + Send + Sync + 'static,
{
    /// A server of `node`, with `options.threads` transports made by `transport`.
    pub fn new(
        node: ServerNode<S, C>,
        mut transport: impl FnMut() -> T,
        options: Options,
        hooks: impl Hooks + 'static,
    ) -> Self {
        let options = Options {
            threads: options.threads.max(1),
            queue_timeout: options.queue_timeout,
            max_connections: options.max_connections.max(1),
            max_body: options.max_body,
            max_buffered: options.max_buffered,
            fills: options.fills.max(1),
            streams: options.streams,
            shares: options.shares,
        };
        let node = node.with_shares(options.shares);
        let bodies = BodyBudget::new(options.max_buffered);
        let pool = Pool::new((0..options.threads).map(|_| transport()).collect());
        let fills = Pool::new((0..options.fills).map(|_| transport()).collect());
        let streams = Pool::new((0..options.streams).map(|_| transport()).collect());
        Self {
            shared: Arc::new(Shared {
                node,
                hooks: Box::new(hooks),
                head_lock: Mutex::new(0),
                pool,
                fills,
                streams,
                open: Arc::new(AtomicUsize::new(0)),
                draining: AtomicBool::new(false),
                bodies,
                options,
            }),
        }
    }

    /// The node.
    pub fn node(&self) -> &ServerNode<S, C> {
        &self.shared.node
    }

    /// Signs a checkpoint and hands it to [`Hooks::checkpoint`].
    pub fn checkpoint(&self) {
        self.shared.write_head_if(None);
    }

    /// Starts no new call (503, code `draining`) and waits until no operation waits for a code
    /// or an approval, as those are in memory only: answers, approvals and the calls that go on
    /// are still taken. Then takes no request at all, ends the streaming calls, waits for the
    /// requests that run and writes a checkpoint. All of it at most `limit`, of which the last
    /// quarter is kept for the requests that run. Gives the number of
    /// connections and waiting operations left: 0 when nothing was cut.
    pub fn drain(&self, limit: Duration) -> usize {
        let start = Instant::now();
        let node = &self.shared.node;
        node.close(true);
        let patience = limit.saturating_sub(limit / 4);
        while node.unfinished() > 0 && start.elapsed() < patience {
            std::thread::sleep(DRAIN_POLL);
        }
        self.shared.draining.store(true, Ordering::SeqCst);
        let open = || self.shared.open.load(Ordering::SeqCst);
        while open() > 0 && start.elapsed() < limit {
            std::thread::sleep(DRAIN_POLL);
        }
        self.checkpoint();
        open().saturating_add(node.waiting())
    }

    /// Serves the connections of `incoming`, each on a thread of its own, until it ends.
    pub fn run<N, I>(&self, incoming: I)
    where
        N: Connection + Send + 'static,
        I: IntoIterator<Item = io::Result<N>>,
    {
        let max_connections = self.shared.options.max_connections;
        for stream in incoming {
            let mut stream = match stream {
                Ok(stream) => stream,
                Err(e) => {
                    eprintln!("error: accepting a connection failed: {e}");
                    continue;
                }
            };
            let Some(slot) = Slot::take(&self.shared.open, max_connections) else {
                eprintln!("refused a connection: {max_connections} connections already open");
                let body = json!({"error": "too many connections; try again later", "code": "unavailable"});
                http::respond(&mut stream, 503, body.to_string().as_bytes());
                continue;
            };
            // After the slot is taken: [`Server::drain`] sets the flag, then counts the slots.
            if self.shared.draining.load(Ordering::SeqCst) {
                let body = json!({"error": "the server is stopping; it takes no new request", "code": "draining"});
                http::respond(&mut stream, 503, body.to_string().as_bytes());
                continue;
            }
            let shared = Arc::clone(&self.shared);
            let spawned = std::thread::Builder::new()
                .name("connection".into())
                .spawn(move || {
                    shared.handle(stream);
                    drop(slot);
                });
            if let Err(e) = spawned {
                eprintln!("error: cannot start a connection thread: {e}");
            }
        }
    }
}

/// One of the open connections; frees its place when dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(open: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        if open.fetch_add(1, Ordering::SeqCst) >= max {
            open.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(Arc::clone(open)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The transports of the calls in flight: a call takes one and gives it back, so at most
/// `threads` calls run at once whatever the number of connections.
struct Pool<T> {
    free: Mutex<Vec<T>>,
    given_back: Condvar,
}

impl<T> Pool<T> {
    fn new(transports: Vec<T>) -> Self {
        Self {
            free: Mutex::new(transports),
            given_back: Condvar::new(),
        }
    }

    /// The free transports, or `None` once a panic poisoned their lock. Nothing is recovered
    /// from a poisoned lock: the server refuses the call rather than reason about what a
    /// panic left behind.
    fn free(&self) -> Option<MutexGuard<'_, Vec<T>>> {
        match self.free.lock() {
            Ok(guard) => Some(guard),
            Err(_) => {
                eprintln!("error: the transport pool was poisoned by a panic; calls are refused");
                None
            }
        }
    }

    /// A free transport, without waiting.
    fn try_lease(&self) -> Option<Lease<'_, T>> {
        self.lease(Duration::ZERO)
    }

    /// A free transport, waiting at most `wait` for one. The lock is not held while waiting.
    fn lease(&self, wait: Duration) -> Option<Lease<'_, T>> {
        let start = Instant::now();
        let mut free = self.free()?;
        loop {
            if let Some(transport) = free.pop() {
                return Some(Lease {
                    pool: self,
                    transport: Some(transport),
                });
            }
            let left = wait.saturating_sub(start.elapsed());
            if left.is_zero() {
                return None;
            }
            free = self.given_back.wait_timeout(free, left).ok()?.0;
        }
    }
}

/// A transport taken from the pool; given back when dropped, even on a panic.
struct Lease<'a, T> {
    pool: &'a Pool<T>,
    transport: Option<T>,
}

impl<T> Drop for Lease<'_, T> {
    fn drop(&mut self) {
        if let Some(transport) = self.transport.take()
            && let Some(mut free) = self.pool.free()
        {
            free.push(transport);
            self.pool.given_back.notify_one();
        }
    }
}

impl<S: Sink, T: Transport, C: Clock> Shared<S, T, C> {
    fn confirmed(&self) -> u64 {
        self.node.with_sink(|sink| sink.confirmed())
    }

    /// Hands a new checkpoint to the hooks when the log is no longer at `before` (always
    /// without `before`): a refused act appends nothing, so it costs no signature.
    fn write_head_if(&self, before: Option<u64>) {
        let reached = self.confirmed();
        if before.is_some_and(|before| before == reached) {
            return;
        }
        // A panic while a checkpoint was handed over poisons the lock: what the hooks stored
        // is unknown then, and [`Shared::halted`] refuses every act from that point.
        let Ok(mut covered) = self.head_lock.lock() else {
            eprintln!("error: a checkpoint hook panicked; no checkpoint is written any more");
            return;
        };
        // One checkpoint covers every act that ended before it: calls that waited here for the
        // checkpoint of another do not each sign and store their own.
        if before.is_some() && *covered >= reached {
            return;
        }
        let covers = self.confirmed();
        match self.node.checkpoint() {
            Ok(head) => {
                self.hooks.checkpoint(&head);
                *covered = covers;
            }
            Err(e) => eprintln!("warning: cannot sign a checkpoint: {e}"),
        }
    }

    /// `None` when the log takes entries; else the reply. A halted log is reconciled first
    /// when the sink knows what the store ends with.
    fn halted(&self) -> Option<Reply> {
        if self.node.is_state_lost() {
            return Some((
                503,
                json!({"error": "the node's state was lost to a panic; the node takes no act until it restarts from its log", "code": "state_lost", "record": null}),
            ));
        }
        if self.head_lock.is_poisoned() {
            return Some((
                503,
                json!({"error": "a checkpoint hook panicked; the node takes no act until it restarts", "code": "unavailable", "record": null}),
            ));
        }
        if !self.node.is_halted() {
            return None;
        }
        if let Some(stored) = self.node.with_sink(|sink| sink.stored())
            && self.node.reconcile(stored.as_ref()).is_ok()
            && !self.node.is_halted()
        {
            eprintln!("log reconciled after an unconfirmed entry");
            return None;
        }
        Some((
            503,
            json!({"error": "log halted after an unconfirmed entry; the node takes no act until its log is reconciled", "code": "log_halted", "record": null}),
        ))
    }

    fn act<V: DeserializeOwned>(
        &self,
        body: &[u8],
        run: impl FnOnce(&ServerNode<S, C>, &V) -> engine::Result<()>,
    ) -> Reply {
        let value: V = match parse(body) {
            Ok(value) => value,
            Err(reply) => return reply,
        };
        if let Some(reply) = self.halted() {
            return reply;
        }
        let before = self.confirmed();
        let result = run(&self.node, &value);
        self.write_head_if(Some(before));
        match result {
            Ok(()) => (200, json!({ "ok": true })),
            Err(e) => (status_of(&e), error_json(&e)),
        }
    }

    /// Runs a call on a transport of its pool. `gone` tells whether the client left; it is
    /// asked when the call had to wait for a transport, and then the call is not run: nobody
    /// would learn that it ran.
    fn call(&self, body: &[u8], gone: &mut dyn FnMut() -> bool) -> Reply {
        let refused = |(status, reply): Reply| (status, with(reply, "record", Value::Null));
        let call: SignedCall = match parse(body) {
            Ok(call) => call,
            Err(reply) => return refused(reply),
        };
        // Which pool is decided before the call is checked: a call that does not verify gives
        // its transport back at once, whichever it took, and does not wait for one.
        let pool = if is_fill(&call) {
            &self.fills
        } else {
            &self.pool
        };
        let mut lease = pool.try_lease();
        if lease.is_none() {
            // It holds its body while it waits: only a call its owner's caller signed may.
            let _waiting = match self.node.wait(&call, body.len()) {
                Ok(waiting) => waiting,
                Err(e) => return refused((status_of(&e), error_json(&e))),
            };
            lease = pool.lease(self.options.queue_timeout);
            if lease.is_some() && gone() {
                return refused(error_reply(
                    503,
                    "the client left before its call had a transport; the call was not run".into(),
                ));
            }
        }
        let Some(transport) = lease.as_mut().and_then(|l| l.transport.as_mut()) else {
            return refused(error_reply(
                503,
                "every transport is busy; the call was not run, try again later".into(),
            ));
        };
        if let Some(reply) = self.halted() {
            return reply;
        }
        let before = self.confirmed();
        let outcome = self.node.run(&call, transport);
        self.write_head_if(Some(before));
        let record = match &outcome.record {
            None => Value::Null,
            Some(record) => match serde_json::to_value(record) {
                Ok(value) => value,
                Err(e) => {
                    return error_reply(500, format!("cannot encode the new record: {e}"));
                }
            },
        };
        match &outcome.result {
            Ok(output) => (200, json!({ "ok": output_json(output), "record": record })),
            Err(e) => (status_of(e), with(error_json(e), "record", record)),
        }
    }

    /// A streaming call on `conn`: `None` when it streamed (the end frame is written), else
    /// the JSON reply of a call refused before anything was handed back.
    fn stream_call<N: Connection>(
        &self,
        conn: &mut N,
        call: SignedCall,
        request: &str,
    ) -> Option<Reply> {
        if let Some(reply) = self.halted() {
            return Some(reply);
        }
        let Some(mut lease) = self.streams.try_lease() else {
            return Some(error_reply(
                503,
                "too many streaming calls; try again later".into(),
            ));
        };
        let transport = lease.transport.as_mut()?;
        let before = self.confirmed();
        let mut relay = stream::ConnectionRelay::new(conn, &self.draining);
        let outcome = self.node.relay(&call, transport, &mut relay);
        self.write_head_if(Some(before));
        let record = match &outcome.record {
            None => Value::Null,
            Some(record) => serde_json::to_value(record).unwrap_or(Value::Null),
        };
        let (status, end) = match &outcome.result {
            Ok(output) => (200, json!({ "ok": output_json(output), "record": record })),
            Err(e) => {
                let body = with(error_json(e), "status", json!(status_of(e)));
                (status_of(e), with(body, "record", record))
            }
        };
        if !relay.started {
            return Some((status, end));
        }
        let mut end = end;
        if status >= 400 {
            self.stamp(&mut end, status, request);
        }
        let data = serde_json::to_vec(&end).unwrap_or_else(|_| b"{}".to_vec());
        relay.finish(&data);
        None
    }

    fn route(&self, request: &Request, gone: &mut dyn FnMut() -> bool) -> Reply {
        let body = request.body.as_slice();
        let path = request.path.as_str();
        match (request.method.as_str(), path) {
            ("GET", "/identity") => match serde_json::to_value(self.node.identity()) {
                Ok(value) => (200, value),
                Err(e) => error_reply(500, e.to_string()),
            },
            ("GET", "/checkpoint") => match self.node.checkpoint() {
                Ok(head) => match serde_json::to_value(head) {
                    Ok(value) => (200, value),
                    Err(e) => error_reply(500, e.to_string()),
                },
                Err(e) => error_reply(500, e.to_string()),
            },
            // What an owner's device signs takes no transport: a revocation runs at once while
            // slow calls hold every transport.
            ("POST", "/grant") => self.act(body, |n, g: &SealedGrant| n.grant(g)),
            ("POST", "/revoke") => self.act(body, |n, r: &Revocation| n.revoke(r)),
            ("POST", "/pin") => self.act(body, |n, p: &Pin| n.pin(p)),
            ("POST", "/device/add") => self.act(body, |n, e: &Endorsement| n.add_device(e)),
            ("POST", "/device/retire") => self.act(body, |n, r: &Retirement| n.retire_device(r)),
            ("POST", "/answer") => self.act(body, |n, a: &SealedAnswer| n.answer(a)),
            ("POST", "/approve") => self.act(body, |n, a: &Approval| n.approve(a)),
            ("POST", "/limits") => self.act(body, |n, l: &SpendingLimits| n.set_limits(l)),
            ("POST", "/delegate") => self.act(body, |n, d: &DelegationRequest| {
                n.delegate(&d.delegation, &d.record)
            }),
            ("POST", "/delegation/change") => {
                self.act(body, |n, c: &DelegationChange| n.change_delegation(c))
            }
            ("POST", "/call") => self.call(body, gone),
            (
                method,
                "/identity" | "/checkpoint" | "/grant" | "/revoke" | "/pin" | "/device/add"
                | "/device/retire" | "/call" | "/answer" | "/approve" | "/limits" | "/delegate"
                | "/delegation/change" | "/stream",
            ) => error_reply(405, format!("method {method} not allowed here")),
            _ => self
                .hooks
                .route(request, &self.node.identity())
                .unwrap_or_else(|| error_reply(404, format!("no endpoint {path}"))),
        }
    }

    /// Adds to an error reply what a program and on-call need: a stable `code` (one by the
    /// status when the reply has none), the key of the node that answered (compare it with
    /// `GET /identity` to tell that the node changed) and an id of the request, which the
    /// server's log line carries too.
    fn stamp(&self, body: &mut Value, status: u16, request: &str) {
        let Some(object) = body.as_object_mut() else {
            return;
        };
        object
            .entry("code")
            .or_insert_with(|| json!(status_code(status)));
        object.insert("node".into(), json!(self.node.public_key().to_b64()));
        object.insert("request".into(), json!(request));
    }

    fn handle<N: Connection>(&self, mut stream: N) {
        let request_id = request_id();
        let key = self.node.public_key().to_b64();
        let (status, mut body, label) =
            match http::read_request(&mut stream, self.options.max_body, &self.bodies)
                .map(|(request, held)| (at_node(request, &key), held))
            {
                Ok((request, _held)) if names_another(&request.path, &key) => (
                    421,
                    other_node(),
                    format!("{} (another node)", request.method),
                ),
                Ok((request, held)) if request.method == "POST" && request.path == "/stream" => {
                    // The body is needed only to read the call: neither it nor its room in
                    // the budget is held while the call streams.
                    let call = parse::<SignedCall>(&request.body);
                    drop((request, held));
                    let reply = match call {
                        Ok(call) => self.stream_call(&mut stream, call, &request_id),
                        Err(reply) => Some(reply),
                    };
                    match reply {
                        Some((status, body)) => (status, body, "POST /stream".to_string()),
                        None => {
                            eprintln!("POST /stream -> 200 (streamed)");
                            return;
                        }
                    }
                }
                // The body stays counted until its request is answered.
                Ok((request, _held)) => {
                    let (status, body) = self.route(&request, &mut || http::is_gone(&mut stream));
                    (status, body, format!("{} {}", request.method, request.path))
                }
                Err(ReadError::Reply(status, message)) => (
                    status,
                    json!({ "error": message }),
                    "(unread request)".to_string(),
                ),
                Err(ReadError::Gone) => return,
            };
        if status >= 400 {
            self.stamp(&mut body, status, &request_id);
            let code = body.get("code").and_then(Value::as_str).unwrap_or("");
            eprintln!("{label} -> {status} {code} (request {request_id})");
        } else {
            eprintln!("{label} -> {status}");
        }
        let data = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
        http::respond(&mut stream, status, &data);
    }
}

/// Whether the call runs a browser fill, by the policy it carries.
fn is_fill(call: &SignedCall) -> bool {
    let operation = call.record.policy.policy.operation(&call.operation);
    operation.is_ok_and(|o| o.connection() == Some(engine::policy::Connection::Browser))
}

fn status_of(error: &Error) -> u16 {
    match error {
        // Failures before the caller is authenticated share one status, so the status tells
        // a stranger nothing more than "refused" about the grant or record of an owner.
        Error::NoGrant
        | Error::GrantExpired
        | Error::RecordUnpinned
        | Error::RecordStale { .. }
        | Error::PolicySignature => 403,
        Error::LogUnconfirmed | Error::LogHalted | Error::StateLost { .. } | Error::Closing => 503,
        Error::Transport(_) | Error::ServerUntrusted { .. } | Error::AuthRefused { .. } => 502,
        Error::CallInProgress | Error::CallRepeated | Error::OwnerChanged => 409,
        Error::RateLimited
        | Error::ParkedFull
        | Error::RepeatsFull
        | Error::CallsFull
        | Error::StreamsFull { .. } => 429,
        e if e.is_caller_error() => 400,
        _ => 403,
    }
}

/// A reply with this status and an `error` message; the server adds its `code` by the status.
pub fn error_reply(status: u16, message: String) -> Reply {
    (status, json!({ "error": message }))
}

/// An engine error as JSON: its message, its stable code, and for a transport failure what
/// failed and whether the request may have been sent.
pub fn error_json(error: &Error) -> Value {
    let body = json!({ "error": error.to_string(), "code": error.code() });
    match error {
        Error::Transport(fault) => with(
            body,
            "transport",
            json!({ "kind": fault.kind.code(), "sent": fault.sent }),
        ),
        _ => body,
    }
}

/// `body` (an object) with `key` set to `value`.
fn with(mut body: Value, key: &str, value: Value) -> Value {
    if let Some(object) = body.as_object_mut() {
        object.insert(key.into(), value);
    }
    body
}

/// The code of an error reply that names none, by its status.
fn status_code(status: u16) -> &'static str {
    match status {
        400 => "bad_request",
        403 => "refused",
        404 => "not_found",
        405 => "method_not_allowed",
        408 => "request_timeout",
        411 => "length_required",
        413 | 431 => "request_too_large",
        429 => "rate_limited",
        502 => "transport",
        503 => "unavailable",
        _ => "internal",
    }
}

fn parse<V: DeserializeOwned>(body: &[u8]) -> Result<V, Reply> {
    serde_json::from_slice(body).map_err(|e| {
        error_reply(
            400,
            format!("body is not valid JSON for this endpoint: {e}"),
        )
    })
}

/// An [`Output`] as JSON: bytes are base64url.
pub fn output_json(output: &Output) -> Value {
    match output {
        Output::Http(response) => json!({
            "kind": "http",
            "response": serde_json::to_value(response).unwrap_or(Value::Null),
        }),
        Output::Stream(stream) => json!({
            "kind": "stream",
            "reads": stream.reads.iter().map(|r| to_b64(r)).collect::<Vec<_>>(),
            "error": stream.error.as_ref().map(ToString::to_string),
        }),
        Output::Derive(bytes) => json!({
            "kind": "derive",
            "output": to_b64(bytes),
            "utf8": std::str::from_utf8(bytes).ok(),
        }),
        Output::Describe(description) => json!({
            "kind": "describe",
            "description": serde_json::to_value(description).unwrap_or(Value::Null),
        }),
        // `{"kind": "challenge", "id", "challenge", "hint", "expires_ms"}` or
        // `{"kind": "approval_required", "id", "summary"}`: resume with the id.
        Output::Pending(pending) => serde_json::to_value(pending).unwrap_or(Value::Null),
        // One result per command or message of a protocol call; data is the server's output
        // (base64url, with `utf8` when it is text), after the reflection search.
        Output::Session(session) => json!({
            "kind": "session",
            "results": session.results.iter().map(|r| json!({
                "name": r.name,
                "status": r.status,
                "data": to_b64(&r.data),
                "utf8": std::str::from_utf8(&r.data).ok(),
                "stderr": to_b64(&r.stderr),
            })).collect::<Vec<_>>(),
            "error": session.error.as_ref().map(ToString::to_string),
        }),
        // How a streaming call ended: its reason, status, trailers and counts.
        Output::Closed(closed) => json!({
            "kind": "closed",
            "closed": serde_json::to_value(closed).unwrap_or(Value::Null),
        }),
        // How a browser fill ended: its outcome and the page's final origin.
        Output::Fill(filled) => json!({
            "kind": "fill",
            "fill": serde_json::to_value(filled).unwrap_or(Value::Null),
        }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    fn request(query: &str) -> Request {
        Request {
            method: "GET".into(),
            path: "/attestation".into(),
            query: query.into(),
            body: Vec::new(),
        }
    }

    #[test]
    fn query_parameters() {
        let r = request("nonce=abc&x=1&flag");
        assert_eq!(r.query_param("nonce"), Some("abc"));
        assert_eq!(r.query_param("x"), Some("1"));
        assert_eq!(r.query_param("flag"), Some(""));
        assert_eq!(r.query_param("none"), None);
        assert_eq!(request("").query_param("nonce"), None);
    }

    #[test]
    fn slots_are_capped_and_freed() {
        let open = Arc::new(AtomicUsize::new(0));
        let first = Slot::take(&open, 1);
        assert!(first.is_some());
        assert!(Slot::take(&open, 1).is_none());
        drop(first);
        assert!(Slot::take(&open, 1).is_some());
    }

    #[test]
    fn a_repeated_call_is_told_apart_by_its_status_and_code() {
        for (error, status, code) in [
            (Error::CallInProgress, 409, "call_in_progress"),
            (Error::CallRepeated, 409, "call_repeated"),
            (Error::IdempotencyMismatch, 400, "idempotency_mismatch"),
            (Error::RepeatsFull, 429, "repeats_full"),
        ] {
            assert_eq!(status_of(&error), status);
            assert_eq!(error_json(&error).get("code"), Some(&json!(code)));
        }
    }

    use std::panic::{AssertUnwindSafe, catch_unwind};

    use engine::keys::NodeKey;
    use engine::log::MemorySink;
    use engine::policy::Destination;

    /// A sink in memory that knows what it holds.
    #[derive(Default)]
    struct TestSink(MemorySink);

    impl LogSink for TestSink {
        fn append(&mut self, entry: &SignedEntry) -> engine::Result<()> {
            self.0.append(entry)
        }

        fn put_key(&mut self, key: &engine::log::KeyRecord) -> engine::Result<()> {
            self.0.put_key(key)
        }
    }

    impl Sink for TestSink {
        fn confirmed(&self) -> u64 {
            self.0.entries().len() as u64
        }

        fn stored(&mut self) -> Option<Option<SignedEntry>> {
            Some(self.0.entries().last().cloned())
        }
    }

    /// A transport that sends nothing.
    struct NoTransport;

    impl Transport for NoTransport {
        fn send(
            &mut self,
            _: &Destination,
            _: Option<&engine::egress::ClientIdentity>,
            _: &[u8],
            _: usize,
        ) -> engine::Result<Vec<u8>> {
            Err(Error::transport(
                engine::error::TransportKind::Unsupported,
                true,
            ))
        }
    }

    /// Hooks whose checkpoint panics.
    struct PanickingHooks;

    impl Hooks for PanickingHooks {
        fn checkpoint(&self, _: &SignedHead) {
            panic!("a checkpoint hook failed");
        }
    }

    fn https() -> Value {
        json!({"name": "act", "steps": [
            {"do": "open", "connection": "https",
             "destinations": [{"host": "api.example.com", "port": 443}]},
            {"do": "send", "request": {"from": "fixed", "method": "GET", "path": "/"},
             "inject": [{"target": {"kind": "header", "name": "Authorization"},
                         "template": "Bearer {{token}}"}]},
            {"do": "return"}
        ]})
    }

    fn fill() -> Value {
        json!({"name": "act", "steps": [
            {"do": "open", "connection": "browser",
             "destinations": [{"host": "cdp.example.com", "port": 443}]},
            {"do": "send", "request": {"from": "fixed", "method": "GET", "path": "/b1"},
             "inject": [{"target": {"kind": "header", "name": "Authorization"},
                         "template": "Bearer {{token}}"}]},
            {"do": "send", "fill": {
                "origin": "https://site.example.com",
                "fields": [{"selector": "#pw", "template": "{{token}}"}],
                "submit": {"selector": "form"}, "wait_ms": 300}},
            {"do": "return"}
        ]})
    }

    /// A call of an owner who granted nothing: the node refuses it (403).
    fn signed_call(server: &Server<TestSink, NoTransport>, operation: Value) -> Vec<u8> {
        call_of(server, operation, None)
    }

    /// A call of the owner `granted`, who granted, or of one who did not.
    fn call_of(
        server: &Server<TestSink, NoTransport>,
        operation: Value,
        granted: Option<&str>,
    ) -> Vec<u8> {
        use engine::policy::{Caller, FieldSpec, Policy};
        let caller = engine::keys::CallerKey::generate();
        let policy = Policy::new()
            .with_field(FieldSpec::secret("token"))
            .with_operation(serde_json::from_value(operation).unwrap())
            .with_caller(Caller::new("app", caller.public(), ["act"]));
        let device = engine::keys::DeviceKey::generate();
        let signed = device.sign_policy(policy).unwrap();
        let mut values = engine::fields::Fields::new();
        values
            .insert("token", b"a token of the test".to_vec())
            .unwrap();
        let user = engine::keys::UserKey::generate();
        let record = engine::record::Record::seal(
            &user,
            "item",
            granted.unwrap_or("alice"),
            signed,
            &values,
        )
        .unwrap();
        if let Some(owner) = granted {
            // Issued after the node started.
            std::thread::sleep(Duration::from_millis(2));
            let terms = engine::grant::GrantTerms::new(owner, Duration::from_secs(3600));
            let grant = device.grant(&user, &server.node().identity(), terms.pin(&record));
            server.node().grant(&grant.unwrap()).unwrap();
        }
        let node = server.node().public_key();
        let body = engine::call::Body::http_fixed();
        let call = caller.sign_call("app", &node, record, "act", body).unwrap();
        serde_json::to_vec(&call).unwrap()
    }

    fn server(hooks: impl Hooks + 'static) -> Server<TestSink, NoTransport> {
        let node = Node::new(NodeKey::generate(), TestSink::default(), SystemClock);
        Server::new(node, || NoTransport, Options::default(), hooks)
    }

    fn get(path: &str) -> Request {
        Request {
            method: "GET".into(),
            path: path.into(),
            query: String::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn a_poisoned_pool_lends_no_transport() {
        let pool = Pool::new(vec![1u8, 2]);
        let poisoned = catch_unwind(AssertUnwindSafe(|| {
            let _guard = pool.free.lock().unwrap();
            panic!("a panic while the pool is locked");
        }));
        assert!(poisoned.is_err());
        assert!(pool.try_lease().is_none());
        assert!(pool.lease(Duration::from_secs(1)).is_none());
    }

    /// Hooks that take 20 ms to keep a checkpoint, as a host over a link does.
    #[derive(Clone, Default)]
    struct SlowHooks(Arc<Mutex<Vec<u64>>>);

    impl Hooks for SlowHooks {
        fn checkpoint(&self, head: &SignedHead) {
            std::thread::sleep(Duration::from_millis(20));
            self.0.lock().unwrap().push(head.len);
        }
    }

    #[test]
    fn acts_side_by_side_share_a_checkpoint() {
        const ACTS: usize = 32;
        let hooks = SlowHooks::default();
        let server = server(hooks.clone());
        let identity = server.node().identity();
        let requests: Vec<Request> = (0..ACTS)
            .map(|i| {
                let terms = engine::grant::GrantTerms::new(
                    &format!("owner-{i}"),
                    Duration::from_secs(3600),
                );
                let sealed = engine::keys::DeviceKey::generate()
                    .grant(&engine::keys::UserKey::generate(), &identity, terms)
                    .unwrap();
                Request {
                    method: "POST".into(),
                    path: "/grant".into(),
                    query: String::new(),
                    body: serde_json::to_vec(&sealed).unwrap(),
                }
            })
            .collect();
        let start = Instant::now();
        std::thread::scope(|scope| {
            for request in &requests {
                let shared = &server.shared;
                scope.spawn(move || {
                    let reply = shared.route(request, &mut || false);
                    assert_eq!(reply.0, 200, "{}", reply.1);
                });
            }
        });
        let kept = hooks.0.lock().unwrap().clone();
        println!(
            "{ACTS} grants: {} checkpoints in {:?}",
            kept.len(),
            start.elapsed()
        );
        assert!(kept.len() < ACTS / 2, "{} checkpoints", kept.len());
        assert!(kept.is_sorted());
        // The last one covers every act.
        assert_eq!(kept.last(), Some(&(ACTS as u64)));
    }

    #[test]
    fn a_panicked_checkpoint_hook_halts_the_server() {
        let server = server(PanickingHooks);
        assert!(server.shared.halted().is_none());
        assert!(catch_unwind(AssertUnwindSafe(|| server.checkpoint())).is_err());
        let (status, _) = server.shared.halted().unwrap();
        assert_eq!(status, 503);
        // No checkpoint is handed over again (this call would panic).
        server.checkpoint();
        assert_eq!(server.shared.halted().unwrap().0, 503);
    }

    #[test]
    fn a_node_state_poisoned_by_a_panic_halts_the_server() {
        let server = server(NoHooks);
        assert!(server.shared.halted().is_none());
        assert_eq!(
            server.shared.route(&get("/checkpoint"), &mut || false).0,
            200
        );
        let poisoned = catch_unwind(AssertUnwindSafe(|| {
            server
                .node()
                .with_sink(|_| panic!("a panic while the state is locked"))
        }));
        assert!(poisoned.is_err());
        assert!(server.node().is_state_lost());
        let (status, body) = server.shared.halted().unwrap();
        assert_eq!(status, 503);
        assert!(body.to_string().contains("lost to a panic"));
        // No checkpoint of the lost state is signed either.
        assert_ne!(
            server.shared.route(&get("/checkpoint"), &mut || false).0,
            200
        );
    }

    /// A slow `/call` holds every transport; what an owner sends to stop or steer the node
    /// must not wait for it.
    #[test]
    fn owner_acts_do_not_wait_for_the_transports_of_calls() {
        let server = server(NoHooks);
        let shared = &server.shared;
        let held: Vec<_> = (0..DEFAULT_THREADS)
            .map(|_| shared.pool.try_lease().unwrap())
            .collect();
        assert!(shared.pool.try_lease().is_none());
        for path in [
            "/grant",
            "/revoke",
            "/pin",
            "/device/add",
            "/device/retire",
            "/answer",
            "/approve",
            "/limits",
            "/delegate",
            "/delegation/change",
        ] {
            let (done, answer) = std::sync::mpsc::channel();
            let shared = Arc::clone(shared);
            std::thread::spawn(move || {
                let request = Request {
                    method: "POST".into(),
                    path: path.into(),
                    query: String::new(),
                    body: b"{}".to_vec(),
                };
                let _ = done.send(shared.route(&request, &mut || false).0);
            });
            // `{}` is none of these acts: 400 shows the act was reached.
            let status = answer.recv_timeout(std::time::Duration::from_secs(2));
            assert_eq!(status, Ok(400), "{path} waited for a transport");
        }
        drop(held);
    }

    #[test]
    fn a_call_waits_for_a_transport_only_until_the_queue_timeout() {
        let node = Node::new(NodeKey::generate(), TestSink::default(), SystemClock);
        let options = Options {
            threads: 1,
            queue_timeout: Duration::from_millis(50),
            ..Options::default()
        };
        let server = Server::new(node, || NoTransport, options, NoHooks);
        let call = Request {
            method: "POST".into(),
            path: "/call".into(),
            query: String::new(),
            body: call_of(&server, https(), Some("alice")),
        };
        let held = server.shared.pool.try_lease().unwrap();
        let (status, body) = server.shared.route(&call, &mut || false);
        assert_eq!(status, 503);
        assert!(body.to_string().contains("was not run"));
        assert_eq!(body.get("record"), Some(&Value::Null));
        // With the transport back it runs: waiting spent nothing of it.
        drop(held);
        let (_, body) = server.shared.route(&call, &mut || false);
        assert_eq!(body.get("code"), Some(&json!("transport")), "{body}");
    }

    #[test]
    fn a_call_nobody_signed_for_does_not_wait() {
        let options = Options {
            threads: 1,
            queue_timeout: Duration::from_secs(60),
            ..Options::default()
        };
        let node = Node::new(NodeKey::generate(), TestSink::default(), SystemClock);
        let server = Server::new(node, || NoTransport, options, NoHooks);
        let _held = server.shared.pool.try_lease().unwrap();
        let start = Instant::now();
        let stranger = signed_call(&server, https());
        assert_eq!(server.shared.call(&stranger, &mut || false).0, 403);
        assert!(start.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn a_call_whose_client_left_while_it_waited_is_not_run() {
        let node = Node::new(NodeKey::generate(), TestSink::default(), SystemClock);
        let options = Options {
            threads: 1,
            ..Options::default()
        };
        let server = Server::new(node, || NoTransport, options, NoHooks);
        let body = signed_call(&server, https());
        // At once there is a transport: nobody asks.
        let mut never = || panic!("asked without waiting");
        assert_eq!(server.shared.call(&body, &mut never).0, 403);
        let body = call_of(&server, https(), Some("alice"));
        for (left, code) in [(true, None), (false, Some("transport"))] {
            let held = server.shared.pool.try_lease().unwrap();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    std::thread::sleep(Duration::from_millis(50));
                    drop(held);
                });
                let reply = server.shared.call(&body, &mut || left);
                assert_eq!(
                    reply.1.get("code").and_then(Value::as_str),
                    code,
                    "{}",
                    reply.1
                );
                assert_eq!(reply.1.to_string().contains("was not run"), left);
            });
        }
        // It gave its transport back.
        assert!(server.shared.pool.try_lease().is_some());
    }

    #[test]
    fn a_browser_fill_and_a_call_do_not_wait_for_each_other() {
        let server = server(NoHooks);
        let (call, fill) = (signed_call(&server, https()), signed_call(&server, fill()));
        let shared = &server.shared;
        let run = |body: &[u8]| {
            let start = Instant::now();
            let status = shared.call(body, &mut || true).0;
            assert!(start.elapsed() < DEFAULT_QUEUE_TIMEOUT);
            status
        };
        let calls: Vec<_> = (0..DEFAULT_THREADS)
            .map(|_| shared.pool.try_lease().unwrap())
            .collect();
        assert_eq!(
            run(&fill),
            403,
            "reached the node, which knows no such owner"
        );
        drop(calls);
        let _fills: Vec<_> = (0..DEFAULT_FILLS)
            .map(|_| shared.fills.try_lease().unwrap())
            .collect();
        assert_eq!(run(&call), 403);
    }

    #[test]
    fn an_address_that_names_a_node_reaches_that_node_only() {
        let server = server(NoHooks);
        let key = server.node().public_key().to_b64();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = Arc::new(server);
        {
            let server = Arc::clone(&server);
            std::thread::spawn(move || server.run(listener.incoming()));
        }
        let ask = |method: &str, path: &str| {
            use std::io::{Read, Write};
            let mut client = std::net::TcpStream::connect(address).unwrap();
            write!(
                client,
                "{method} {path} HTTP/1.1\r\nContent-Length: 2\r\n\r\n{{}}"
            )
            .unwrap();
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            reply
        };
        let mine = ask("GET", &format!("/node/{key}/identity"));
        assert!(mine.starts_with("HTTP/1.1 200"), "{mine}");
        assert!(mine.contains(&key), "{mine}");
        // The act is reached under the address too: its body is refused, not its path.
        for act in ["call", "stream", "revoke"] {
            let reply = ask("POST", &format!("/node/{key}/{act}"));
            assert!(reply.starts_with("HTTP/1.1 400"), "{act}: {reply}");
        }
        let other = NodeKey::generate().public().to_b64();
        for path in [
            format!("/node/{other}/identity"),
            format!("/node/{other}/stream"),
            "/node//identity".to_string(),
            format!("/node/{other}/node/{key}/identity"),
        ] {
            let reply = ask("POST", &path);
            assert!(reply.starts_with("HTTP/1.1 421"), "{path}: {reply}");
            assert!(reply.contains("\"other_node\""), "{path}: {reply}");
            // It says which node answered, so a proxy that is out of date can be found.
            assert!(reply.contains(&key), "{path}: {reply}");
        }
        assert!(ask("GET", &format!("/node/{key}")).starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn a_draining_server_answers_what_runs_and_takes_nothing_new() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let heads = SlowHooks::default();
        let server = Arc::new(server(heads.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        {
            let server = Arc::clone(&server);
            std::thread::spawn(move || server.run(listener.incoming()));
        }
        let ask = |wire: &[u8]| {
            let mut client = TcpStream::connect(address).unwrap();
            client.write_all(wire).unwrap();
            client
        };
        let answer = |mut client: TcpStream| {
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            reply
        };
        // A request on its way when the server is told to stop.
        let mut running = ask(b"POST /revoke HTTP/1.1\r\nContent-Length: 2\r\n\r\n{");
        while server.shared.open.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        // It is not done: a short limit passes and says so.
        assert_eq!(server.drain(Duration::from_millis(50)), 1);
        let late = answer(ask(b"GET /identity HTTP/1.1\r\n\r\n"));
        assert!(late.starts_with("HTTP/1.1 503"), "{late}");
        assert!(late.contains("\"draining\""), "{late}");
        std::thread::scope(|scope| {
            let drained = scope.spawn(|| server.drain(Duration::from_secs(8)));
            running.write_all(b"}").unwrap();
            assert!(answer(running).starts_with("HTTP/1.1 400"));
            assert_eq!(drained.join().unwrap(), 0);
        });
        assert_eq!(heads.0.lock().unwrap().len(), 2, "a checkpoint per drain");
    }

    #[test]
    fn a_draining_server_waits_for_an_approval_and_starts_no_call() {
        let server = server(NoHooks);
        let mut asks = https();
        asks.as_object_mut()
            .unwrap()
            .insert("approval".into(), json!(true));
        let waits = call_of(&server, asks, Some("alice"));
        let late = call_of(&server, https(), Some("bob"));
        let (status, body) = server.shared.call(&waits, &mut || false);
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            body.pointer("/ok/kind"),
            Some(&json!("approval_required")),
            "{body}"
        );
        let (limit, start) = (Duration::from_secs(4), Instant::now());
        std::thread::scope(|scope| {
            let drained = scope.spawn(|| (server.drain(limit), start.elapsed()));
            std::thread::sleep(limit / 4);
            let (status, body) = server.shared.call(&late, &mut || false);
            assert_eq!(
                (status, body.get("code")),
                (503, Some(&json!("draining"))),
                "{body}"
            );
            // What an owner signs, and calls that go on, are still taken.
            assert!(!server.shared.draining.load(Ordering::SeqCst));
            let (left, took) = drained.join().unwrap();
            // Nobody approved: it says so, and kept the last quarter for what runs.
            assert_eq!(left, 1);
            assert!(took >= limit * 3 / 4 && took < limit, "{took:?}");
        });
    }

    #[test]
    fn an_owner_gets_half_and_at_least_one() {
        for (threads, streams, calls, connections) in [(4, 16, 2, 8), (1, 0, 1, 1), (3, 5, 1, 2)] {
            let shares = Shares {
                calls,
                connections,
                waiting: 50,
                entries: DEFAULT_OWNER_ENTRIES,
            };
            assert_eq!(half(threads, streams, 100), shares);
        }
    }

    #[test]
    fn a_waiting_lease_gets_the_transport_given_back_and_does_not_block_others() {
        let pool = Arc::new(Pool::new(vec![7u8]));
        let held = pool.try_lease().unwrap();
        let waiting = {
            let pool = Arc::clone(&pool);
            std::thread::spawn(move || {
                pool.lease(Duration::from_secs(30))
                    .and_then(|mut lease| lease.transport.take())
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        // A second taker is answered at once while the first still waits.
        let start = Instant::now();
        assert!(pool.try_lease().is_none());
        assert!(start.elapsed() < Duration::from_secs(5));
        drop(held);
        assert_eq!(waiting.join().unwrap(), Some(7));
    }
}
