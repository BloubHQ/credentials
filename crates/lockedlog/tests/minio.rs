//! A node whose log goes to an S3 server that runs: MinIO, on this machine. The requests, their
//! signatures, TLS and the check of the certificate are those of a node in service; only the
//! address the name of S3 resolves to, and the certificate authority, are of the test.
//!
//! It is not Amazon S3: what MinIO answers is what MinIO makes of the protocol. Run it with
//!
//! ```sh
//! MINIO=/path/to/minio cargo test -p lockedlog --test minio -- --ignored
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use engine::call::Body;
use engine::egress::{ClientIdentity, Transport};
use engine::fields::Fields;
use engine::grant::{GrantTerms, LogBucket};
use engine::keys::{CallerKey, DeviceKey, NodeKey, UserKey};
use engine::log::{ChainVerifier, KeyRecord, LogSink, SignedEntry};
use engine::node::{Node, SystemClock, now_ms};
use engine::policy::{Caller, Destination, FieldSpec, Input, Operation, Policy, RawInput};
use engine::record::Record;
use lockedlog::{
    Bucket, Credentials, Error, Follower, Lock, LockedSink, ObjectHistory, ObjectStore,
    RETENTION_DAYS, Stops, Version, aws, resume, s3,
};
use server::Sink;
use sha2::{Digest, Sha256};
use transport::TlsTransport;

const USER: &str = "operator";
const PASSWORD: &str = "a-password-of-the-test";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

fn bucket() -> LogBucket {
    "ap-northeast-2/123456789012/credentials-log"
        .parse()
        .unwrap()
}

fn credentials() -> Credentials {
    Credentials {
        access_key_id: USER.into(),
        secret_access_key: PASSWORD.into(),
        session_token: String::new(),
        expires_ms: None,
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = STANDARD.encode(der);
    format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n")
}

/// A MinIO with an empty bucket that locks objects. It ends with the test.
struct Minio {
    dir: PathBuf,
    address: SocketAddr,
    roots: rustls::RootCertStore,
    process: Mutex<Child>,
}

impl Drop for Minio {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Minio {
    fn start(name: &str) -> Arc<Self> {
        let dir = std::env::temp_dir().join(format!("lockedlog-{name}-{}", std::process::id()));
        let certs = dir.join("certs");
        std::fs::create_dir_all(&certs).unwrap();
        // The certificate is for the name of S3 the node asks for, and no other.
        let made = rcgen::generate_simple_self_signed([s3::host(&bucket())]).unwrap();
        std::fs::write(
            certs.join("public.crt"),
            pem("CERTIFICATE", made.cert.der()),
        )
        .unwrap();
        std::fs::write(
            certs.join("private.key"),
            pem("PRIVATE KEY", &made.signing_key.serialize_der()),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(made.cert.der().clone()).unwrap();
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let minio = Arc::new(Self {
            process: Mutex::new(Self::spawn(&dir, address)),
            dir,
            address,
            roots,
        });
        minio.wait();
        let (status, answer) = minio.ask(
            "PUT",
            "",
            "",
            &[("x-amz-bucket-object-lock-enabled", "true".into())],
            b"",
        );
        assert_eq!(status, 200, "{answer}");
        minio
    }

    fn spawn(dir: &std::path::Path, address: SocketAddr) -> Child {
        let program = std::env::var_os("MINIO").expect("MINIO names the program");
        Command::new(program)
            .arg("server")
            .arg(dir.join("data"))
            .arg("--certs-dir")
            .arg(dir.join("certs"))
            .args(["--address", &address.to_string()])
            .args(["--console-address", "127.0.0.1:0", "--quiet"])
            .env("MINIO_ROOT_USER", USER)
            .env("MINIO_ROOT_PASSWORD", PASSWORD)
            .env("MINIO_REGION", bucket().region)
            .env("MINIO_BROWSER", "off")
            .env("MINIO_UPDATE", "off")
            // The node asks for encryption at rest, which needs a key here.
            .env(
                "MINIO_KMS_SECRET_KEY",
                "test:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn wait(&self) {
        let (start, mut last) = (Instant::now(), String::from("no connection"));
        loop {
            if TcpStream::connect(self.address).is_ok() {
                let store = self.store();
                match store.versions("none/", "none/") {
                    // The bucket may not be there yet.
                    Ok(_) | Err(Error::Refused { status: 404, .. }) => return,
                    Err(e) => last = e.to_string(),
                }
            }
            let waited = start.elapsed();
            assert!(waited < Duration::from_secs(20), "MinIO is not up: {last}");
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop(&self) {
        let mut process = self.process.lock().unwrap();
        let _ = process.kill();
        let _ = process.wait();
    }

    fn start_again(&self) {
        *self.process.lock().unwrap() = Self::spawn(&self.dir, self.address);
        self.wait();
    }

    fn transport(&self) -> TlsTransport {
        let address = self.address;
        TlsTransport::with_roots(self.roots.clone()).resolver(move |_, _| Ok(vec![address]))
    }

    fn store_with(&self, credentials: Credentials) -> Arc<Bucket<TlsTransport>> {
        let (address, roots) = (self.address, self.roots.clone());
        let transport =
            move || TlsTransport::with_roots(roots.clone()).resolver(move |_, _| Ok(vec![address]));
        let source = move || Ok(credentials.clone());
        Arc::new(Bucket::new(bucket(), transport, || Some(now_ms()), source).unwrap())
    }

    fn store(&self) -> Arc<Bucket<TlsTransport>> {
        self.store_with(credentials())
    }

    /// What the operator does with the rights of the whole server: the status and the answer.
    fn ask(
        &self,
        method: &str,
        key: &str,
        query: &str,
        more: &[(&'static str, String)],
        body: &[u8],
    ) -> (u16, String) {
        let (host, date) = (s3::host(&bucket()), aws::amz_date(now_ms()));
        let path = match key {
            "" => format!("/{}", bucket().bucket),
            key => format!("/{}/{key}", bucket().bucket),
        };
        let digest = aws::hex(&Sha256::digest(body));
        let mut headers = vec![
            ("host", host.clone()),
            ("x-amz-content-sha256", digest.clone()),
            ("x-amz-date", date.clone()),
        ];
        headers.extend(more.iter().cloned());
        headers.sort();
        let signed = aws::authorization(
            &credentials(),
            &bucket().region,
            (method, &path, query),
            &headers,
            &digest,
            &date,
        )
        .unwrap();
        let mut wire = format!("{method} {path}?{query} HTTP/1.1\r\n");
        for (name, value) in &headers {
            wire += &format!("{name}: {value}\r\n");
        }
        wire += &format!(
            "authorization: {signed}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        let mut wire = wire.into_bytes();
        wire.extend_from_slice(body);
        let answer = self
            .transport()
            .send(&Destination::https(&host), None, &wire, 1 << 20)
            .unwrap();
        let answer = String::from_utf8_lossy(&answer).into_owned();
        let status = answer[9..12].parse().unwrap();
        (status, answer)
    }
}

/// The copy on the host.
#[derive(Clone, Default)]
struct Copy(Arc<Mutex<Vec<SignedEntry>>>, Arc<Mutex<Vec<KeyRecord>>>);

impl LogSink for Copy {
    fn append(&mut self, entry: &SignedEntry) -> engine::Result<()> {
        self.0.lock().unwrap().push(entry.clone());
        Ok(())
    }

    fn put_key(&mut self, key: &KeyRecord) -> engine::Result<()> {
        self.1.lock().unwrap().push(key.clone());
        Ok(())
    }
}

impl Sink for Copy {
    fn confirmed(&self) -> u64 {
        self.0.lock().unwrap().len() as u64
    }

    fn stored(&mut self) -> Option<Option<SignedEntry>> {
        Some(self.0.lock().unwrap().last().cloned())
    }
}

struct NoNetwork;

impl Transport for NoNetwork {
    fn send(
        &mut self,
        _: &Destination,
        _: Option<&ClientIdentity>,
        _: &[u8],
        _: usize,
    ) -> engine::Result<Vec<u8>> {
        panic!("a derivation sends nothing")
    }
}

type Any = Node<Box<dyn Sink>, SystemClock>;

fn node(minio: &Minio, key: NodeKey, copy: Copy) -> Any {
    let sink = LockedSink::start(minio.store(), key.public(), copy).unwrap();
    Node::new(key, Box::new(sink) as _, SystemClock)
        .with_log_bucket(bucket().id())
        .with_stops(Arc::new(Stops::new(minio.store()).unwrap()))
}

struct Owner {
    device: DeviceKey,
    user: UserKey,
    app: CallerKey,
    record: Record,
}

fn owner(name: &str) -> Owner {
    let (device, user, app) = (
        DeviceKey::generate(),
        UserKey::generate(),
        CallerKey::generate(),
    );
    let input = Input::Raw(RawInput {
        max_len: Some(256),
        pattern: None,
    });
    let policy = Policy::new()
        .with_field(FieldSpec::secret("key"))
        .with_operation(
            Operation::derive("mac", "{{ hex(hmac_sha256(key, $input)) }}").input(input),
        )
        .with_caller(Caller::new("app", app.public(), ["mac"]));
    let mut values = Fields::new();
    values.insert("key", vec![7; 32]).unwrap();
    let policy = device.sign_policy(policy).unwrap();
    let record = Record::seal(&user, "mac", name, policy, &values).unwrap();
    Owner {
        device,
        user,
        app,
        record,
    }
}

impl Owner {
    fn grant(&self, node: &Any) {
        // Issued after the node started and after the last act of the owner.
        thread::sleep(Duration::from_millis(5));
        let terms =
            GrantTerms::new(&self.record.owner, Duration::from_secs(3600)).pin(&self.record);
        let grant = self.device.grant(&self.user, &node.identity(), terms);
        node.grant(&grant.unwrap()).unwrap();
    }

    fn revoke(&self, node: &Any) {
        thread::sleep(Duration::from_millis(5));
        let revocation = self
            .device
            .revoke(&self.record.owner, &node.public_key(), now_ms());
        node.revoke(&revocation.unwrap()).unwrap();
    }

    fn act(&self, node: &Any) -> engine::Result<()> {
        let call = self.app.sign_call(
            "app",
            &node.public_key(),
            self.record.clone(),
            "mac",
            Body::derive(b"hi"),
        )?;
        node.run(&call, &mut NoNetwork).result.map(|_| ())
    }
}

fn entries(store: &impl ObjectHistory) -> Vec<SignedEntry> {
    let mut versions = store.versions("nodes/", "nodes/").unwrap();
    versions.retain(|v| v.key.contains("/entries/"));
    versions.sort_by(|a, b| a.key.cmp(&b.key));
    let mut found = Vec::new();
    for version in &versions {
        for line in store.get(version).unwrap().split(|b| *b == b'\n') {
            if !line.is_empty() {
                found.push(serde_json::from_slice(line).unwrap());
            }
        }
    }
    found
}

#[test]
#[ignore = "needs MINIO"]
fn nobody_deletes_an_entry_or_shortens_its_lock() {
    let minio = Minio::start("locked");
    let node = node(&minio, NodeKey::generate(), Copy::default());
    let alice = owner("alice");
    alice.grant(&node);
    alice.act(&node).unwrap();
    let head = node.checkpoint().unwrap();
    let store = minio.store();
    let mut locked = store.versions("nodes/", "nodes/").unwrap();
    locked.retain(|v| !v.key.contains("/owners/"));
    assert!(locked.len() >= 3, "{locked:?}");
    for version in &locked {
        let id = aws::query(&[("versionId", &version.id)]);
        let bypass = [("x-amz-bypass-governance-retention", "true".to_string())];
        let (status, answer) = minio.ask("DELETE", &version.key, &id, &bypass, b"");
        assert_ne!(status / 100, 2, "deleted: {answer}");

        // It is kept for as long as the node asked.
        let query = aws::query(&[("retention", ""), ("versionId", &version.id)]);
        let (status, answer) = minio.ask("GET", &version.key, &query, &[], b"");
        assert_eq!(status, 200, "{answer}");
        assert!(answer.contains("<Mode>COMPLIANCE</Mode>"), "{answer}");
        let (_, until) = answer.split_once("<RetainUntilDate>").unwrap();
        let until = aws::parse_iso_date(&format!("{}Z", &until[..19])).unwrap();
        let days = (until - now_ms()).div_ceil(DAY_MS);
        assert_eq!(days, RETENTION_DAYS);

        let tomorrow = aws::iso_date(now_ms() + DAY_MS);
        let shorter = format!(
            "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>{tomorrow}</RetainUntilDate></Retention>"
        );
        let (status, answer) = minio.ask("PUT", &version.key, &query, &bypass, shorter.as_bytes());
        assert_ne!(status / 100, 2, "shortened: {answer}");
        // A delete marker hides it, no more.
        let (status, answer) = minio.ask("DELETE", &version.key, "", &[], b"");
        assert_eq!(status / 100, 2, "{answer}");
    }
    let mut chain = ChainVerifier::new(node.public_key());
    for entry in &entries(store.as_ref()) {
        chain.push(entry).unwrap();
    }
    chain.matches(&head).unwrap();
}

#[test]
#[ignore = "needs MINIO"]
fn of_many_writers_of_a_new_object_one_wins() {
    let minio = Minio::start("create");
    let created: Vec<bool> = thread::scope(|scope| {
        let writers: Vec<_> = (0..8)
            .map(|n| {
                let store = minio.store();
                scope.spawn(move || store.create("nodes/x/one.json", &[b'0' + n]).unwrap())
            })
            .collect();
        writers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    assert_eq!(created.iter().filter(|c| **c).count(), 1, "{created:?}");
    let store = minio.store();
    assert!(!store.create("nodes/x/one.json", b"later").unwrap());
    assert_eq!(store.versions("nodes/x/", "nodes/x/").unwrap().len(), 1);
}

#[test]
#[ignore = "needs MINIO"]
fn a_long_listing_is_read_whole_and_from_where_it_is_asked() {
    let minio = Minio::start("listing");
    let store = minio.store();
    // More than the 1000 of a page, some with two versions.
    let key = |n: usize| format!("nodes/x/entries/{n:020}.jsonl");
    let next = std::sync::atomic::AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                loop {
                    let n = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if n >= 1100 {
                        break;
                    }
                    for _ in 0..1 + usize::from((990..1010).contains(&n)) {
                        store
                            .put(&key(n), n.to_string().as_bytes(), Lock::Compliance)
                            .unwrap();
                    }
                }
            });
        }
    });
    let mut all = store.versions("nodes/x/", "nodes/x/").unwrap();
    assert_eq!(all.len(), 1120);
    all.sort_by(|a, b| (&a.key, &a.id).cmp(&(&b.key, &b.id)));
    all.dedup();
    assert_eq!(all.len(), 1120, "a version came twice");
    let last: &Version = all.last().unwrap();
    assert_eq!(store.get(last).unwrap(), b"1099");
    let marker = format!("nodes/x/entries/{:020}", 1090);
    assert_eq!(store.versions("nodes/x/", &marker).unwrap().len(), 10);
}

#[test]
#[ignore = "needs MINIO"]
fn without_its_bucket_a_node_does_nothing_and_goes_on_with_it() {
    let minio = Minio::start("down");
    let refused = |credentials: Credentials| {
        let sink = LockedSink::start(
            minio.store_with(credentials),
            NodeKey::generate().public(),
            Copy::default(),
        );
        assert!(sink.is_err(), "started with credentials MinIO refuses");
    };
    let mut wrong = credentials();
    wrong.secret_access_key = "another-password".into();
    refused(wrong);
    let mut key = [3; 32];
    let copy = Copy::default();
    let first = node(&minio, NodeKey::from_bytes(&mut key.clone()), copy.clone());
    let (alice, bob) = (owner("alice"), owner("bob"));
    alice.grant(&first);
    bob.grant(&first);
    alice.act(&first).unwrap();
    first.checkpoint().unwrap();
    let before = copy.0.lock().unwrap().clone();
    minio.stop();
    let start = Instant::now();
    assert!(alice.act(&first).is_err(), "acted without its log");
    println!("refused after {:?}", start.elapsed());
    drop(first);
    minio.start_again();

    // Started again: what one owner takes back now is not undone by an older copy of the file.
    let again = |held: &[SignedEntry], key: &mut [u8; 32]| {
        let key = NodeKey::from_bytes(&mut key.clone());
        let mut entries = held.to_vec();
        let file = Copy::default();
        *file.0.lock().unwrap() = entries.clone();
        let keys = copy.1.lock().unwrap().clone();
        let (sink, added) =
            resume(minio.store(), key.public(), file.clone(), &mut entries).unwrap();
        assert_eq!(*file.0.lock().unwrap(), entries);
        let sink = Box::new(sink) as Box<dyn Sink>;
        let node = Node::restore(key, sink, SystemClock, &entries, &keys).unwrap();
        (node.with_log_bucket(bucket().id()), added)
    };
    let (second, _) = again(&before, &mut key);
    alice.grant(&second);
    alice.act(&second).unwrap();
    alice.revoke(&second);
    let head = second.checkpoint().unwrap();
    drop(second);
    let (third, added) = again(&before, &mut key);
    assert!(added > 0, "the bucket had what the older copy lacked");
    assert!(third.checkpoint().unwrap().len >= head.len);
    assert_eq!(alice.act(&third), Err(engine::Error::NoGrant));
}

#[test]
#[ignore = "needs MINIO"]
fn a_standby_takes_the_place_and_the_node_before_stops() {
    let minio = Minio::start("standby");
    let first = node(&minio, NodeKey::generate(), Copy::default());
    let (alice, bob) = (owner("alice"), owner("bob"));
    alice.grant(&first);
    alice.act(&first).unwrap();
    let lends = Node::new(
        NodeKey::generate(),
        Box::new(Copy::default()) as Box<dyn Sink>,
        SystemClock,
    )
    .with_log_bucket(bucket().id());
    let seat = first.admit_standby(&lends.identity()).unwrap();
    let key = lends.take_seat(&first.identity(), &seat).unwrap();
    let next: Any = Node::new(key, Box::new(Copy::default()) as _, SystemClock)
        .with_log_bucket(bucket().id())
        .with_stops(Arc::new(Stops::new(minio.store()).unwrap()));
    let follower = Follower::new(minio.store(), first.public_key());
    follower.catch_up(&next).unwrap();
    bob.grant(&first);
    bob.act(&first).unwrap();
    alice.revoke(&first);
    let count = 200;
    let start = Instant::now();
    for _ in 0..count {
        bob.act(&first).unwrap();
    }
    println!("{count} acts, one after another: {:?}", start.elapsed());
    first.checkpoint().unwrap();
    let start = Instant::now();
    let wait = Duration::from_millis(500);
    follower
        .take_place(&next, &lends.identity(), Copy::default(), wait, |sink| {
            Box::new(sink) as _
        })
        .unwrap();
    println!(
        "took the place in {:?}, {wait:?} of it the wait",
        start.elapsed()
    );
    bob.act(&next).unwrap();
    assert_eq!(alice.act(&next), Err(engine::Error::NoGrant));
    // The node before was only cut off.
    assert_eq!(bob.act(&first), Err(engine::Error::HandedOver));
    let head = next.checkpoint().unwrap();
    let mut chain = ChainVerifier::new(next.public_key());
    for entry in &entries(minio.store().as_ref()) {
        chain.push(entry).unwrap();
    }
    chain.matches(&head).unwrap();
}
