//! A node whose log goes to a bucket: a store in memory stands in for S3, and a transport that
//! answers like S3 stands in for the network.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use engine::call::Body;
use engine::caller::CallTerms;
use engine::egress::{ClientIdentity, Transport};
use engine::fields::Fields;
use engine::grant::{GrantTerms, LogBucket, NodeIdentity};
use engine::keys::{CallerKey, DeviceKey, NodeKey, UserKey};
use engine::log::{ChainVerifier, Event, KeyRecord, LogSink, OwnerCopy, SignedEntry};
use engine::node::{Node, Successor, SystemClock};
use engine::policy::{Caller, Destination, FieldSpec, Input, Operation, Policy, RawInput};
use engine::record::Record;
use lockedlog::{
    Bucket, Credentials, Error, Follower, HistoryError, Lock, LockedSink, MAX_BATCH_ENTRIES,
    ObjectHistory, ObjectStore, Stops, Version, resume,
};
use server::Sink;

/// The objects of a bucket, by key.
#[derive(Default)]
struct Objects {
    held: Mutex<BTreeMap<String, (Vec<u8>, Lock)>>,
    down: AtomicBool,
    /// Stores the object, and fails all the same: the answer was lost.
    silent: AtomicBool,
    delay: Duration,
    writes: AtomicUsize,
    /// The operator put a delete marker over every object: `create` sees none, and adds a
    /// second version.
    hidden: AtomicBool,
    /// Listings of terms fail.
    terms_down: AtomicBool,
    more: Mutex<Vec<(String, Vec<u8>)>>,
    creating: Mutex<()>,
}

impl ObjectStore for Objects {
    fn put(&self, key: &str, body: &[u8], lock: Lock) -> Result<(), Error> {
        thread::sleep(self.delay);
        self.writes.fetch_add(1, Ordering::SeqCst);
        let down = || Error::Refused {
            status: 503,
            code: "SlowDown".into(),
        };
        if self.down.load(Ordering::SeqCst) {
            return Err(down());
        }
        let before = self
            .held
            .lock()
            .unwrap()
            .insert(key.into(), (body.to_vec(), lock));
        // A repeated write has the same content: a reader never sees two histories.
        // (An owner's copy is not locked; a node that starts again seals it anew.)
        assert!(
            lock == Lock::None || before.is_none_or(|(old, _)| old == body),
            "{key} changed"
        );
        if self.silent.load(Ordering::SeqCst) {
            return Err(down());
        }
        Ok(())
    }

    fn create(&self, key: &str, body: &[u8]) -> Result<bool, Error> {
        // The store decides one at a time.
        let _one = self.creating.lock().unwrap();
        if !self.held.lock().unwrap().contains_key(key) {
            return self.put(key, body, Lock::Compliance).map(|()| true);
        }
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::NoTime);
        }
        if self.hidden.load(Ordering::SeqCst) {
            self.more.lock().unwrap().push((key.into(), body.to_vec()));
            return Ok(true);
        }
        Ok(false)
    }
}

impl ObjectHistory for Objects {
    fn versions(&self, prefix: &str, after: &str) -> Result<Vec<Version>, Error> {
        // As MinIO, which answers 501 to any other.
        assert!(after.starts_with(prefix), "{after} is not under {prefix}");
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::NoTime);
        }
        if prefix.contains("/terms/") && self.terms_down.load(Ordering::SeqCst) {
            return Err(Error::NoTime);
        }
        let more = self.more.lock().unwrap();
        let more = more
            .iter()
            .enumerate()
            .filter(|(_, (key, _))| key.starts_with(prefix) && key.as_str() > after)
            .map(|(at, (key, _))| Version {
                key: key.clone(),
                id: format!("more-{at}"),
            });
        let held = self.held.lock().unwrap();
        Ok(held
            .keys()
            // Not the order of the entries: the store promises none.
            .rev()
            .filter(|key| key.starts_with(prefix) && key.as_str() > after)
            .map(|key| Version {
                key: key.clone(),
                id: "1".into(),
            })
            .chain(more)
            .collect())
    }

    fn get(&self, version: &Version) -> Result<Vec<u8>, Error> {
        if let Some(at) = version.id.strip_prefix("more-") {
            let at: usize = at.parse().unwrap();
            return Ok(self.more.lock().unwrap()[at].1.clone());
        }
        Ok(self.held.lock().unwrap()[&version.key].0.clone())
    }
}

impl Objects {
    fn entries(&self) -> Vec<SignedEntry> {
        let held = self.held.lock().unwrap();
        held.iter()
            .filter(|(key, _)| key.contains("/entries/"))
            .flat_map(|(_, (body, lock))| {
                assert_eq!(*lock, Lock::Compliance);
                body.split(|b| *b == b'\n')
                    .filter(|line| !line.is_empty())
                    .map(|line| serde_json::from_slice(line).unwrap())
                    .collect::<Vec<SignedEntry>>()
            })
            .collect()
    }
}

/// The copy on the host.
#[derive(Clone, Default)]
struct HostCopy(
    Arc<Mutex<Vec<SignedEntry>>>,
    Arc<AtomicBool>,
    Arc<Mutex<Vec<KeyRecord>>>,
);

impl LogSink for HostCopy {
    fn append(&mut self, entry: &SignedEntry) -> engine::Result<()> {
        // It keeps the entry, but says so only when it is well.
        self.0.lock().unwrap().push(entry.clone());
        if self.1.load(Ordering::SeqCst) {
            return Err(engine::Error::LogUnconfirmed);
        }
        Ok(())
    }

    fn put_key(&mut self, key: &KeyRecord) -> engine::Result<()> {
        self.2.lock().unwrap().push(key.clone());
        Ok(())
    }
}

impl Sink for HostCopy {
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

fn node(objects: &Arc<Objects>, copy: HostCopy) -> Node<LockedSink<HostCopy>, SystemClock> {
    let key = NodeKey::generate();
    let store: Arc<dyn ObjectHistory> = Arc::clone(objects) as _;
    let sink = LockedSink::start(store, key.public(), copy).unwrap();
    Node::new(key, sink, SystemClock).with_log_bucket(bucket().id())
}

fn bucket() -> LogBucket {
    "ap-northeast-2/123456789012/credentials-log"
        .parse()
        .unwrap()
}

struct Owner {
    device: DeviceKey,
    user_key: UserKey,
    app: CallerKey,
    record: Record,
}

fn owner(name: &str) -> Owner {
    let (device, user_key, app) = (
        DeviceKey::generate(),
        UserKey::generate(),
        CallerKey::generate(),
    );
    let policy = Policy::new()
        .with_field(FieldSpec::secret("key"))
        .with_operation(
            Operation::derive("mac", "{{ hex(hmac_sha256(key, $input)) }}").input(Input::Raw(
                RawInput {
                    max_len: Some(256),
                    pattern: None,
                },
            )),
        )
        .with_caller(Caller::new("app", app.public(), ["mac"]));
    let mut values = Fields::new();
    values.insert("key", vec![7; 32]).unwrap();
    let policy = device.sign_policy(policy).unwrap();
    let record = Record::seal(&user_key, "mac", name, policy, &values).unwrap();
    Owner {
        device,
        user_key,
        app,
        record,
    }
}

fn grant<S: LogSink>(node: &Node<S, SystemClock>, who: &Owner) -> engine::Result<()> {
    let terms = GrantTerms::new(&who.record.owner, Duration::from_secs(3600)).pin(&who.record);
    node.grant(&who.device.grant(&who.user_key, &node.identity(), terms)?)
}

fn mac<S: LogSink>(node: &Node<S, SystemClock>, who: &Owner) -> engine::Result<()> {
    let call = who.app.sign_call(
        "app",
        &node.public_key(),
        who.record.clone(),
        "mac",
        Body::derive(b"hi"),
    )?;
    node.run(&call, &mut NoNetwork).result.map(|_| ())
}

/// What the server does before each act.
fn reconcile<S: Sink>(node: &Node<S, SystemClock>) -> bool {
    if node.is_halted()
        && let Some(stored) = node.with_sink(|s| s.stored())
    {
        node.reconcile(stored.as_ref()).unwrap();
    }
    !node.is_halted()
}

fn until(ready: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "it does not happen");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn entries_are_locked_before_the_act_and_the_owner_reads_them_without_the_node() {
    let objects = Arc::new(Objects::default());
    let copy = HostCopy::default();
    let node = node(&objects, copy.clone());
    let (alice, bob) = (owner("alice"), owner("bob"));
    for who in [&alice, &bob] {
        grant(&node, who).unwrap();
        mac(&node, who).unwrap();
    }
    grant(&node, &alice).unwrap();
    let head = node.checkpoint().unwrap();
    let public = node.public_key();
    drop(node);

    let entries = objects.entries();
    assert_eq!(entries, *copy.0.lock().unwrap());
    let mut chain = ChainVerifier::new(public);
    for entry in &entries {
        chain.push(entry).unwrap();
    }
    chain.matches(&head).unwrap();

    // The user key alone finds and opens the copy of the log key; one copy per user key.
    let held = objects.held.lock().unwrap();
    assert_eq!(held.keys().filter(|k| k.contains("/owners/")).count(), 2);
    let name = OwnerCopy::name_for(&alice.user_key, &public).unwrap();
    let key = format!(
        "nodes/{}/owners/{}.json",
        public.to_b64(),
        engine::encoding::to_b64(&name)
    );
    let (body, lock) = &held[&key];
    assert_eq!(*lock, Lock::None, "an owner's key can be erased");
    let sealed: OwnerCopy = serde_json::from_slice(body).unwrap();
    let reader = sealed.open(&alice.user_key, &public).unwrap();
    assert_eq!(reader.owner(), "alice");
    let own = reader.owner_entries(&entries).unwrap();
    let events: Vec<_> = own.iter().map(|e| e.open().unwrap()).collect();
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.owner == "alice"));
    assert!(matches!(events[1].event, Event::Derive { .. }));
    assert!(sealed.open(&bob.user_key, &public).is_err());
    assert!(
        sealed
            .open(&alice.user_key, &NodeKey::generate().public())
            .is_err()
    );
}

#[test]
fn no_act_happens_while_the_bucket_does_not_answer_and_no_entry_is_lost() {
    for lost_answer in [false, true] {
        let objects = Arc::new(Objects::default());
        let node = node(&objects, HostCopy::default());
        let alice = owner("alice");
        grant(&node, &alice).unwrap();
        let fault = if lost_answer {
            &objects.silent
        } else {
            &objects.down
        };
        fault.store(true, Ordering::SeqCst);
        assert!(matches!(
            mac(&node, &alice),
            Err(engine::Error::LogUnconfirmed)
        ));
        // The next acts are refused at once, not each after its own wait.
        let start = Instant::now();
        assert!(mac(&node, &alice).is_err());
        assert!(!reconcile(&node));
        assert!(node.checkpoint().is_err(), "no head of an unstored entry");
        assert!(start.elapsed() < Duration::from_secs(2));

        fault.store(false, Ordering::SeqCst);
        until(|| reconcile(&node));
        mac(&node, &alice).unwrap();
        let head = node.checkpoint().unwrap();
        // The entry of the refused act stays (its act did not happen); none is missing.
        let mut chain = ChainVerifier::new(node.public_key());
        for entry in &objects.entries() {
            chain.push(entry).unwrap();
        }
        chain.matches(&head).unwrap();
        assert_eq!(head.len, 3);
    }
}

#[test]
fn a_host_that_lost_its_answer_gets_each_entry_once() {
    let objects = Arc::new(Objects::default());
    let copy = HostCopy::default();
    let node = node(&objects, copy.clone());
    let alice = owner("alice");
    copy.1.store(true, Ordering::SeqCst);
    assert!(grant(&node, &alice).is_err());
    copy.1.store(false, Ordering::SeqCst);
    until(|| node.with_sink(|s| s.stored()).is_some());
    grant(&node, &alice).unwrap();
    assert_eq!(*copy.0.lock().unwrap(), objects.entries());
}

#[test]
fn a_bucket_that_refuses_stops_the_start() {
    let objects = Arc::new(Objects::default());
    objects.down.store(true, Ordering::SeqCst);
    let store: Arc<dyn ObjectHistory> = objects;
    let started = LockedSink::start(store, NodeKey::generate().public(), HostCopy::default());
    assert!(started.is_err());
}

#[test]
fn acts_side_by_side_share_a_write() {
    const CALLS: usize = 64;
    let objects = Arc::new(Objects {
        delay: Duration::from_millis(40),
        ..Objects::default()
    });
    let node = node(&objects, HostCopy::default());
    let alice = owner("alice");
    grant(&node, &alice).unwrap();
    let before = objects.writes.load(Ordering::SeqCst);
    let start = Instant::now();
    thread::scope(|scope| {
        for _ in 0..CALLS {
            scope.spawn(|| mac(&node, &alice).unwrap());
        }
    });
    let (took, writes) = (
        start.elapsed(),
        objects.writes.load(Ordering::SeqCst) - before,
    );
    println!("{CALLS} acts side by side: {took:?}, {writes} writes of 40 ms");
    assert!(writes < CALLS / 2, "{writes} writes for {CALLS} acts");
    assert_eq!(objects.entries().len(), CALLS + 1);
}

#[test]
fn a_node_does_not_hand_over_to_one_that_logs_elsewhere() {
    let objects = Arc::new(Objects::default());
    let old = node(&objects, HostCopy::default());
    let alice = owner("alice");
    grant(&old, &alice).unwrap();
    let plain = Node::new(NodeKey::generate(), HostCopy::default(), SystemClock);
    let to = |identity| Successor {
        identity,
        release: "v2".into(),
        statement_sha256: [1; 32],
    };
    assert!(matches!(
        old.hand_over(&to(plain.identity())),
        Err(engine::Error::HandOverInvalid { .. })
    ));
    let new = node(&objects, HostCopy::default());
    let hand_over = old.hand_over(&to(new.identity())).unwrap();
    let taken = new.take_over(&old.public_key(), &hand_over).unwrap();
    assert_eq!(taken.grants, 1);
    mac(&new, &alice).unwrap();
    // The new node keeps a copy of its own log key for the owner it took over.
    let name = OwnerCopy::name_for(&alice.user_key, &new.public_key()).unwrap();
    let name = engine::encoding::to_b64(&name);
    let held = objects.held.lock().unwrap();
    assert!(held.keys().any(|k| k.contains(&name)));
}

#[test]
fn a_hand_over_the_bucket_did_not_confirm_ends_the_node_and_is_asked_for_again() {
    let objects = Arc::new(Objects::default());
    let old = node(&objects, HostCopy::default());
    let alice = owner("alice");
    grant(&old, &alice).unwrap();
    let new = node(&objects, HostCopy::default());
    let to = Successor {
        identity: new.identity(),
        release: "v2".into(),
        statement_sha256: [1; 32],
    };
    objects.down.store(true, Ordering::SeqCst);
    assert!(old.hand_over(&to).is_err());
    assert!(old.is_handed_over());
    assert!(old.hand_over(&to).is_err(), "still not stored");
    objects.down.store(false, Ordering::SeqCst);
    until(|| old.hand_over(&to).is_ok());
    let entries: Vec<_> = objects.entries();
    let ends = entries
        .iter()
        .filter_map(|e| e.open_content())
        .filter(|c| matches!(c.event, Event::HandOver { .. }))
        .count();
    assert_eq!(ends, 1, "one hand-over entry, whatever was repeated");
}

/// Answers each request with the next of `answers`, and keeps the requests.
#[derive(Clone)]
struct Wire {
    answers: Arc<Mutex<Vec<&'static str>>>,
    requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl Transport for Wire {
    fn send(
        &mut self,
        to: &Destination,
        _: Option<&ClientIdentity>,
        wire: &[u8],
        _: usize,
    ) -> engine::Result<Vec<u8>> {
        self.requests.lock().unwrap().push((
            format!("{}:{}", to.host, to.port),
            String::from_utf8(wire.to_vec()).unwrap(),
        ));
        Ok(self.answers.lock().unwrap().remove(0).as_bytes().to_vec())
    }
}

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
const DENIED: &str =
    "HTTP/1.1 403 Forbidden\r\nContent-Length: 38\r\n\r\n<Error><Code>ExpiredToken</Code></Erro";
const FOUND: &str = "HTTP/1.1 204 No Content\r\n\r\n";

fn s3(answers: &[&'static str], expires_ms: Option<u64>) -> (Bucket<Wire>, Wire, Arc<AtomicUsize>) {
    let wire = Wire {
        answers: Arc::new(Mutex::new(answers.to_vec())),
        requests: Arc::default(),
    };
    let fetched = Arc::new(AtomicUsize::new(0));
    let (made, count) = (wire.clone(), Arc::clone(&fetched));
    let store = Bucket::new(
        bucket(),
        move || made.clone(),
        || Some(1_798_761_599_000),
        move || {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(Credentials {
                access_key_id: "AKIA1".into(),
                secret_access_key: "s".into(),
                session_token: "session".into(),
                expires_ms,
            })
        },
    )
    .unwrap();
    (store, wire, fetched)
}

#[test]
fn a_write_names_its_lock_and_its_owner() {
    let (store, wire, fetched) = s3(&[OK, OK], None);
    store
        .put("nodes/a/x.json", b"{}", Lock::Compliance)
        .unwrap();
    store.put("nodes/a/y.json", b"{}", Lock::None).unwrap();
    assert_eq!(fetched.load(Ordering::SeqCst), 1);
    let requests = wire.requests.lock().unwrap();
    let (to, locked) = &requests[0];
    assert_eq!(to, "s3.ap-northeast-2.amazonaws.com:443");
    assert!(locked.starts_with("PUT /credentials-log/nodes/a/x.json HTTP/1.1\r\n"));
    for header in [
        "x-amz-object-lock-mode: COMPLIANCE\r\n",
        "x-amz-object-lock-retain-until-date: 2027-12-31T23:59:59Z\r\n",
        "x-amz-expected-bucket-owner: 123456789012\r\n",
        "x-amz-server-side-encryption: AES256\r\n",
        "x-amz-security-token: session\r\n",
        "content-length: 2\r\n",
    ] {
        assert!(locked.contains(header), "{header}{locked}");
    }
    assert!(locked.contains("x-amz-object-lock-mode;x-amz-object-lock-retain-until-date;"));
    assert!(locked.ends_with("\r\n\r\n{}"));
    assert!(!requests[1].1.contains("object-lock"));
}

#[test]
fn a_new_object_is_written_only_where_there_is_none() {
    const MET: &str = "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 46\r\n\r\n<Error><Code>PreconditionFailed</Code></Error>";
    let (store, wire, _) = s3(&[OK, OK, MET, DENIED, DENIED], None);
    store.put("a", b"{}", Lock::Compliance).unwrap();
    assert!(store.create("a", b"{}").unwrap());
    assert!(!store.create("a", b"{}").unwrap());
    // An object that is there is an answer: nothing is asked twice.
    assert_eq!(wire.requests.lock().unwrap().len(), 3);
    assert!(store.create("a", b"{}").is_err());
    let requests = wire.requests.lock().unwrap();
    assert!(!requests[0].1.contains("if-none-match"));
    let new = &requests[1].1;
    assert!(new.contains("if-none-match: *\r\n"), "{new}");
    assert!(new.contains("x-amz-object-lock-mode: COMPLIANCE\r\n"));
    // Signed, so nobody on the way drops the condition.
    let signed = new.split("SignedHeaders=").nth(1).unwrap();
    assert!(signed.split(',').next().unwrap().contains("if-none-match"));
}

#[test]
fn only_the_status_200_confirms_a_write() {
    // Refused credentials are replaced once.
    let (store, _, fetched) = s3(&[DENIED, OK], None);
    store.put("a", b"", Lock::Compliance).unwrap();
    assert_eq!(fetched.load(Ordering::SeqCst), 2);

    let (store, wire, _) = s3(&[DENIED, DENIED], None);
    let refused = store.put("a", b"", Lock::Compliance);
    assert!(
        matches!(&refused, Err(Error::Refused { status: 403, code }) if code == "ExpiredToken"),
        "{refused:?}"
    );
    assert_eq!(wire.requests.lock().unwrap().len(), 2);

    let (store, _, _) = s3(&[FOUND, FOUND], None);
    assert!(store.put("a", b"", Lock::Compliance).is_err());
}

#[test]
fn credentials_about_to_end_are_replaced() {
    const NOW: u64 = 1_798_761_599_000;
    const FIVE_MINUTES: u64 = 300_000;
    for (expires, fetches) in [(NOW + FIVE_MINUTES, 2), (NOW + FIVE_MINUTES + 1, 1)] {
        let (store, _, fetched) = s3(&[OK, OK], Some(expires));
        store.put("a", b"", Lock::Compliance).unwrap();
        store.put("a", b"", Lock::Compliance).unwrap();
        assert_eq!(fetched.load(Ordering::SeqCst), fetches);
    }
}

#[test]
fn a_bucket_is_named_completely() {
    let parse = |text: &str| text.parse::<LogBucket>();
    assert!(parse("us-east-1/123456789012/abc").is_ok());
    for bad in [
        "us-east-1/123456789012",
        "us-east-1/123456789012/abc/d",
        "us-east-1/12345678901/abc",
        "us-east-1/123456789012/ab",
        "us-east-1/123456789012/a..b",
        "us-east-1/123456789012/-ab",
        "us-east-1/123456789012/Abc",
        "evil.com#/123456789012/abc",
        "/123456789012/abc",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    assert!(parse(&format!("us-east-1/123456789012/{}", "a".repeat(63))).is_ok());
    assert!(parse(&format!("us-east-1/123456789012/{}", "a".repeat(64))).is_err());

    // The attestation covers the bucket, and a node without one keeps the value it had.
    let node = Node::new(NodeKey::generate(), HostCopy::default(), SystemClock);
    let plain = node.identity();
    assert!(
        !serde_json::to_string(&plain)
            .unwrap()
            .contains("log_bucket")
    );
    let named = node.with_log_bucket(bucket().id()).identity();
    assert_ne!(plain.report_data(), named.report_data());
    let elsewhere: LogBucket = "us-east-1/123456789012/credentials-log".parse().unwrap();
    assert_ne!(bucket().id(), elsewhere.id());
}

type Restored = Node<LockedSink<HostCopy>, SystemClock>;

/// Starts the node of `key` again from the first `len` entries of `copy`.
fn again(
    objects: &Arc<Objects>,
    key: [u8; 32],
    copy: &HostCopy,
    len: usize,
) -> Result<(Restored, usize), HistoryError> {
    let key = NodeKey::from_bytes(&mut key.clone());
    let mut entries = copy.0.lock().unwrap()[..len].to_vec();
    let keys = copy.2.lock().unwrap().clone();
    let file = HostCopy::default();
    *file.0.lock().unwrap() = entries.clone();
    let (sink, added) = resume(
        Arc::clone(objects),
        key.public(),
        file.clone(),
        &mut entries,
    )?;
    assert_eq!(*file.0.lock().unwrap(), entries, "the file is whole again");
    // Something signed before the node started is refused: the next grants come later.
    let node = Node::restore(key, sink, SystemClock, &entries, &keys).unwrap();
    thread::sleep(Duration::from_millis(5));
    Ok((node, added))
}

#[test]
fn an_older_copy_of_the_log_does_not_bring_back_a_retired_device() {
    let objects = Arc::new(Objects::default());
    let copy = HostCopy::default();
    let bytes = *NodeKey::generate().to_bytes();
    let key = NodeKey::from_bytes(&mut bytes.clone());
    let public = key.public();
    let sink = LockedSink::start(Arc::clone(&objects) as _, public, copy.clone()).unwrap();
    let node = Node::new(key, sink, SystemClock);
    let alice = owner("alice");
    grant(&node, &alice).unwrap();
    // The owner takes a second device, and withdraws the first, which was stolen.
    let phone = DeviceKey::generate();
    let pause = || thread::sleep(Duration::from_millis(2));
    let now = engine::node::now_ms;
    pause();
    node.add_device(
        &alice
            .device
            .endorse("alice", &public, &phone.public(), now())
            .unwrap(),
    )
    .unwrap();
    pause();
    node.retire_device(
        &phone
            .retire("alice", &public, &alice.device.public(), now())
            .unwrap(),
    )
    .unwrap();
    drop(node);
    assert_eq!(copy.0.lock().unwrap().len(), 3);

    // The operator puts back the files of before: the node knows better.
    for len in [0, 1, 2] {
        let (node, added) = again(&objects, bytes, &copy, len).unwrap();
        assert_eq!(added, 3 - len);
        assert_eq!(grant(&node, &alice), Err(engine::Error::GrantDenied));
    }
    // Whole files: nothing to add, and the log goes on in the bucket.
    let (node, added) = again(&objects, bytes, &copy, 3).unwrap();
    assert_eq!(added, 0);
    let terms = GrantTerms::new("alice", Duration::from_secs(60)).pin(&alice.record);
    let sealed = phone.grant(&alice.user_key, &node.identity(), terms);
    node.grant(&sealed.unwrap()).unwrap();
    // The policy of the record is still the one the stolen device signed.
    assert_eq!(mac(&node, &alice), Err(engine::Error::PolicySignature));
    let head = node.checkpoint().unwrap();
    let mut chain = ChainVerifier::new(public);
    for entry in &objects.entries() {
        chain.push(entry).unwrap();
    }
    chain.matches(&head).unwrap();
}

#[test]
fn a_node_does_not_start_when_it_cannot_know_what_it_lacks() {
    let objects = Arc::new(Objects::default());
    let copy = HostCopy::default();
    let bytes = *NodeKey::generate().to_bytes();
    let key = NodeKey::from_bytes(&mut bytes.clone());
    let sink = LockedSink::start(Arc::clone(&objects) as _, key.public(), copy.clone()).unwrap();
    let node = Node::new(key, sink, SystemClock);
    let alice = owner("alice");
    grant(&node, &alice).unwrap();
    mac(&node, &alice).unwrap();
    mac(&node, &alice).unwrap();
    drop(node);
    let refused = |len| again(&objects, bytes, &copy, len).err().unwrap();

    objects.down.store(true, Ordering::SeqCst);
    assert!(matches!(refused(3), HistoryError::Unknown(_)));
    objects.down.store(false, Ordering::SeqCst);

    let name = |seq: u64| {
        let node = NodeKey::from_bytes(&mut bytes.clone()).public().to_b64();
        format!("nodes/{node}/entries/{seq:020}.jsonl")
    };
    // An entry in neither place.
    let second = objects.held.lock().unwrap().remove(&name(1)).unwrap();
    assert!(matches!(refused(1), HistoryError::Gap { seq: 1 }));
    // Another second entry of the same key: a second node ran with it.
    let other = Node::new(
        NodeKey::from_bytes(&mut bytes.clone()),
        HostCopy::default(),
        SystemClock,
    );
    grant(&other, &alice).unwrap();
    mac(&other, &alice).unwrap();
    let forked = other.with_sink(|s| s.0.lock().unwrap()[1].clone());
    let line = serde_json::to_vec(&forked).unwrap();
    let mut held = objects.held.lock().unwrap();
    held.insert(name(1), (line, Lock::Compliance));
    drop(held);
    assert!(matches!(refused(3), HistoryError::Fork { seq: 1 }));
    // It does not continue the first entry of the files either.
    assert!(matches!(refused(1), HistoryError::Chain(_)));
    // An object that is no entries.
    let mut held = objects.held.lock().unwrap();
    held.insert(name(1), (b"{}\n".to_vec(), Lock::Compliance));
    drop(held);
    assert!(matches!(refused(3), HistoryError::Malformed { .. }));
    let mut held = objects.held.lock().unwrap();
    held.insert(name(1), second);
    drop(held);
    assert!(again(&objects, bytes, &copy, 3).is_ok());
}

#[test]
fn the_end_of_the_largest_object_is_not_missed() {
    // One object of the most entries it may hold, and one more after it.
    let bytes = *NodeKey::generate().to_bytes();
    let copy = HostCopy::default();
    let node = Node::new(
        NodeKey::from_bytes(&mut bytes.clone()),
        copy.clone(),
        SystemClock,
    );
    let alice = owner("alice");
    grant(&node, &alice).unwrap();
    for _ in 0..MAX_BATCH_ENTRIES {
        mac(&node, &alice).unwrap();
    }
    let all = copy.0.lock().unwrap().clone();
    assert_eq!(all.len(), MAX_BATCH_ENTRIES + 1);
    let objects = Arc::new(Objects::default());
    let public = node.public_key().to_b64();
    for (first, part) in [
        (0, &all[..MAX_BATCH_ENTRIES]),
        (MAX_BATCH_ENTRIES, &all[MAX_BATCH_ENTRIES..]),
    ] {
        let body = part.iter().fold(Vec::new(), |mut body, entry| {
            serde_json::to_writer(&mut body, entry).unwrap();
            body.push(b'\n');
            body
        });
        let name = format!("nodes/{public}/entries/{first:020}.jsonl");
        objects.put(&name, &body, Lock::Compliance).unwrap();
    }
    for lacks in [0, 1, 2, MAX_BATCH_ENTRIES, MAX_BATCH_ENTRIES + 1] {
        let (_, added) = again(&objects, bytes, &copy, all.len() - lacks).unwrap();
        assert_eq!(added, lacks);
    }
}

#[test]
fn a_listing_is_read_to_its_last_page() {
    const FIRST: &str = "HTTP/1.1 200 OK\r\nContent-Length: 276\r\n\r\n<ListVersionsResult><IsTruncated>true</IsTruncated><NextKeyMarker>nodes/a/entries/1.jsonl</NextKeyMarker><NextVersionIdMarker>v+1</NextVersionIdMarker><Version><Key>nodes/a/entries/1.jsonl</Key><VersionId>v+1</VersionId></Version><Prefix>nodes/a/</Prefix></ListVersionsResult>";
    const LAST: &str = "HTTP/1.1 200 OK\r\nContent-Length: 156\r\n\r\n<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>nodes/a/entries/2.jsonl</Key><VersionId>v2</VersionId></Version></ListVersionsResult>     ";
    const EMPTY: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const BODY: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    let (store, wire, _) = s3(&[FIRST, LAST, BODY], None);
    let found = store.versions("nodes/a/", "nodes/a/entries/0").unwrap();
    let ids: Vec<_> = found.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(ids, ["v+1", "v2"]);
    assert_eq!(store.get(&found[0]).unwrap(), b"hi");
    let requests = wire.requests.lock().unwrap();
    let line = |i: usize| requests[i].1.lines().next().unwrap().to_string();
    assert_eq!(
        line(0),
        "GET /credentials-log?key-marker=nodes%2Fa%2Fentries%2F0&prefix=nodes%2Fa%2F&versions= HTTP/1.1"
    );
    assert_eq!(
        line(1),
        "GET /credentials-log?key-marker=nodes%2Fa%2Fentries%2F1.jsonl&prefix=nodes%2Fa%2F&version-id-marker=v%2B1&versions= HTTP/1.1"
    );
    assert_eq!(
        line(2),
        "GET /credentials-log/nodes/a/entries/1.jsonl?versionId=v%2B1 HTTP/1.1"
    );
    assert!(
        requests[0]
            .1
            .contains("x-amz-expected-bucket-owner: 123456789012\r\n")
    );

    // An empty answer is not an empty bucket; neither is one that never ends.
    let (store, _, _) = s3(&[EMPTY], None);
    assert!(matches!(
        store.versions("nodes/a/", ""),
        Err(Error::Answer(_))
    ));
    let (store, _, _) = s3(&[FIRST, FIRST], None);
    assert!(matches!(
        store.versions("nodes/a/", ""),
        Err(Error::Answer(_))
    ));
    // Keys of another node.
    let (store, _, _) = s3(&[LAST], None);
    assert!(matches!(
        store.versions("nodes/b/", ""),
        Err(Error::Answer(_))
    ));
}

#[test]
fn a_revocation_reaches_the_other_nodes_of_the_bucket_as_a_locked_object() {
    let objects = Arc::new(Objects::default());
    let shared = || {
        let stops = Stops::new(Arc::clone(&objects)).unwrap();
        node(&objects, HostCopy::default()).with_stops(Arc::new(stops))
    };
    let (a, b) = (shared(), shared());
    let alice = owner("alice");
    for node in [&a, &b] {
        grant(node, &alice).unwrap();
        mac(node, &alice).unwrap();
    }
    thread::sleep(Duration::from_millis(5));
    let now = engine::node::now_ms();
    let revocation = alice.device.revoke("alice", &a.public_key(), now);
    a.revoke(&revocation.unwrap()).unwrap();
    assert_eq!(mac(&b, &alice), Err(engine::Error::NoGrant));
    let held = objects.held.lock().unwrap();
    let stops: Vec<_> = held
        .iter()
        .filter(|(k, _)| k.starts_with("stops/"))
        .collect();
    assert_eq!(stops.len(), 1);
    assert_eq!(stops[0].1.1, Lock::Compliance);
    assert!(!stops[0].0.contains("alice"));
    // S3 takes names of at most 1024 bytes, and the listing is read without escapes.
    assert!(stops[0].0.len() <= 1024);
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"/-_".contains(&b);
    assert!(stops[0].0.bytes().all(plain));
    drop(held);
    // A bucket that cannot be listed is found out at the start.
    objects.down.store(true, Ordering::SeqCst);
    assert!(Stops::new(Arc::clone(&objects)).is_err());
}

type Any = Node<Box<dyn Sink>, SystemClock>;

/// A standby `node` admitted: the node it will be, its reader, and what it was admitted as.
fn standby<S: LogSink>(
    objects: &Arc<Objects>,
    node: &Node<S, SystemClock>,
) -> (Any, Follower<Objects>, NodeIdentity) {
    let lends = Node::new(NodeKey::generate(), HostCopy::default(), SystemClock)
        .with_log_bucket(bucket().id());
    let seat = node.admit_standby(&lends.identity()).unwrap();
    let key = lends.take_seat(&node.identity(), &seat).unwrap();
    let store = Arc::new(Stops::new(Arc::clone(objects)).unwrap());
    let next = Node::new(key, Box::new(HostCopy::default()) as _, SystemClock)
        .with_log_bucket(bucket().id())
        .with_stops(store);
    assert_eq!(next.identity(), node.identity());
    let follower = Follower::new(Arc::clone(objects), node.public_key());
    (next, follower, lends.identity())
}

/// Longer than a write to the store of a test.
const WAIT: Duration = Duration::from_millis(300);

fn take_place(next: &Any, follower: &Follower<Objects>, as_: &NodeIdentity) {
    let copy = HostCopy::default();
    follower
        .take_place(next, as_, copy, WAIT, |sink| Box::new(sink) as _)
        .unwrap();
    // What was signed before is refused.
    thread::sleep(Duration::from_millis(5));
}

fn shared_node(objects: &Arc<Objects>) -> Node<LockedSink<HostCopy>, SystemClock> {
    node(objects, HostCopy::default())
        .with_stops(Arc::new(Stops::new(Arc::clone(objects)).unwrap()))
}

#[test]
fn a_standby_goes_on_where_a_dead_node_stopped() {
    let objects = Arc::new(Objects::default());
    let first = shared_node(&objects);
    let owners = ["alice", "bob", "carol", "dave", "erin"].map(owner);
    let [alice, bob, carol, dave, erin] = &owners;
    // Before the standby and after it, and one that does not let its grant move.
    for who in [alice, carol] {
        grant(&first, who).unwrap();
        mac(&first, who).unwrap();
    }
    let terms = GrantTerms::new("dave", Duration::from_secs(3600))
        .pin(&dave.record)
        .without_successor();
    let sealed = dave.device.grant(&dave.user_key, &first.identity(), terms);
    first.grant(&sealed.unwrap()).unwrap();
    let (next, follower, id) = standby(&objects, &first);
    assert_eq!(
        follower.catch_up(&next).unwrap(),
        first.checkpoint().unwrap().len
    );
    for who in [bob, erin] {
        grant(&first, who).unwrap();
        mac(&first, who).unwrap();
    }
    thread::sleep(Duration::from_millis(5));
    let revoke = |who: &Owner| {
        let now = engine::node::now_ms();
        let revocation = who
            .device
            .revoke(&who.record.owner, &first.public_key(), now);
        first.revoke(&revocation.unwrap()).unwrap();
    };
    revoke(carol);
    revoke(erin);
    let once = Body::derive(b"once");
    let sign = |body: &Body| {
        bob.app
            .sign_call_with(
                "app",
                &first.public_key(),
                bob.record.clone(),
                "mac",
                body.clone(),
                engine::node::now_ms(),
                CallTerms {
                    idempotency_key: Some("order-1"),
                    ..CallTerms::default()
                },
            )
            .unwrap()
    };
    let _ = first.run(&sign(&once), &mut NoNetwork).result.unwrap();
    // The entry of the end of a call may still be on its way.
    first.checkpoint().unwrap();

    take_place(&next, &follower, &id);
    for who in [alice, bob] {
        mac(&next, who).unwrap();
    }
    for who in [carol, dave, erin] {
        assert_eq!(mac(&next, who), Err(engine::Error::NoGrant));
    }
    // It ran at the node before: not again.
    let repeated = next.run(&sign(&once), &mut NoNetwork).result;
    assert_eq!(repeated.err().unwrap().code(), "call_repeated");
    // New owners, old ones again.
    thread::sleep(Duration::from_millis(5));
    grant(&next, carol).unwrap();
    mac(&next, carol).unwrap();

    // The node before was only cut off: it does nothing any more.
    assert_eq!(mac(&first, alice), Err(engine::Error::HandedOver));
    assert_eq!(grant(&first, alice), Err(engine::Error::HandedOver));
    assert!(first.checkpoint().is_err());
    // One chain, for whoever reads the bucket.
    let mut chain = ChainVerifier::new(next.public_key());
    for entry in &objects.entries() {
        chain.push(entry).unwrap();
    }
    chain.matches(&next.checkpoint().unwrap()).unwrap();

    // And a standby of the standby, which reads the whole log.
    let (third, follower, id) = standby(&objects, &next);
    drop(next);
    take_place(&third, &follower, &id);
    for who in [alice, bob, carol] {
        mac(&third, who).unwrap();
    }
}

#[test]
fn of_two_nodes_with_one_key_one_acts() {
    // The operator keeps both running, and hides every object, so S3 takes what each writes.
    for hidden in [false, true] {
        let objects = Arc::new(Objects::default());
        let first = shared_node(&objects);
        let alice = owner("alice");
        grant(&first, &alice).unwrap();
        let (next, follower, id) = standby(&objects, &first);
        mac(&first, &alice).unwrap();
        first.checkpoint().unwrap();
        objects.hidden.store(hidden, Ordering::SeqCst);
        take_place(&next, &follower, &id);
        for _ in 0..3 {
            assert!(mac(&first, &alice).is_err());
            mac(&next, &alice).unwrap();
        }
    }
}

#[test]
fn a_node_with_a_standby_acts_only_while_it_knows_its_place() {
    let objects = Arc::new(Objects::default());
    let node = shared_node(&objects);
    let alice = owner("alice");
    grant(&node, &alice).unwrap();
    objects.terms_down.store(true, Ordering::SeqCst);
    // Without a standby nobody asks.
    mac(&node, &alice).unwrap();
    let lends = Node::new(NodeKey::generate(), HostCopy::default(), SystemClock)
        .with_log_bucket(bucket().id());
    let refused = node.admit_standby(&lends.identity());
    assert_eq!(refused, Err(engine::Error::LogUnconfirmed));
    objects.terms_down.store(false, Ordering::SeqCst);
    until(|| reconcile(&node) && node.admit_standby(&lends.identity()).is_ok());
    mac(&node, &alice).unwrap();
    objects.terms_down.store(true, Ordering::SeqCst);
    assert_eq!(mac(&node, &alice), Err(engine::Error::LogUnconfirmed));
    objects.terms_down.store(false, Ordering::SeqCst);
    until(|| reconcile(&node) && mac(&node, &alice).is_ok());
}

#[test]
fn a_place_taken_under_load_loses_no_act_that_was_confirmed() {
    let objects = Arc::new(Objects {
        delay: Duration::from_millis(3),
        ..Objects::default()
    });
    let first = shared_node(&objects);
    let alice = owner("alice");
    grant(&first, &alice).unwrap();
    let (next, follower, id) = standby(&objects, &first);
    let acts = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                while mac(&first, &alice).is_ok() {
                    acts.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        thread::sleep(Duration::from_millis(200));
        take_place(&next, &follower, &id);
    });
    mac(&next, &alice).unwrap();
    let entries = objects.entries();
    let mut chain = ChainVerifier::new(next.public_key());
    for entry in &entries {
        chain.push(entry).unwrap();
    }
    chain.matches(&next.checkpoint().unwrap()).unwrap();
    let name = OwnerCopy::name_for(&alice.user_key, &next.public_key()).unwrap();
    let key = format!(
        "nodes/{}/owners/{}.json",
        next.public_key().to_b64(),
        engine::encoding::to_b64(&name)
    );
    let copy: OwnerCopy = serde_json::from_slice(&objects.held.lock().unwrap()[&key].0).unwrap();
    let reader = copy.open(&alice.user_key, &next.public_key()).unwrap();
    let logged = reader
        .owner_entries(&entries)
        .unwrap()
        .iter()
        .filter(|e| matches!(e.open().unwrap().event, Event::Derive { .. }))
        .count();
    let acts = acts.load(Ordering::SeqCst);
    println!("{acts} acts before the place was taken, {logged} entries");
    assert!(
        acts > 0 && logged > acts,
        "{logged} entries for {acts} acts"
    );
}

#[test]
fn a_seat_is_for_one_standby_of_the_same_bucket() {
    let objects = Arc::new(Objects::default());
    let node = shared_node(&objects);
    let lends = |bucket: Option<&str>| {
        let node = Node::new(NodeKey::generate(), HostCopy::default(), SystemClock);
        match bucket {
            Some(bucket) => node.with_log_bucket(bucket.parse::<LogBucket>().unwrap().id()),
            None => node,
        }
    };
    let here = "ap-northeast-2/123456789012/credentials-log";
    for elsewhere in [None, Some("us-east-1/123456789012/credentials-log")] {
        assert!(node.admit_standby(&lends(elsewhere).identity()).is_err());
    }
    let (one, other) = (lends(Some(here)), lends(Some(here)));
    let seat = node.admit_standby(&one.identity()).unwrap();
    assert!(other.take_seat(&node.identity(), &seat).is_err());
    assert!(one.take_seat(&other.identity(), &seat).is_err());
    assert!(one.take_seat(&node.identity(), &seat).is_ok());
    // Nothing the node keeps for a standby shows a key to whoever reads the bucket.
    let alice = owner("alice");
    grant(&node, &alice).unwrap();
    let held = objects.held.lock().unwrap();
    let kept: Vec<_> = held.iter().filter(|(k, _)| k.contains("/kept/")).collect();
    assert_eq!(kept.len(), 2, "a log key and a grant");
    assert!(kept.iter().all(|(_, (_, lock))| *lock == Lock::None));
}

#[test]
#[ignore = "a measurement: cargo test --release -p lockedlog -- --ignored --nocapture"]
fn how_fast_a_standby_reads() {
    const ACTS: usize = 20_000;
    let objects = Arc::new(Objects::default());
    let node = shared_node(&objects);
    let alice = owner("alice");
    grant(&node, &alice).unwrap();
    let (next, follower, _) = standby(&objects, &node);
    thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| (0..ACTS / 16).for_each(|_| mac(&node, &alice).unwrap()));
        }
    });
    let (count, bytes) = (objects.entries().len(), {
        let held = objects.held.lock().unwrap();
        let entries = held.iter().filter(|(k, _)| k.contains("/entries/"));
        entries.map(|(_, (body, _))| body.len()).sum::<usize>()
    });
    let start = Instant::now();
    follower.catch_up(&next).unwrap();
    println!("{count} entries, {bytes} bytes: {:?}", start.elapsed());
}
