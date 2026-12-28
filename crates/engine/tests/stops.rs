//! What an owner takes back at one node, every node of the same store takes back.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine::Error;
use engine::call::{Body, SignedCall};
use engine::delegation::DelegationTerms;
use engine::egress::{ClientIdentity, Transport};
use engine::fields::Fields;
use engine::grant::{GrantTerms, SealedGrant};
use engine::keys::{CallerKey, DeviceKey, NodeKey, UserKey};
use engine::log::{Event, MemorySink};
use engine::node::{Clock, Node, Successor};
use engine::policy::{Caller, Destination, FieldSpec, Input, Operation, Policy};
use engine::record::Record;
use engine::stops::StopStore;

#[derive(Clone)]
struct Time(Arc<AtomicU64>);

impl Clock for Time {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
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

#[derive(Default)]
struct Shared {
    names: Mutex<Vec<String>>,
    /// It takes stops and lists none.
    blind: AtomicBool,
    /// It takes no stop.
    full: AtomicBool,
}

impl StopStore for Shared {
    fn put(&self, key: &str) -> engine::Result<()> {
        if self.full.load(Ordering::SeqCst) {
            return Err(Error::LogUnconfirmed);
        }
        self.names.lock().unwrap().push(key.into());
        Ok(())
    }

    fn list(&self, prefix: &str, after: &str) -> engine::Result<Vec<String>> {
        if self.blind.load(Ordering::SeqCst) {
            return Err(Error::LogUnconfirmed);
        }
        let names = self.names.lock().unwrap();
        let found = names.iter().filter(|n| n.starts_with(prefix));
        Ok(found.filter(|n| n.as_str() > after).cloned().collect())
    }
}

type TestNode = Node<MemorySink, Time>;

struct World {
    time: Arc<AtomicU64>,
    store: Arc<Shared>,
    phone: DeviceKey,
    laptop: DeviceKey,
    app: CallerKey,
    user: [u8; 32],
    record: Record,
}

fn policy(app: &CallerKey) -> Policy {
    Policy::new()
        .with_field(FieldSpec::secret("key"))
        .with_operation(
            Operation::derive("mac", "{{ hex(hmac_sha256(key, $input)) }}").input(Input::any()),
        )
        .with_caller(Caller::new("app", app.public(), ["mac"]))
}

impl World {
    fn new() -> Self {
        let (phone, app, user) = (DeviceKey::generate(), CallerKey::generate(), [5; 32]);
        let mut values = Fields::new();
        values.insert("key", vec![7; 32]).unwrap();
        let signed = phone.sign_policy(policy(&app)).unwrap();
        let user_key = UserKey::from_bytes(&mut user.clone());
        Self {
            time: Arc::new(AtomicU64::new(1_795_564_800_000)),
            store: Arc::default(),
            record: Record::seal(&user_key, "mac", "alice", signed, &values).unwrap(),
            phone,
            laptop: DeviceKey::generate(),
            app,
            user,
        }
    }

    /// The time, one millisecond later at each call.
    fn now(&self) -> u64 {
        self.time.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn node(&self) -> TestNode {
        let node = Node::new(
            NodeKey::generate(),
            MemorySink::new(),
            Time(self.time.clone()),
        );
        self.now();
        node.with_stops(self.store.clone())
    }

    fn sealed(&self, node: &TestNode, device: &DeviceKey) -> SealedGrant {
        let terms =
            GrantTerms::at("alice", self.now(), Duration::from_secs(3600)).pin(&self.record);
        let user_key = UserKey::from_bytes(&mut self.user.clone());
        device.grant(&user_key, &node.identity(), terms).unwrap()
    }

    fn grant(&self, node: &TestNode, device: &DeviceKey) -> engine::Result<()> {
        node.grant(&self.sealed(node, device))
    }

    /// A node both devices are known at.
    fn granted(&self) -> TestNode {
        let node = self.node();
        self.grant(&node, &self.phone).unwrap();
        let public = node.public_key();
        let laptop = self.laptop.public();
        let endorsed = self.phone.endorse("alice", &public, &laptop, self.now());
        node.add_device(&endorsed.unwrap()).unwrap();
        node
    }

    fn revoke(&self, node: &TestNode) -> engine::Result<()> {
        let public = node.public_key();
        node.revoke(&self.phone.revoke("alice", &public, self.now()).unwrap())
    }

    fn mac(&self, node: &TestNode) -> engine::Result<()> {
        self.run(node, None)
    }

    fn run(&self, node: &TestNode, delegation: Option<[u8; 16]>) -> engine::Result<()> {
        let body = Body::derive(b"hi");
        let (public, record, now) = (node.public_key(), self.record.clone(), self.now());
        let call: SignedCall = self
            .app
            .sign_delegated_call_at("app", &public, record, "mac", body, now, delegation)
            .unwrap();
        node.run(&call, &mut NoNetwork).result.map(|_| ())
    }

    fn delegate(&self, node: &TestNode) -> [u8; 16] {
        let now = self.now();
        let terms = DelegationTerms {
            delegate: "bob".into(),
            policy: policy(&self.app),
            wait_ms: 0,
            expires_ms: now + 3_600_000,
            issued_ms: now,
        };
        let user_key = UserKey::from_bytes(&mut self.user.clone());
        let delegation = self
            .phone
            .delegate(&user_key, &node.identity(), &self.record, terms)
            .unwrap();
        node.delegate(&delegation, &self.record).unwrap();
        delegation.id
    }
}

fn revokes(node: &TestNode) -> usize {
    let logged = node.logged().unwrap();
    let revoke = |e: &&engine::log::Entry| matches!(e.event, Event::Revoke { stop: Some(_), .. });
    logged.iter().filter(revoke).count()
}

#[test]
fn a_revocation_at_one_node_ends_the_grant_at_all() {
    let w = World::new();
    let (a, b, c) = (w.granted(), w.granted(), w.node());
    for node in [&a, &b] {
        w.mac(node).unwrap();
    }
    // The operator keeps a grant back that alice made before she revoked.
    let kept_back = w.sealed(&c, &w.phone);
    w.revoke(&a).unwrap();
    assert_eq!(w.mac(&a), Err(Error::NoGrant));
    assert_eq!(w.mac(&b), Err(Error::NoGrant), "nobody told b");
    assert!(matches!(
        c.grant(&kept_back),
        Err(Error::GrantInvalid { .. })
    ));
    assert_eq!((revokes(&a), revokes(&b)), (1, 1), "each logs it once");

    // She grants again: old stops do not end new grants.
    for node in [&a, &b, &c] {
        w.grant(node, &w.phone).unwrap();
        w.mac(node).unwrap();
    }
    // A second revocation, at another node, ends those too.
    w.revoke(&c).unwrap();
    for node in [&a, &b, &c] {
        assert_eq!(w.mac(node), Err(Error::NoGrant));
    }
}

#[test]
fn a_revocation_of_one_owner_leaves_the_others() {
    let (alice, mut other) = (World::new(), World::new());
    other.store = alice.store.clone();
    other.time = alice.time.clone();
    other.user = [6; 32];
    let user_key = UserKey::from_bytes(&mut other.user.clone());
    let signed = other.phone.sign_policy(policy(&other.app)).unwrap();
    let mut values = Fields::new();
    values.insert("key", vec![7; 32]).unwrap();
    other.record = Record::seal(&user_key, "mac", "alice", signed, &values).unwrap();
    // The same name at another node, with another user key: another owner.
    let (a, b) = (alice.granted(), other.granted());
    alice.revoke(&a).unwrap();
    other.mac(&b).unwrap();
}

#[test]
fn a_device_withdrawn_at_one_node_is_withdrawn_at_all() {
    let w = World::new();
    let (a, b, fresh) = (w.granted(), w.granted(), w.node());
    let (public, lost) = (a.public_key(), w.phone.public());
    a.retire_device(&w.laptop.retire("alice", &public, &lost, w.now()).unwrap())
        .unwrap();
    // The policy of the record is the lost phone's: the running call ends, the next is refused.
    assert_eq!(w.mac(&b), Err(Error::OwnerChanged));
    assert_eq!(w.mac(&b), Err(Error::PolicySignature));
    // It cannot grant again, not even where nobody knew it, nor speak for alice.
    assert_eq!(w.grant(&b, &w.phone), Err(Error::GrantDenied));
    assert_eq!(w.grant(&fresh, &w.phone), Err(Error::GrantDenied));
    w.grant(&fresh, &w.laptop).unwrap();
    let public = b.public_key();
    let back = w.laptop.endorse("alice", &public, &lost, w.now()).unwrap();
    // The devices that are left may take it in again.
    b.add_device(&back).unwrap();
    w.mac(&b).unwrap();
}

#[test]
fn the_word_of_a_device_withdrawn_elsewhere_is_not_taken() {
    let w = World::new();
    let (a, b) = (w.granted(), w.granted());
    let (public, lost) = (a.public_key(), w.phone.public());
    a.retire_device(&w.laptop.retire("alice", &public, &lost, w.now()).unwrap())
        .unwrap();
    // The thief of the phone turns to a node that has not used a key since.
    let (public, thief) = (b.public_key(), DeviceKey::generate());
    let mine = w.phone.endorse("alice", &public, &thief.public(), w.now());
    assert_eq!(b.add_device(&mine.unwrap()), Err(Error::OwnerChanged));
    let mine = w.phone.endorse("alice", &public, &thief.public(), w.now());
    assert_eq!(b.add_device(&mine.unwrap()), Err(Error::PolicySignature));
}

#[test]
fn without_an_answer_of_the_store_no_key_is_used_and_no_revocation_confirmed() {
    let w = World::new();
    let (a, b) = (w.granted(), w.granted());
    w.store.blind.store(true, Ordering::SeqCst);
    assert_eq!(w.mac(&b), Err(Error::LogUnconfirmed));
    assert_eq!(w.grant(&b, &w.phone), Err(Error::LogUnconfirmed));
    w.store.blind.store(false, Ordering::SeqCst);
    w.mac(&b).unwrap();
    w.store.full.store(true, Ordering::SeqCst);
    assert_eq!(w.revoke(&a), Err(Error::LogUnconfirmed));
    w.store.full.store(false, Ordering::SeqCst);
    w.revoke(&a).unwrap();
    assert_eq!(w.mac(&b), Err(Error::NoGrant));
}

#[test]
fn a_delegation_ends_too_also_at_a_node_that_started_again() {
    let w = World::new();
    let a = w.granted();
    let bytes = *NodeKey::generate().to_bytes();
    let key = || NodeKey::from_bytes(&mut bytes.clone());
    let time = || Time(w.time.clone());
    let b = Node::new(key(), MemorySink::new(), time()).with_stops(w.store.clone());
    // Two revocations before: the node must not take them for new ones later.
    for _ in 0..2 {
        w.revoke(&a).unwrap();
        w.grant(&a, &w.phone).unwrap();
    }
    w.grant(&b, &w.phone).unwrap();
    let id = w.delegate(&b);
    w.run(&b, Some(id)).unwrap();
    let again = |node: &TestNode| {
        let (entries, keys) =
            node.with_sink(|sink| (sink.entries().to_vec(), sink.keys().to_vec()));
        let node = Node::restore(key(), MemorySink::new(), time(), &entries, &keys).unwrap();
        w.now();
        node.with_stops(w.store.clone())
    };
    let restarted = again(&b);
    w.run(&restarted, Some(id)).unwrap();
    let restarted = again(&b);
    w.revoke(&a).unwrap();
    assert_eq!(w.run(&restarted, Some(id)), Err(Error::NoGrant));
    assert_eq!(w.run(&restarted, Some(id)), Err(Error::DelegationUnknown));
}

#[test]
fn a_successor_hears_of_what_was_revoked_during_the_hand_over() {
    let w = World::new();
    let (a, old, new) = (w.granted(), w.granted(), w.node());
    let to = Successor {
        identity: new.identity(),
        release: "v1.1.0".into(),
        statement_sha256: [7; 32],
    };
    let package = old.hand_over(&to).unwrap();
    w.revoke(&a).unwrap();
    new.take_over(&old.public_key(), &package).unwrap();
    assert_eq!(w.mac(&new), Err(Error::NoGrant));
}
