//! What one owner may hold of a node at once: past its share a call is refused and not run,
//! and the other owners go on.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use engine::Error;
use engine::call::{Body, Output, SignedCall};
use engine::egress::{ClientIdentity, Transport};
use engine::fields::Fields;
use engine::grant::GrantTerms;
use engine::keys::{CallerKey, DeviceKey, NodeKey, UserKey};
use engine::log::MemorySink;
use engine::node::{Node, Shares, SystemClock};
use engine::policy::{
    Caller, Destination, FieldSpec, Injection, Method, Operation, Policy, Return, Send,
};
use engine::record::Record;

type TestNode = Node<MemorySink, SystemClock>;

struct Owner {
    app: CallerKey,
    device: DeviceKey,
    record: Record,
}

fn owner(node: &TestNode, name: &str) -> Owner {
    let (app, device, user) = (
        CallerKey::generate(),
        DeviceKey::generate(),
        UserKey::generate(),
    );
    let policy = Policy::new()
        .with_field(FieldSpec::secret("token"))
        .with_operation(
            Operation::https("act", Destination::https("api.example"))
                .then(Send::fixed(Method::Get, "/").inject(Injection::header("X-Key", "{{token}}")))
                .then(Return::status()),
        )
        .with_caller(Caller::new("app", app.public(), ["act"]));
    let mut fields = Fields::new();
    fields
        .insert("token", b"a token of the test".to_vec())
        .unwrap();
    let signed = device.sign_policy(policy).unwrap();
    let record = Record::seal(&user, "item", name, signed, &fields).unwrap();
    let terms = GrantTerms::new(name, Duration::from_secs(3600)).pin(&record);
    node.grant(&device.grant(&user, &node.identity(), terms).unwrap())
        .unwrap();
    Owner {
        app,
        device,
        record,
    }
}

impl Owner {
    fn call(&self, node: &TestNode) -> SignedCall {
        let record = self.record.clone();
        self.app
            .sign_call("app", &node.public_key(), record, "act", Body::http_fixed())
            .unwrap()
    }
}

/// A site that answers only after the calls of `then` ran beside it, one inside the other.
struct Beside<'a> {
    node: &'a TestNode,
    then: Vec<SignedCall>,
    results: Vec<engine::Result<Output>>,
}

impl Transport for Beside<'_> {
    fn send(
        &mut self,
        _: &Destination,
        _: Option<&ClientIdentity>,
        _: &[u8],
        _: usize,
    ) -> engine::Result<Vec<u8>> {
        if let Some(call) = self.then.pop() {
            let result = self.node.run(&call, self).result;
            self.results.push(result);
        }
        Ok(b"HTTP/1.1 204 X\r\n\r\n".to_vec())
    }
}

#[test]
fn an_owner_past_its_share_is_refused_and_others_run() {
    let node = Node::new(NodeKey::generate(), MemorySink::new(), SystemClock).with_shares(Shares {
        calls: 2,
        ..Shares::default()
    });
    let (alice, bob) = (owner(&node, "alice"), owner(&node, "bob"));
    // Taken from the end: alice's second call, then bob's inside it, then alice's third.
    let mut site = Beside {
        node: &node,
        then: vec![alice.call(&node), bob.call(&node), alice.call(&node)],
        results: Vec::new(),
    };
    let entries = |n: &TestNode| n.with_sink(|sink| sink.entries().len());
    let before = entries(&node);
    assert!(node.run(&alice.call(&node), &mut site).result.is_ok());
    let [third, bobs, second] = site.results.as_slice() else {
        panic!("three calls ran inside");
    };
    assert_eq!(third, &Err(Error::CallsFull));
    assert!(Error::CallsFull.is_retryable());
    assert!(bobs.is_ok() && second.is_ok());
    // The refused call logged nothing; each of the others one use and one end.
    let logged = entries(&node) - before;
    // Ended calls gave their places back.
    site.results.clear();
    assert!(node.run(&alice.call(&node), &mut site).result.is_ok());
    assert_eq!(logged, 3 * (entries(&node) - before - logged));
}

#[test]
fn a_call_that_does_not_verify_takes_no_share() {
    let node = Node::new(NodeKey::generate(), MemorySink::new(), SystemClock).with_shares(Shares {
        calls: 0,
        ..Shares::default()
    });
    let alice = owner(&node, "alice");
    let mut forged = alice.call(&node);
    forged.auth.time_ms += 1;
    let mut site = Beside {
        node: &node,
        then: Vec::new(),
        results: Vec::new(),
    };
    // Told apart from a full share, which only a call of the owner's caller learns.
    assert!(matches!(
        node.run(&forged, &mut site).result,
        Err(Error::CallerInvalid { .. })
    ));
    assert_eq!(
        node.run(&alice.call(&node), &mut site).result,
        Err(Error::CallsFull)
    );
}

#[test]
fn only_calls_an_owners_caller_signed_wait_and_each_owner_has_its_share() {
    let node = Node::new(NodeKey::generate(), MemorySink::new(), SystemClock).with_shares(Shares {
        waiting: 100,
        ..Shares::default()
    });
    let (alice, bob) = (owner(&node, "alice"), owner(&node, "bob"));
    let first = node.wait(&alice.call(&node), 60).unwrap();
    let full = node.wait(&alice.call(&node), 41);
    assert_eq!(full.err(), Some(Error::CallsFull));
    let second = node.wait(&alice.call(&node), 40).unwrap();
    // The share of another owner is its own.
    let _bob = node.wait(&bob.call(&node), 100).unwrap();
    drop(first);
    let _third = node.wait(&alice.call(&node), 60).unwrap();
    drop(second);

    // Nobody else uses up the share of an owner: not with another key,
    let mut forged = alice.call(&node);
    forged.auth = bob.call(&node).auth;
    let refused = node.wait(&forged, 1).err();
    assert!(matches!(refused, Some(Error::CallerInvalid { .. })));
    // not with a policy of its own under the owner's name,
    let elsewhere = Node::new(NodeKey::generate(), MemorySink::new(), SystemClock);
    let mallory = owner(&elsewhere, "alice");
    let refused = node.wait(&mallory.call(&node), 1).err();
    assert_eq!(refused, Some(Error::PolicySignature));
    // and not with a call that ran.
    let ran = alice.call(&node);
    let mut site = Beside {
        node: &node,
        then: Vec::new(),
        results: Vec::new(),
    };
    // Waiting spends nothing: the call still runs.
    drop(node.wait(&ran, 1).unwrap());
    node.run(&ran, &mut site).result.unwrap();
    let refused = node.wait(&ran, 1).err();
    assert!(matches!(refused, Some(Error::CallerInvalid { .. })));
}

#[test]
fn an_owner_past_its_volume_is_refused_and_the_others_and_its_devices_are_not() {
    let node = Node::new(NodeKey::generate(), MemorySink::new(), SystemClock).with_shares(Shares {
        entries: 1,
        ..Shares::default()
    });
    let (alice, bob) = (owner(&node, "alice"), owner(&node, "bob"));
    let mut site = Beside {
        node: &node,
        then: Vec::new(),
        results: Vec::new(),
    };
    // Five minutes of one per second; each call counts one and writes two entries.
    let mut ran = 0;
    let refused = loop {
        match node.run(&alice.call(&node), &mut site).result {
            Ok(_) => ran += 1,
            Err(e) => break e,
        }
        assert!(ran < 200, "never refused");
    };
    assert_eq!(refused, Error::RateLimited);
    // The seconds the test itself took are regained.
    assert!((100..110).contains(&ran), "{ran}");
    node.run(&bob.call(&node), &mut site).result.unwrap();
    // Taking back is never refused.
    let now = engine::node::now_ms();
    node.revoke(
        &alice
            .device
            .revoke("alice", &node.public_key(), now)
            .unwrap(),
    )
    .unwrap();
}
