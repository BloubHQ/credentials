//! Calls signed with an idempotency key: a repeat is answered and never runs again, on the
//! node that ran it, after a restart and on its successor.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use engine::Error;
use engine::call::{Body, Output, SignedCall};
use engine::caller::{CallTerms, MAX_IDEMPOTENCY_KEY};
use engine::egress::{ClientIdentity, Transport};
use engine::error::TransportKind;
use engine::fields::Fields;
use engine::grant::GrantTerms;
use engine::keys::{CallerKey, DeviceKey, NodeKey, UserKey};
use engine::log::{Event, Idempotency, MemorySink};
use engine::node::{Clock, KEPT_MS, Node, Outcome, Successor};
use engine::policy::{
    Caller, Capture, Challenge, ChallengeKind, Destination, FieldSpec, Injection, Input, Method,
    Operation, Policy, Receive, Return, Send, Source, Store,
};
use engine::record::Record;
use engine::session::Pending;

/// 2026-11-25T00:00:00Z.
const NOW: u64 = 1_795_564_800_000;

#[derive(Clone)]
struct SharedClock(Arc<AtomicU64>);

impl Clock for SharedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

type TestNode = Node<MemorySink, SharedClock>;

/// A site that counts the requests it got; `fails` loses the answer after the request went out.
#[derive(Default)]
struct Site {
    sent: usize,
    fails: bool,
}

impl Transport for Site {
    fn send(
        &mut self,
        _: &Destination,
        _: Option<&ClientIdentity>,
        _: &[u8],
        _: usize,
    ) -> engine::Result<Vec<u8>> {
        self.sent += 1;
        if self.fails {
            return Err(Error::transport(TransportKind::Timeout, true));
        }
        let body = format!("{{\"n\":{}}}", self.sent);
        Ok(format!(
            "HTTP/1.1 200 X\r\nSet-Cookie: sid=session-value-{}\r\nContent-Length: {}\r\n\r\n{body}",
            self.sent,
            body.len()
        )
        .into_bytes())
    }
}

struct World {
    clock: Arc<AtomicU64>,
    node: TestNode,
    node_key: [u8; 32],
    device: DeviceKey,
    app: CallerKey,
    other: CallerKey,
    record: Record,
}

fn user() -> UserKey {
    UserKey::from_bytes(&mut [7; 32])
}

fn policy(app: &CallerKey, other: &CallerKey) -> Policy {
    let pay =
        |path: &str| Send::fixed(Method::Post, path).inject(Injection::body("pw={{password}}"));
    let site = || Destination::https("bank.example");
    let operations = ["pay", "renew", "login", "mac"];
    Policy::new()
        .with_field(FieldSpec::secret("password"))
        .with_field(FieldSpec::secret("session"))
        .with_operation(
            Operation::https("pay", site())
                .then(pay("/pay"))
                .then(Return::status().body()),
        )
        .with_operation(
            Operation::https("renew", site())
                .then(pay("/renew"))
                .then(
                    Receive::response()
                        .capture(Capture::new(Source::cookie("sid"), Store::field("session"))),
                )
                .then(Return::status()),
        )
        .with_operation(
            Operation::https("login", site())
                .then(pay("/login"))
                .then(Challenge::code(ChallengeKind::Sms, "The code", "otp"))
                .then(Send::fixed(Method::Post, "/otp").inject(Injection::body("otp={{otp}}")))
                .then(Return::status()),
        )
        .with_operation(
            Operation::derive("mac", "{{ hex(hmac_sha256(password, $input)) }}")
                .input(Input::any()),
        )
        .with_caller(Caller::new("app", app.public(), operations))
        .with_caller(Caller::new("other", other.public(), operations))
}

fn world() -> World {
    let clock = Arc::new(AtomicU64::new(NOW));
    let (device, app, other) = (
        DeviceKey::generate(),
        CallerKey::generate(),
        CallerKey::generate(),
    );
    let mut fields = Fields::new();
    for (name, value) in [
        ("password", "correct horse battery"),
        ("session", "an old session"),
    ] {
        fields.insert(name, value.as_bytes().to_vec()).unwrap();
    }
    let signed = device.sign_policy(policy(&app, &other)).unwrap();
    let record = Record::seal(&user(), "item", "alice", signed, &fields).unwrap();
    let node_key = *NodeKey::generate().to_bytes();
    let node = Node::new(
        NodeKey::from_bytes(&mut node_key.clone()),
        MemorySink::new(),
        SharedClock(clock.clone()),
    );
    let w = World {
        clock,
        node,
        node_key,
        device,
        app,
        other,
        record,
    };
    w.grant(&w.node);
    w
}

impl World {
    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn grant(&self, node: &TestNode) {
        let terms = GrantTerms::at("alice", self.now(), Duration::from_secs(10 * 24 * 3600))
            .pin(&self.record);
        node.grant(&self.device.grant(&user(), &node.identity(), terms).unwrap())
            .unwrap();
    }

    fn call(&self, node: &TestNode, operation: &str, body: Body, key: &str) -> SignedCall {
        self.app
            .sign_call_with(
                "app",
                &node.public_key(),
                self.record.clone(),
                operation,
                body,
                self.now(),
                CallTerms {
                    idempotency_key: Some(key),
                    ..CallTerms::default()
                },
            )
            .unwrap()
    }

    fn run(&self, operation: &str, key: &str, site: &mut Site) -> Outcome<Output> {
        self.node.run(
            &self.call(&self.node, operation, Body::http_fixed(), key),
            site,
        )
    }

    /// The idempotency key of each use in the log.
    fn uses(&self) -> Vec<Option<Box<Idempotency>>> {
        self.node
            .logged()
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.event {
                Event::Use { idempotency, .. } => Some(idempotency),
                _ => None,
            })
            .collect()
    }

    /// A node restarted from the log of the first.
    fn restarted(&self, node: &TestNode, key: [u8; 32]) -> TestNode {
        let (entries, keys) =
            node.with_sink(|sink| (sink.entries().to_vec(), sink.keys().to_vec()));
        Node::restore(
            NodeKey::from_bytes(&mut key.clone()),
            MemorySink::new(),
            SharedClock(self.clock.clone()),
            &entries,
            &keys,
        )
        .unwrap()
    }
}

fn body(outcome: &Outcome<Output>) -> &[u8] {
    match &outcome.result {
        Ok(Output::Http(response)) => response.body(),
        other => panic!("not a response: {other:?}"),
    }
}

#[test]
fn a_repeat_is_answered_as_the_first_and_sends_nothing() {
    let w = world();
    let mut site = Site::default();
    let first = w.run("pay", "order-1", &mut site);
    let again = w.run("pay", "order-1", &mut site);
    assert_eq!(site.sent, 1);
    assert_eq!(body(&first), b"{\"n\":1}");
    assert_eq!(first.result, again.result);
    // One entry, which names the key and the caller.
    assert_eq!(
        w.uses(),
        [Some(Box::new(Idempotency {
            key: "order-1".into(),
            caller: w.app.public(),
        }))]
    );
    // Another key is another call, and a call with none runs each time.
    assert_eq!(body(&w.run("pay", "order-2", &mut site)), b"{\"n\":2}");
    for n in 3..5 {
        let call = w
            .app
            .sign_call_at(
                "app",
                &w.node.public_key(),
                w.record.clone(),
                "pay",
                Body::http_fixed(),
                w.now(),
            )
            .unwrap();
        assert!(w.node.run(&call, &mut site).result.is_ok());
        assert_eq!(site.sent, n);
    }
}

#[test]
fn the_same_signed_call_twice_is_still_refused_as_a_replay() {
    let w = world();
    let mut site = Site::default();
    let call = w.call(&w.node, "pay", Body::http_fixed(), "order-1");
    assert!(w.node.run(&call, &mut site).result.is_ok());
    assert!(matches!(
        w.node.run(&call, &mut site).result,
        Err(Error::CallerInvalid { .. })
    ));
    assert_eq!(site.sent, 1);
}

#[test]
fn a_repeat_hands_back_the_record_whose_delivery_was_lost() {
    let w = world();
    let mut site = Site::default();
    let first = w.run("renew", "r1", &mut site).record.unwrap();
    assert!(first.generation > w.record.generation);
    // The caller never got it, so it signs with the old record, which no longer runs.
    let again = w.run("renew", "r1", &mut site);
    assert!(again.result.is_ok());
    assert_eq!(again.record, Some(first));
    assert!(matches!(
        w.run("renew", "r2", &mut site).result,
        Err(Error::RecordStale { .. })
    ));
    assert_eq!(site.sent, 1);
}

#[test]
fn a_key_names_one_call_of_one_caller() {
    let w = world();
    let mut site = Site::default();
    let mac = |input: &[u8]| {
        let call = w.call(&w.node, "mac", Body::derive(input), "k");
        w.node.run(&call, &mut Site::default()).result
    };
    let first = mac(b"a");
    assert!(first.is_ok());
    assert_eq!(mac(b"a"), first);
    assert_eq!(mac(b"b"), Err(Error::IdempotencyMismatch));
    assert_eq!(
        w.run("pay", "k", &mut site).result,
        Err(Error::IdempotencyMismatch)
    );
    assert_eq!(site.sent, 0);
    // The same key of another caller is its own.
    let call = w
        .other
        .sign_call_with(
            "other",
            &w.node.public_key(),
            w.record.clone(),
            "pay",
            Body::http_fixed(),
            w.now(),
            CallTerms {
                idempotency_key: Some("k"),
                ..CallTerms::default()
            },
        )
        .unwrap();
    assert!(w.node.run(&call, &mut site).result.is_ok());
    assert_eq!(site.sent, 1);
}

/// Sends the same call again while the first is out.
struct Impatient<'a> {
    w: &'a World,
    inner: Option<engine::Result<Output>>,
    sent: usize,
}

impl Transport for Impatient<'_> {
    fn send(
        &mut self,
        to: &Destination,
        identity: Option<&ClientIdentity>,
        wire: &[u8],
        max: usize,
    ) -> engine::Result<Vec<u8>> {
        self.sent += 1;
        let mut site = Site::default();
        self.inner = Some(self.w.run("pay", "order-1", &mut site).result);
        self.sent += site.sent;
        site.send(to, identity, wire, max)
    }
}

#[test]
fn a_repeat_of_a_running_call_does_not_run_beside_it() {
    let w = world();
    let mut site = Impatient {
        w: &w,
        inner: None,
        sent: 0,
    };
    let call = w.call(&w.node, "pay", Body::http_fixed(), "order-1");
    let first = w.node.run(&call, &mut site);
    assert_eq!(site.inner, Some(Err(Error::CallInProgress)));
    assert!(Error::CallInProgress.is_retryable());
    assert_eq!(site.sent, 1);
    // The refused repeat did not end the first: its answer is held.
    let again = w.run("pay", "order-1", &mut Site::default());
    assert_eq!(again.result, first.result);
}

#[test]
fn a_call_that_failed_before_any_act_runs_again_and_one_that_failed_after_does_not() {
    let w = world();
    let mut site = Site::default();
    // The operation takes no request of the caller: refused before anything is logged.
    let request =
        engine::request::Request::new(Method::Get, Destination::https("bank.example"), "/");
    let wrong = w.call(&w.node, "pay", Body::http(request), "order-1");
    assert!(w.node.run(&wrong, &mut site).result.is_err());
    assert_eq!(site.sent, 0);
    assert!(w.run("pay", "order-1", &mut site).result.is_ok());
    assert_eq!(site.sent, 1);

    // The request went out and its answer was lost: the payment may have been made.
    site.fails = true;
    let lost = w.run("pay", "order-2", &mut site).result;
    assert!(matches!(&lost, Err(Error::Transport(fault)) if fault.sent));
    site.fails = false;
    assert_eq!(w.run("pay", "order-2", &mut site).result, lost);
    assert_eq!(site.sent, 2);
}

#[test]
fn a_waiting_call_is_repeated_and_polled_under_keys() {
    let w = world();
    let mut site = Site::default();
    let first = w.run("login", "l1", &mut site).result;
    let Ok(Output::Pending(Pending::Challenge { id, .. })) = &first else {
        panic!("not waiting: {first:?}");
    };
    // The repeat gets the same waiting operation, not a second code by text message.
    assert_eq!(w.run("login", "l1", &mut site).result, first);
    assert_eq!((site.sent, w.node.waiting()), (1, 1));
    // Asking how it is doing settles nothing, so one key serves until it goes on.
    let resume = |site: &mut Site| {
        let call = w.call(&w.node, "login", Body::resume(*id), "l1-go");
        w.node.run(&call, site).result
    };
    assert_eq!(resume(&mut site), first);
    let code = w
        .device
        .answer_challenge(&w.node.identity(), "alice", *id, b"493817", w.now())
        .unwrap();
    w.node.answer(&code).unwrap();
    let done = resume(&mut site);
    assert!(matches!(done, Ok(Output::Http(_))), "{done:?}");
    assert_eq!(resume(&mut site), done);
    assert_eq!(site.sent, 2);
}

#[test]
fn a_repeat_after_a_restart_is_refused_not_run() {
    let w = world();
    assert!(w.run("pay", "order-1", &mut Site::default()).result.is_ok());
    let node = w.restarted(&w.node, w.node_key);
    w.clock.fetch_add(1000, Ordering::SeqCst);
    w.grant(&node);
    let mut site = Site::default();
    let repeat = |site: &mut Site, key: &str| {
        let call = w.call(&node, "pay", Body::http_fixed(), key);
        node.run(&call, site).result
    };
    assert_eq!(repeat(&mut site, "order-1"), Err(Error::CallRepeated));
    assert_eq!(site.sent, 0);
    assert!(repeat(&mut site, "order-2").is_ok());
}

#[test]
fn a_successor_does_not_run_what_its_predecessor_ran() {
    let w = world();
    let mut site = Site::default();
    assert!(w.run("pay", "order-1", &mut site).result.is_ok());
    let key = *NodeKey::generate().to_bytes();
    let next = Node::new(
        NodeKey::from_bytes(&mut key.clone()),
        MemorySink::new(),
        SharedClock(w.clock.clone()),
    );
    w.clock.fetch_add(1000, Ordering::SeqCst);
    let hand_over = w
        .node
        .hand_over(&Successor {
            identity: next.identity(),
            release: "v1.1.0".into(),
            statement_sha256: [7; 32],
        })
        .unwrap();
    next.take_over(&w.node.public_key(), &hand_over).unwrap();
    let repeat = |node: &TestNode, operation: &str, key: &str| {
        let call = w.call(node, operation, Body::http_fixed(), key);
        let mut site = Site::default();
        (node.run(&call, &mut site).result, site.sent)
    };
    assert_eq!(
        repeat(&next, "pay", "order-1"),
        (Err(Error::CallRepeated), 0)
    );
    // What the first call asked for moved too.
    assert_eq!(
        repeat(&next, "renew", "order-1"),
        (Err(Error::IdempotencyMismatch), 0)
    );
    assert_eq!(repeat(&next, "pay", "order-2").1, 1);
    // And the successor's own log holds it, for its restart.
    let restarted = w.restarted(&next, key);
    w.clock.fetch_add(1000, Ordering::SeqCst);
    w.grant(&restarted);
    assert_eq!(
        repeat(&restarted, "pay", "order-1"),
        (Err(Error::CallRepeated), 0)
    );
}

#[test]
fn a_key_is_remembered_for_its_time_and_its_answer_ends_with_the_grant() {
    let w = world();
    let mut site = Site::default();
    assert!(w.run("pay", "order-1", &mut site).result.is_ok());
    w.clock.fetch_add(KEPT_MS - 1, Ordering::SeqCst);
    assert!(w.run("pay", "order-1", &mut site).result.is_ok());
    assert_eq!(site.sent, 1);
    w.clock.fetch_add(1, Ordering::SeqCst);
    assert!(w.run("pay", "order-1", &mut site).result.is_ok());
    assert_eq!(site.sent, 2);

    w.clock.fetch_add(1, Ordering::SeqCst);
    let revocation = w
        .device
        .revoke("alice", &w.node.public_key(), w.now())
        .unwrap();
    w.node.revoke(&revocation).unwrap();
    assert_eq!(
        w.run("pay", "order-1", &mut site).result,
        Err(Error::NoGrant)
    );
    w.clock.fetch_add(1, Ordering::SeqCst);
    w.grant(&w.node);
    assert_eq!(
        w.run("pay", "order-1", &mut site).result,
        Err(Error::CallRepeated)
    );
    assert_eq!(site.sent, 2);
}

#[test]
fn the_key_is_signed_bounded_and_absent_when_unused() {
    let w = world();
    let mut site = Site::default();
    let longest = "k".repeat(MAX_IDEMPOTENCY_KEY);
    assert!(w.run("pay", &longest, &mut site).result.is_ok());
    let sign = |key: &str| {
        w.app.sign_call_with(
            "app",
            &w.node.public_key(),
            w.record.clone(),
            "pay",
            Body::http_fixed(),
            w.now(),
            CallTerms {
                idempotency_key: Some(key),
                ..CallTerms::default()
            },
        )
    };
    for bad in ["", "two words", "line\n", &format!("{longest}k")] {
        assert!(
            matches!(sign(bad), Err(Error::CallerInvalid { .. })),
            "{bad:?}"
        );
    }
    // The operator can neither change nor strip the key.
    for key in [None, Some("order-2".to_string())] {
        let mut call = sign("order-1").unwrap();
        call.auth.idempotency_key = key;
        assert!(matches!(
            w.node.run(&call, &mut site).result,
            Err(Error::CallerInvalid { .. })
        ));
    }
    assert_eq!(site.sent, 1);
    let plain = w
        .app
        .sign_call(
            "app",
            &w.node.public_key(),
            w.record.clone(),
            "pay",
            Body::http_fixed(),
        )
        .unwrap();
    assert!(
        !serde_json::to_string(&plain)
            .unwrap()
            .contains("idempotency")
    );
}
