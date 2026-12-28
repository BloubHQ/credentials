//! The hand-over protocol between two nodes, and the attacks on it: a downgrade, unlisted
//! measurements, forged and replayed successor statements, a package delivered twice, a
//! grant without `allow_successor`.
//!
//! Every root here is a TEST ONLY root generated at run time (`continuity::testing`): Nitro
//! hardware, AWS and Sigstore are never reached. The paths that only real hardware takes
//! (the NSM, vsock) are not covered by these tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::time::Duration;

use attest::Measurement;
use continuity::sigstore::{self, WorkflowIdentity};
use continuity::testing::{
    TestNitro, TestSigner, TestSigstore, checks, measurement, statement_bytes,
};
use continuity::trust::TrustRoot;
use continuity::{Error, Predecessor, SignedStatement, SuccessorSide, verify_statement};
use engine::grant::GrantTerms;
use engine::keys::{DeviceKey, NodeKey, UserKey};
use engine::log::{ChainVerifier, MemorySink};
use engine::node::{Node, SystemClock};

type TestNode = Node<MemorySink, SystemClock>;

fn now() -> u64 {
    engine::node::now_ms()
}

struct Setup {
    nitro: TestNitro,
    sigstore: TestSigstore,
    v1: Measurement,
    v2: Measurement,
    old: TestNode,
    new: TestNode,
}

fn setup() -> Setup {
    Setup {
        nitro: TestNitro::new(),
        sigstore: TestSigstore::new(),
        v1: measurement("v1.0.0", 1),
        v2: measurement("v1.1.0", 20),
        old: Node::new(NodeKey::generate(), MemorySink::new(), SystemClock),
        new: Node::new(NodeKey::generate(), MemorySink::new(), SystemClock),
    }
}

fn identity() -> WorkflowIdentity {
    WorkflowIdentity::release_workflow()
}

fn grant(node: &TestNode, owner: &str, allow_successor: bool) {
    std::thread::sleep(Duration::from_millis(2));
    let device = DeviceKey::generate();
    let mut terms = GrantTerms::new(owner, Duration::from_secs(3600));
    if !allow_successor {
        terms = terms.without_successor();
    }
    node.grant(
        &device
            .grant(&UserKey::generate(), &node.identity(), terms)
            .unwrap(),
    )
    .unwrap();
}

/// Runs the four messages; `successor_runs` is the image the successor's enclave really
/// runs, `predecessor_runs` the predecessor's.
fn run(
    s: &Setup,
    signed: &SignedStatement,
    predecessor_runs: &Measurement,
    successor_runs: &Measurement,
) -> Result<engine::node::TakenOver, Error> {
    let old = Predecessor::new(checks(&s.nitro, &s.sigstore, "v1.0.0"));
    let new = SuccessorSide::new(checks(&s.nitro, &s.sigstore, "v1.1.0"));
    let challenge = old.challenge(&s.old, now())?;
    let offer = new.offer(
        &s.new,
        &s.nitro.enclave(successor_runs),
        &challenge,
        signed.into(),
        now(),
    )?;
    let package = old.hand_over(
        &s.old,
        &s.nitro.enclave(predecessor_runs),
        &offer,
        signed.into(),
        now(),
    )?;
    new.take_over(&s.new, &package, signed.into(), now())
}

#[test]
fn a_node_hands_over_to_a_signed_successor_and_one_chain_runs_across() {
    let s = setup();
    grant(&s.old, "alice", true);
    grant(&s.old, "bob", false);
    let signed = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    let taken = run(&s, &signed, &s.v1, &s.v2).unwrap();
    // Bob's grant stayed behind: he did not allow a successor.
    assert_eq!((taken.owners, taken.grants), (2, 1));
    assert!(s.old.is_handed_over());
    let mut verifier = ChainVerifier::new(s.old.public_key());
    for entry in s
        .old
        .with_sink(|k| k.entries().to_vec())
        .iter()
        .chain(s.new.with_sink(|k| k.entries().to_vec()).iter())
    {
        verifier.push(entry).unwrap();
    }
    assert_eq!(verifier.hand_overs(), 1);
    assert_eq!(verifier.node(), s.new.public_key());
}

#[test]
fn a_downgrade_is_refused_even_when_signed() {
    let s = setup();
    // A statement from v1.1.0 back to v1.0.0, signed at the tag of v1.0.0.
    let back = s.sigstore.statement(&identity(), &s.v2, &s.v1);
    assert!(matches!(
        verify_statement(&back, &s.sigstore.trust_root(), &identity()),
        Err(Error::Downgrade { .. })
    ));
    // The same release on both sides.
    let same = s.sigstore.statement(&identity(), &s.v1, &s.v1);
    assert!(matches!(
        verify_statement(&same, &s.sigstore.trust_root(), &identity()),
        Err(Error::Downgrade { .. })
    ));
    // A successor that runs an older image than the statement names: its measurements are
    // not listed.
    let signed = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    let older = measurement("v0.9.0", 9);
    assert!(matches!(
        run(&s, &signed, &s.v1, &older),
        Err(Error::Attestation(attest::Error::UnknownMeasurement))
    ));
    assert!(!s.old.is_handed_over(), "nothing was handed over");
}

#[test]
fn a_successor_with_unlisted_measurements_gets_nothing() {
    let s = setup();
    grant(&s.old, "alice", true);
    let signed = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    // The operator's own build, claiming to be v1.1.0.
    let mut own = s.v2.clone();
    own.pcr2[0] ^= 1;
    assert!(matches!(
        run(&s, &signed, &s.v1, &own),
        Err(Error::Attestation(attest::Error::UnknownMeasurement))
    ));
    assert!(!s.old.is_handed_over());
    // A debug enclave (all PCRs zero).
    let mut debug = s.v2.clone();
    debug.pcr0 = [0; 48];
    debug.pcr1 = [0; 48];
    debug.pcr2 = [0; 48];
    assert!(run(&s, &signed, &s.v1, &debug).is_err());
    assert!(!s.old.is_handed_over());
    // A predecessor that is not the release the statement names: the successor refuses the
    // package, and takes nothing.
    let s = setup();
    grant(&s.old, "alice", true);
    let signed = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    let mut fake = s.v1.clone();
    fake.pcr0[0] ^= 1;
    assert!(matches!(
        run(&s, &signed, &fake, &s.v2),
        Err(Error::Attestation(attest::Error::UnknownMeasurement))
    ));
    assert!(s.new.with_sink(|k| k.entries().is_empty()));
}

fn refused(s: &Setup, signed: &SignedStatement) -> Error {
    match verify_statement(signed, &s.sigstore.trust_root(), &identity()) {
        Err(e) => e,
        Ok(_) => panic!("a forged statement verified"),
    }
}

#[test]
fn forged_statements_are_refused() {
    let s = setup();
    let good = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    verify_statement(&good, &s.sigstore.trust_root(), &identity()).unwrap();

    // Signed under another authority (one the node does not pin).
    let elsewhere = TestSigstore::new().statement(&identity(), &s.v1, &s.v2);
    assert!(matches!(refused(&s, &elsewhere), Error::ChainUntrusted(_)));

    // The statement changed after signing: other measurements for v1.1.0.
    let mut changed = good.clone();
    let mut other = s.v2.clone();
    other.pcr1[0] ^= 1;
    changed.statement = statement_bytes(&s.v1, &other);
    assert!(matches!(refused(&s, &changed), Error::SignatureInvalid(_)));

    // Signed by someone else than the release workflow at the tag of v1.1.0.
    let bytes = statement_bytes(&s.v1, &s.v2);
    let mut signers = Vec::new();
    let base = TestSigner::release(&identity(), "v1.1.0");
    signers.push(TestSigner {
        subject: "https://github.com/BloubHQ/credentials/.github/workflows/ci.yml@refs/tags/v1.1.0"
            .into(),
        ..base.clone()
    });
    signers.push(TestSigner {
        subject: identity().subject("v1.0.0"),
        ..base.clone()
    });
    signers.push(TestSigner {
        repository: "https://github.com/someone/credentials".into(),
        ..base.clone()
    });
    signers.push(TestSigner {
        runner: "self-hosted".into(),
        ..base.clone()
    });
    signers.push(TestSigner {
        issuer: "https://accounts.google.com".into(),
        ..base.clone()
    });
    signers.push(TestSigner {
        git_ref: "refs/heads/main".into(),
        ..base.clone()
    });
    for signer in signers {
        let forged = SignedStatement {
            statement: bytes.clone(),
            bundle: s.sigstore.sign(&bytes, &signer),
            approval: None,
        };
        assert!(
            matches!(refused(&s, &forged), Error::IdentityMismatch(_)),
            "{signer:?}"
        );
    }

    // The log's promises: a signed entry timestamp, an inclusion proof and a checkpoint that
    // do not verify.
    let mut set = good.clone();
    let entry = &mut set.bundle.verification_material.tlog_entries[0];
    entry.integrated_time += 1;
    assert!(matches!(refused(&s, &set), Error::LogProofInvalid(_)));
    let mut proof = good.clone();
    let path = &mut proof.bundle.verification_material.tlog_entries[0]
        .inclusion_proof
        .hashes;
    path.swap(0, 1);
    assert!(matches!(refused(&s, &proof), Error::LogProofInvalid(_)));
    let mut note = good.clone();
    let envelope = &mut note.bundle.verification_material.tlog_entries[0]
        .inclusion_proof
        .checkpoint
        .envelope;
    *envelope = envelope.replacen("\n7\n", "\n8\n", 1);
    assert!(matches!(refused(&s, &note), Error::LogProofInvalid(_)));
    // A checkpoint signed by another log.
    let other_log = TestSigstore::new().statement(&identity(), &s.v1, &s.v2);
    let mut swapped = good.clone();
    swapped.bundle.verification_material.tlog_entries[0]
        .inclusion_proof
        .checkpoint = other_log.bundle.verification_material.tlog_entries[0]
        .inclusion_proof
        .checkpoint
        .clone();
    assert!(matches!(refused(&s, &swapped), Error::LogProofInvalid(_)));

    // The log entry of another signature.
    let mut entry = good.clone();
    let another = s
        .sigstore
        .statement(&identity(), &s.v1, &measurement("v1.2.0", 30));
    entry.bundle.verification_material.tlog_entries =
        another.bundle.verification_material.tlog_entries.clone();
    assert!(matches!(
        refused(&s, &entry),
        Error::LogEntryMismatch(_) | Error::ChainUntrusted(_)
    ));

    // No pinned root at all: nothing verifies.
    assert!(matches!(
        verify_statement(&good, &TrustRoot::default(), &identity()),
        Err(Error::TrustRootEmpty)
    ));
    // The trusted_root.json form of the same root verifies the same.
    let json = TrustRoot::from_json(s.sigstore.trusted_root_json().as_bytes()).unwrap();
    verify_statement(&good, &json, &identity()).unwrap();
    // The bundle survives its JSON form.
    let again = SignedStatement::from_files(
        &good.statement,
        &serde_json::to_vec(&good.bundle).unwrap(),
        None,
    )
    .unwrap();
    verify_statement(&again, &json, &identity()).unwrap();
    assert!(sigstore::Bundle::from_json(b"{}").is_err());
}

#[test]
fn replayed_statements_and_messages_are_refused() {
    let s = setup();
    grant(&s.old, "alice", true);
    // A real statement of an earlier hand-over (v0.9.0 to v1.0.0), replayed to the v1.0.0
    // node: it does not let v1.0.0 hand over.
    let earlier = s
        .sigstore
        .statement(&identity(), &measurement("v0.9.0", 9), &s.v1);
    verify_statement(&earlier, &s.sigstore.trust_root(), &identity()).unwrap();
    let old = Predecessor::new(checks(&s.nitro, &s.sigstore, "v1.0.0"));
    let new = SuccessorSide::new(checks(&s.nitro, &s.sigstore, "v1.1.0"));
    let challenge = old.challenge(&s.old, now()).unwrap();
    assert!(matches!(
        new.offer(
            &s.new,
            &s.nitro.enclave(&s.v2),
            &challenge,
            Some(&earlier),
            now()
        ),
        Err(Error::StatementNotForThisRelease)
    ));
    let signed = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    let offer = new
        .offer(
            &s.new,
            &s.nitro.enclave(&s.v2),
            &challenge,
            Some(&signed),
            now(),
        )
        .unwrap();
    assert!(matches!(
        old.hand_over(
            &s.old,
            &s.nitro.enclave(&s.v1),
            &offer,
            Some(&earlier),
            now()
        ),
        Err(Error::StatementNotForThisRelease)
    ));
    // The challenge was spent by that attempt: the same offer again is refused.
    assert!(matches!(
        old.hand_over(
            &s.old,
            &s.nitro.enclave(&s.v1),
            &offer,
            Some(&signed),
            now()
        ),
        Err(Error::Protocol(_))
    ));
    // An offer whose document answers an earlier challenge.
    let first = old.challenge(&s.old, now()).unwrap();
    let stale = new
        .offer(
            &s.new,
            &s.nitro.enclave(&s.v2),
            &first,
            Some(&signed),
            now(),
        )
        .unwrap();
    let _second = old.challenge(&s.old, now()).unwrap();
    assert!(matches!(
        old.hand_over(
            &s.old,
            &s.nitro.enclave(&s.v1),
            &stale,
            Some(&signed),
            now()
        ),
        Err(Error::Attestation(attest::Error::NonceMismatch))
    ));
    // A challenge answered too late.
    let late = old.challenge(&s.old, now() - 6 * 60 * 1000).unwrap();
    let offer = new
        .offer(&s.new, &s.nitro.enclave(&s.v2), &late, Some(&signed), now())
        .unwrap();
    assert!(matches!(
        old.hand_over(
            &s.old,
            &s.nitro.enclave(&s.v1),
            &offer,
            Some(&signed),
            now()
        ),
        Err(Error::Protocol(_))
    ));
    assert!(!s.old.is_handed_over());

    // A package delivered to a second successor, or twice: refused.
    let challenge = old.challenge(&s.old, now()).unwrap();
    let offer = new
        .offer(
            &s.new,
            &s.nitro.enclave(&s.v2),
            &challenge,
            Some(&signed),
            now(),
        )
        .unwrap();
    let package = old
        .hand_over(
            &s.old,
            &s.nitro.enclave(&s.v1),
            &offer,
            Some(&signed),
            now(),
        )
        .unwrap();
    new.take_over(&s.new, &package, Some(&signed), now())
        .unwrap();
    assert!(matches!(
        new.take_over(&s.new, &package, Some(&signed), now()),
        Err(Error::Protocol(_))
    ));
    let third: TestNode = Node::new(NodeKey::generate(), MemorySink::new(), SystemClock);
    let other = SuccessorSide::new(checks(&s.nitro, &s.sigstore, "v1.1.0"));
    let _ = other
        .offer(
            &third,
            &s.nitro.enclave(&s.v2),
            &challenge,
            Some(&signed),
            now(),
        )
        .unwrap();
    assert!(matches!(
        other.take_over(&third, &package, Some(&signed), now()),
        Err(Error::Attestation(attest::Error::NonceMismatch))
    ));
    // The old node, handed over, hands over again to no other node.
    let challenge = old.challenge(&s.old, now()).unwrap();
    let offer = other
        .offer(
            &third,
            &s.nitro.enclave(&s.v2),
            &challenge,
            Some(&signed),
            now(),
        )
        .unwrap();
    assert!(matches!(
        old.hand_over(
            &s.old,
            &s.nitro.enclave(&s.v1),
            &offer,
            Some(&signed),
            now()
        ),
        Err(Error::Engine(engine::Error::HandedOver))
    ));
}

#[test]
fn the_host_carries_the_messages_over_sockets_and_learns_nothing_it_can_use() {
    use continuity::wire::{Service, drive};
    use std::net::{TcpListener, TcpStream};

    let s = setup();
    grant(&s.old, "alice", true);
    let signed = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    let old = Service::new(
        &s.old,
        s.nitro.enclave(&s.v1),
        checks(&s.nitro, &s.sigstore, "v1.0.0"),
    );
    let new = Service::new(
        &s.new,
        s.nitro.enclave(&s.v2),
        checks(&s.nitro, &s.sigstore, "v1.1.0"),
    );
    let old_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let new_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (old_addr, new_addr) = (
        old_listener.local_addr().unwrap(),
        new_listener.local_addr().unwrap(),
    );
    let taken = std::thread::scope(|scope| {
        scope.spawn(|| old.serve(&mut old_listener.accept().unwrap().0).unwrap());
        scope.spawn(|| new.serve(&mut new_listener.accept().unwrap().0).unwrap());
        let mut a = TcpStream::connect(old_addr).unwrap();
        let mut b = TcpStream::connect(new_addr).unwrap();
        drive(&mut a, &mut b, Some(&signed))
    })
    .unwrap();
    assert_eq!((taken.owners, taken.grants), (1, 1));
    assert!(s.old.is_handed_over());

    // A host that swaps the roles gets refusals, not state.
    let s = setup();
    let signed = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    let old = Service::new(
        &s.old,
        s.nitro.enclave(&s.v1),
        checks(&s.nitro, &s.sigstore, "v1.0.0"),
    );
    let new = Service::new(
        &s.new,
        s.nitro.enclave(&s.v2),
        checks(&s.nitro, &s.sigstore, "v1.1.0"),
    );
    let challenge = match new.answer(continuity::wire::Request::Challenge {}, now()) {
        continuity::wire::Response::Challenge(c) => c,
        other => panic!("{other:?}"),
    };
    assert!(matches!(
        old.answer(
            continuity::wire::Request::Offer {
                challenge,
                statement: Some(signed)
            },
            now()
        ),
        continuity::wire::Response::Refused { .. }
    ));
}

#[test]
fn frames_longer_than_allowed_are_refused_before_reading() {
    use continuity::wire::{MAX_FRAME, Request, read_frame};
    let mut bytes = u32::try_from(MAX_FRAME + 1).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(b"{}");
    assert!(read_frame::<_, Request>(&mut bytes.as_slice()).is_err());
    let mut short = 10u32.to_be_bytes().to_vec();
    short.extend_from_slice(b"{}");
    assert!(read_frame::<_, Request>(&mut short.as_slice()).is_err());
    assert!(
        read_frame::<_, Request>(&mut [].as_slice())
            .unwrap()
            .is_none()
    );
}

/// Runs the four messages between two nodes of `release`, without a statement.
fn run_same(
    s: &Setup,
    predecessor_runs: &Measurement,
    successor_runs: &Measurement,
) -> Result<engine::node::TakenOver, Error> {
    let old = Predecessor::new(checks(&s.nitro, &s.sigstore, "v1.0.0"));
    let new = SuccessorSide::new(checks(&s.nitro, &s.sigstore, "v1.0.0"));
    let (old_enclave, new_enclave) = (
        s.nitro.enclave(predecessor_runs),
        s.nitro.enclave(successor_runs),
    );
    let challenge = old.challenge(&s.old, now())?;
    let offer = new.offer(&s.new, &new_enclave, &challenge, None, now())?;
    let package = old.hand_over(&s.old, &old_enclave, &offer, None, now())?;
    new.take_over(&s.new, &package, None, now())
}

#[test]
fn a_node_hands_over_to_another_node_of_its_own_image_without_a_statement() {
    use engine::log::Event;
    use sha2::{Digest, Sha256};
    let s = setup();
    grant(&s.old, "alice", true);
    grant(&s.old, "bob", false);
    let taken = run_same(&s, &s.v1, &s.v1).unwrap();
    assert_eq!((taken.owners, taken.grants), (2, 1));
    // The log names the image, computed from the published measurements alone.
    let expected: [u8; 32] =
        Sha256::digest(continuity::protocol::same_image_statement(&s.v1).unwrap()).into();
    let entries = s.old.with_sink(|k| k.entries().to_vec());
    let Some(Event::HandOver {
        statement_sha256, ..
    }) = entries
        .last()
        .and_then(|e| e.open_content())
        .map(|c| &c.event)
    else {
        panic!("the last entry is not a hand-over");
    };
    assert_eq!(**statement_sha256, expected);
}

#[test]
fn without_a_statement_another_image_gets_and_gives_nothing() {
    // Another image that claims the same release: the old node hands it nothing.
    let s = setup();
    grant(&s.old, "alice", true);
    let lying = measurement("v1.0.0", 77);
    assert!(matches!(
        run_same(&s, &s.v1, &lying),
        Err(Error::Attestation(attest::Error::UnknownMeasurement))
    ));
    assert!(!s.old.is_handed_over());

    // An old node of another image: the new node takes nothing from it.
    let old = Predecessor::new(checks(&s.nitro, &s.sigstore, "v1.0.0"));
    let new = SuccessorSide::new(checks(&s.nitro, &s.sigstore, "v1.0.0"));
    let challenge = old.challenge(&s.old, now()).unwrap();
    let offer = new
        .offer(&s.new, &s.nitro.enclave(&s.v1), &challenge, None, now())
        .unwrap();
    // A forged predecessor skips its own checks: here it borrows the image of its peer to
    // pass them, then attests what it really is.
    let mut package = old
        .hand_over(&s.old, &s.nitro.enclave(&s.v1), &offer, None, now())
        .unwrap();
    package.document = s
        .nitro
        .document(&lying, &s.old.identity().report_data(), &offer.nonce);
    assert!(matches!(
        new.take_over(&s.new, &package, None, now()),
        Err(Error::Attestation(attest::Error::UnknownMeasurement))
    ));
}

#[test]
fn debug_enclaves_of_one_image_do_not_hand_over() {
    let s = setup();
    let mut debug = measurement("v1.0.0", 1);
    (debug.pcr0, debug.pcr1, debug.pcr2) = ([0; 48], [0; 48], [0; 48]);
    assert!(matches!(
        run_same(&s, &debug, &debug),
        Err(Error::Attestation(attest::Error::DebugEnclave))
    ));
}

#[test]
fn an_offer_with_a_statement_is_not_finished_without_one() {
    let s = setup();
    let signed = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    let old = Predecessor::new(checks(&s.nitro, &s.sigstore, "v1.0.0"));
    let new = SuccessorSide::new(checks(&s.nitro, &s.sigstore, "v1.1.0"));
    let challenge = old.challenge(&s.old, now()).unwrap();
    // The new release does not offer to an old one without a statement.
    assert!(matches!(
        new.offer(&s.new, &s.nitro.enclave(&s.v2), &challenge, None, now()),
        Err(Error::Protocol(_))
    ));
    let offer = new
        .offer(
            &s.new,
            &s.nitro.enclave(&s.v2),
            &challenge,
            Some(&signed),
            now(),
        )
        .unwrap();
    let package = old
        .hand_over(
            &s.old,
            &s.nitro.enclave(&s.v1),
            &offer,
            Some(&signed),
            now(),
        )
        .unwrap();
    assert!(matches!(
        new.take_over(&s.new, &package, None, now()),
        Err(Error::Protocol(_))
    ));
}

#[test]
fn a_node_that_did_something_refuses_before_the_old_one_stops() {
    let s = setup();
    grant(&s.old, "alice", true);
    grant(&s.new, "mallory", true);
    assert!(matches!(run_same(&s, &s.v1, &s.v1), Err(Error::Engine(_))));
    assert!(!s.old.is_handed_over());
    grant(&s.old, "carol", true);
}

/// A log in memory that keeps what a standby needs, as a log in a bucket does.
#[derive(Default)]
struct Keeps(MemorySink, Vec<engine::log::Kept>);

impl engine::log::LogSink for Keeps {
    fn append(&mut self, entry: &engine::log::SignedEntry) -> engine::Result<()> {
        self.0.append(entry)
    }

    fn put_key(&mut self, key: &engine::log::KeyRecord) -> engine::Result<()> {
        self.0.put_key(key)
    }

    fn keep(&mut self, kept: &engine::log::Kept) -> engine::Result<()> {
        self.1.push(kept.clone());
        Ok(())
    }
}

fn in_bucket(key: NodeKey) -> Node<Keeps, SystemClock> {
    let bucket: engine::grant::LogBucket = "us-east-1/123456789012/logs".parse().unwrap();
    Node::new(key, Keeps::default(), SystemClock).with_log_bucket(bucket.id())
}

/// Admits a standby whose enclave runs `runs` to a node of `image`, over the frames of the
/// host, and has it called.
fn admitted(
    nitro: &TestNitro,
    node: &Node<Keeps, SystemClock>,
    image: &Measurement,
    runs: &Measurement,
) -> Result<Option<(NodeKey, engine::grant::NodeIdentity)>, Error> {
    use continuity::wire::{Service, Standby, admit, take_place};
    let sigstore = TestSigstore::new();
    let checks = |release: &str| checks(nitro, &sigstore, release);
    let lends = in_bucket(NodeKey::generate());
    let standby = Standby::new(&lends, nitro.enclave(runs), checks(&runs.release));
    let service = Service::new(node, nitro.enclave(image), checks(&image.release));
    let listener = |name| (std::net::TcpListener::bind("127.0.0.1:0").unwrap(), name);
    let ((to_node, _), (to_standby, _)) = (listener("node"), listener("standby"));
    let dial = |to: &std::net::TcpListener| {
        std::net::TcpStream::connect(to.local_addr().unwrap()).unwrap()
    };
    std::thread::scope(|scope| {
        scope.spawn(|| service.serve(&mut to_node.accept().unwrap().0));
        scope.spawn(|| {
            for _ in 0..2 {
                let _ = standby.serve(&mut to_standby.accept().unwrap().0);
            }
        });
        // Not before it follows a node.
        let early = take_place(&mut dial(&to_standby));
        assert!(matches!(early, Err(Error::Refused(_))));
        let result = admit(&mut dial(&to_node), &mut dial(&to_standby));
        assert!(!standby.is_called());
        result
    })?;
    let seat = standby.seat();
    assert!(standby.seat().is_none(), "once");
    std::thread::scope(|scope| {
        scope.spawn(|| standby.serve(&mut to_standby.accept().unwrap().0));
        take_place(&mut dial(&to_standby)).unwrap();
    });
    assert!(standby.is_called());
    Ok(seat)
}

#[test]
fn a_node_admits_a_standby_of_its_own_image_and_goes_on() {
    let nitro = TestNitro::new();
    let image = measurement("v1.0.0", 1);
    let node = in_bucket(NodeKey::generate());
    let (key, identity) = admitted(&nitro, &node, &image, &image).unwrap().unwrap();
    assert_eq!(
        (key.public(), identity),
        (node.public_key(), node.identity())
    );
    assert!(!node.is_handed_over());
    // The standby follows it.
    let device = DeviceKey::generate();
    let terms = GrantTerms::new("alice", Duration::from_secs(3600));
    std::thread::sleep(Duration::from_millis(2));
    let sealed = device.grant(&UserKey::generate(), &node.identity(), terms);
    node.grant(&sealed.unwrap()).unwrap();
    let next = in_bucket(key);
    let (entries, kept) = node.with_sink(|s| (s.0.entries().to_vec(), s.1.clone()));
    assert_eq!((entries.len(), kept.len()), (2, 2));
    next.follow(&kept, &entries).unwrap();
    assert_eq!(next.next_entry().unwrap(), 2);
}

#[test]
fn no_other_image_gets_the_key_of_a_node() {
    let nitro = TestNitro::new();
    let image = measurement("v1.0.0", 1);
    let node = in_bucket(NodeKey::generate());
    // Another build under the same name, and a newer release.
    for runs in [measurement("v1.0.0", 9), measurement("v1.1.0", 9)] {
        assert!(matches!(
            admitted(&nitro, &node, &image, &runs),
            Err(Error::Refused(_))
        ));
    }
    assert!(node.with_sink(|s| s.0.entries().is_empty() && s.1.is_empty()));
}

#[test]
fn a_node_is_closed_and_opened_over_the_link() {
    use continuity::wire::{Service, close};
    let (nitro, sigstore) = (TestNitro::new(), TestSigstore::new());
    let image = measurement("v1.0.0", 1);
    let node = in_bucket(NodeKey::generate());
    let checks = checks(&nitro, &sigstore, &image.release);
    let service = Service::new(&node, nitro.enclave(&image), checks);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..2 {
                let _ = service.serve(&mut listener.accept().unwrap().0);
            }
        });
        for closed in [true, false] {
            let mut link = std::net::TcpStream::connect(address).unwrap();
            assert_eq!(close(&mut link, closed).unwrap(), 0);
        }
    });
}

/// GitHub taken over: the workflow signed a statement to a build nobody approved.
#[test]
fn a_node_with_a_release_key_hands_over_to_an_approved_release_only() {
    use continuity::testing::TestApprover;
    let s = setup();
    grant(&s.old, "alice", true);
    let person = TestApprover::new(7);
    let good = s.sigstore.statement(&identity(), &s.v1, &s.v2);
    let with = |approval: Option<String>| SignedStatement {
        approval,
        ..good.clone()
    };
    let keyed = |release: &str| {
        let mut checks = checks(&s.nitro, &s.sigstore, release);
        checks.trust.keys = person.keys();
        checks
    };
    let refused = [
        None,
        // Of the release before, which was approved once,
        Some(person.approve(&s.v1)),
        // of the same names with other measurements,
        Some(person.approve(&measurement("v1.1.0", 9))),
        // or by somebody else.
        Some(TestApprover::new(8).approve(&s.v2)),
    ];
    let old = Predecessor::new(keyed("v1.0.0"));
    // A successor that asks for nothing, as the attacker's build would.
    let lax = SuccessorSide::new(checks(&s.nitro, &s.sigstore, "v1.1.0"));
    let strict = SuccessorSide::new(keyed("v1.1.0"));
    let (runs_old, runs_new) = (s.nitro.enclave(&s.v1), s.nitro.enclave(&s.v2));
    for approval in refused {
        let signed = with(approval);
        let challenge = old.challenge(&s.old, now()).unwrap();
        let offer = strict.offer(&s.new, &runs_new, &challenge, (&signed).into(), now());
        assert!(matches!(offer, Err(Error::NotApproved(_))));
        let offer = lax
            .offer(&s.new, &runs_new, &challenge, (&signed).into(), now())
            .unwrap();
        let package = old.hand_over(&s.old, &runs_old, &offer, (&signed).into(), now());
        assert!(matches!(package, Err(Error::NotApproved(_))));
        assert!(!s.old.is_handed_over());
    }
    // The approval travels with the statement.
    let signed = serde_json::to_vec(&with(Some(person.approve(&s.v2)))).unwrap();
    let signed: SignedStatement = serde_json::from_slice(&signed).unwrap();
    let challenge = old.challenge(&s.old, now()).unwrap();
    let offer = strict
        .offer(&s.new, &runs_new, &challenge, (&signed).into(), now())
        .unwrap();
    let package = old
        .hand_over(&s.old, &runs_old, &offer, (&signed).into(), now())
        .unwrap();
    strict
        .take_over(&s.new, &package, (&signed).into(), now())
        .unwrap();
    // One without an approval is written as before, so an older node reads it.
    let plain = serde_json::to_string(&good).unwrap();
    assert!(!plain.contains("approval"));
}
