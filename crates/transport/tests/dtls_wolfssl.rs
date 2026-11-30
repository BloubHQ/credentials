//! DTLS 1.3 against another implementation: wolfSSL's example server, over UDP on loopback.
//! Run by the `dtls-interop` job of CI, which builds wolfSSL with DTLS 1.3 and names the server
//! in `WOLFSSL_SERVER`:
//!
//! ```sh
//! WOLFSSL_SERVER=/path/to/wolfssl/examples/server/server \
//!     cargo test -p transport --test dtls_wolfssl -- --ignored
//! ```
//!
//! Each DTLS 1.3 suite the transport offers, with an ECDSA certificate: a handshake and a
//! record each way; and a certificate for another name, refused. (OpenSSL, in
//! `tests/dtls_openssl.rs`, answers with DTLS 1.2 only.)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engine::egress::{Arrived, Stream};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::RootCertStore;
use transport::dtls::{DtlsError, DtlsStream, Trust};
use transport::udp::{DatagramSocket, Udp};

const HOST: &str = "dtls.test";
/// What the example server answers to the first record it reads.
const REPLY: &[u8] = b"I hear you fa shizzle!";

struct Server {
    child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A CA and a leaf for `HOST` (both P-256), written as PEM into `dir`.
fn certificates(dir: &Path) -> Arc<RootCertStore> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(
        params,
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
    )
    .unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec![HOST.to_string()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    std::fs::write(dir.join("leaf.pem"), pem("CERTIFICATE", leaf.der())).unwrap();
    std::fs::write(
        dir.join("leaf-key.pem"),
        pem("PRIVATE KEY", &key.serialize_der()),
    )
    .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    Arc::new(roots)
}

/// `der` as PEM with the label `label`: standard base64, 64 characters a line.
fn pem(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                b64.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn server_path() -> PathBuf {
    PathBuf::from(std::env::var("WOLFSSL_SERVER").expect("WOLFSSL_SERVER"))
}

/// The wolfSSL tree the server was built in (`<root>/examples/server/server`). The server
/// runs there: it looks for the tree from its working directory, and exits without it.
fn wolfssl_root() -> PathBuf {
    let path = server_path();
    path.ancestors()
        .nth(3)
        .expect("WOLFSSL_SERVER is <root>/examples/server/server")
        .to_path_buf()
}

/// The example server on `port`, DTLS 1.3 only, with `options` (the suites, maybe a group);
/// returns once it is listening (it writes its ready file then).
fn serve(options: &[&str], dir: &Path, port: u16) -> Server {
    let ready = dir.join(format!("ready-{port}"));
    let _ = std::fs::remove_file(&ready);
    let child = Command::new(server_path())
        .current_dir(wolfssl_root())
        .args(["-u", "-v", "4", "-d"])
        .args(options)
        .arg("-p")
        .arg(port.to_string())
        .arg("-c")
        .arg(dir.join("leaf.pem"))
        .arg("-k")
        .arg(dir.join("leaf-key.pem"))
        .arg("-R")
        .arg(&ready)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("wolfSSL example server");
    let mut server = Server { child };
    let until = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        let exited = server.child.try_wait().ok().flatten();
        if exited.is_some() || Instant::now() >= until {
            panic!(
                "the server did not get ready ({exited:?}):\n{}",
                output(&mut server)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    server
}

/// The ClientHellos a socket sent, by `message_seq` (0, then 1 after a HelloRetryRequest;
/// a retransmission repeats a number), with the groups of their key shares.
type Seen = Arc<Mutex<BTreeMap<u16, Vec<u16>>>>;

/// A socket that notes every ClientHello it sends.
struct Hellos {
    udp: Udp,
    seen: Seen,
}

/// The groups of the key shares of a whole (unfragmented) ClientHello body.
fn key_share_groups(hello: &[u8]) -> Vec<u16> {
    let u16_at = |at: usize| -> Option<usize> {
        Some(usize::from(u16::from_be_bytes([
            *hello.get(at)?,
            *hello.get(at + 1)?,
        ])))
    };
    // Version, random, then the session id and the cookie (one length byte each), the suites
    // (two), the compression methods (one), and the extensions (two).
    let mut at = 2 + 32;
    for width in [1, 1, 2, 1] {
        let length = if width == 1 {
            hello.get(at).map(|b| usize::from(*b))
        } else {
            u16_at(at)
        };
        let Some(length) = length else {
            return Vec::new();
        };
        at += width + length;
    }
    let mut groups = Vec::new();
    let Some(total) = u16_at(at) else {
        return groups;
    };
    let mut ext = at + 2;
    let end = ext + total;
    while ext + 4 <= end {
        let (Some(kind), Some(length)) = (u16_at(ext), u16_at(ext + 2)) else {
            break;
        };
        if kind == 51 {
            // key_share: a two-byte list length, then group, length, key.
            let mut share = ext + 6;
            while let (Some(group), Some(key)) = (u16_at(share), u16_at(share + 2)) {
                if share + 4 + key > ext + 4 + length {
                    break;
                }
                groups.push(u16::try_from(group).unwrap());
                share += 4 + key;
            }
        }
        ext += 4 + length;
    }
    groups
}

impl DatagramSocket for Hellos {
    fn send(&mut self, datagram: &[u8]) -> std::io::Result<()> {
        // Plaintext records (a 13-byte header) of handshakes (22) whose message is a whole
        // ClientHello (1): a 12-byte handshake header with message_seq at 4..6, fragment
        // offset 0 and fragment length the message length.
        let mut at = 0;
        while let Some(record) = datagram.get(at..at + 13) {
            // Past the plaintext records (content types 20 to 25), the rest is encrypted.
            if !(20..=25).contains(&record[0]) {
                break;
            }
            let length = usize::from(u16::from_be_bytes([record[11], record[12]]));
            let body = datagram.get(at + 13..at + 13 + length).unwrap_or_default();
            if record[0] == 22 && body.first() == Some(&1) && body.len() >= 12 {
                let seq = u16::from_be_bytes([body[4], body[5]]);
                let whole = body[6..9] == [0, 0, 0] && body[1..4] == body[9..12];
                let groups = if whole {
                    key_share_groups(&body[12..])
                } else {
                    Vec::new()
                };
                self.seen.lock().unwrap().insert(seq, groups);
            }
            at += 13 + length;
        }
        self.udp.send(datagram)
    }

    fn recv(&mut self, wait: Duration) -> std::io::Result<Option<Vec<u8>>> {
        self.udp.recv(wait)
    }
}

fn connect(port: u16, roots: &Arc<RootCertStore>, host: &str) -> Result<DtlsStream, DtlsError> {
    connect_noting(port, roots, host, &Arc::default())
}

fn connect_noting(
    port: u16,
    roots: &Arc<RootCertStore>,
    host: &str,
    seen: &Seen,
) -> Result<DtlsStream, DtlsError> {
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    DtlsStream::connect(
        Box::new(Hellos {
            udp: Udp::connect(address).unwrap(),
            seen: Arc::clone(seen),
        }),
        Trust::new(Arc::clone(roots), host, &[], &[]),
        Duration::from_secs(2),
        Instant::now() + Duration::from_secs(10),
    )
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn output(server: &mut Server) -> String {
    let _ = server.child.kill();
    let _ = server.child.wait();
    let mut printed = String::new();
    if let Some(mut out) = server.child.stdout.take() {
        out.read_to_string(&mut printed).unwrap();
    }
    if let Some(mut err) = server.child.stderr.take() {
        err.read_to_string(&mut printed).unwrap();
    }
    printed
}

/// A handshake with the server run with `options`, then a record each way. Returns the key
/// share groups of each ClientHello the node sent, in order.
fn exchange(options: &[&str], dir: &Path, roots: &Arc<RootCertStore>) -> Vec<Vec<u16>> {
    let suite = options.join(" ");
    let port = free_port();
    let mut server = serve(options, dir, port);
    let started = Instant::now();
    let seen: Seen = Arc::default();
    let mut stream = match connect_noting(port, roots, HOST, &seen) {
        Ok(stream) => stream,
        Err(e) => panic!(
            "{suite}: no DTLS with wolfSSL: {e}\n{}",
            output(&mut server)
        ),
    };
    let version = stream.version().unwrap();
    let hellos: Vec<Vec<u16>> = seen.lock().unwrap().values().cloned().collect();
    eprintln!(
        "{suite}: DTLS {version} in {:?}, ClientHello key shares {hellos:04x?}",
        started.elapsed()
    );
    assert_eq!(version, "1.3", "{suite}");
    stream.write(b"ping-from-node").unwrap();
    let mut got = Vec::new();
    let until = Instant::now() + Duration::from_secs(5);
    while !got.windows(REPLY.len()).any(|w| w == REPLY) && Instant::now() < until {
        match stream.read_some(1024, Duration::from_millis(500)).unwrap() {
            Arrived::Bytes(bytes) => got.extend_from_slice(&bytes),
            Arrived::End => break,
            Arrived::Nothing => {}
        }
    }
    assert!(
        got.windows(REPLY.len()).any(|w| w == REPLY),
        "{suite}: {got:?}"
    );
    let _ = stream.close();
    drop(stream);
    let printed = output(&mut server);
    assert!(
        printed.contains("Client message: ping-from-node"),
        "{suite}: {printed}"
    );
    hellos
}

/// DTLS 1.3 suites by IANA code point and wolfSSL's name.
const SUITES: [(u16, &str); 3] = [
    (0x1301, "TLS13-AES128-GCM-SHA256"),
    (0x1302, "TLS13-AES256-GCM-SHA384"),
    (0x1303, "TLS13-CHACHA20-POLY1305-SHA256"),
];

#[test]
fn the_suites_tested_are_the_ones_the_transport_offers() {
    let tested: Vec<u16> = SUITES.iter().map(|(code, _)| *code).collect();
    assert_eq!(tested, transport::dtls::dtls13_suites());
}

#[test]
#[ignore = "needs a wolfSSL example server built with DTLS 1.3; run by the dtls-interop job"]
fn records_cross_both_ways_with_wolfssl_over_dtls13() {
    let dir = std::env::temp_dir().join(format!("dtls-wolfssl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let roots = certificates(&dir);
    // The server answers every first ClientHello with a HelloRetryRequest carrying a cookie
    // (measured: two ClientHellos in every case); the node keeps its X25519 share.
    const X25519: u16 = 0x001d;
    const P256: u16 = 0x0017;
    for (_, suite) in SUITES {
        let hellos = exchange(&["-l", suite], &dir, &roots);
        assert_eq!(hellos.last(), Some(&vec![X25519]), "{suite}");
    }
    let all = SUITES.map(|(_, name)| name).join(":");
    // The server takes P-256 only: the node's first key share is X25519, so this is a
    // HelloRetryRequest, with its cookie and the transcript restarted from a message hash.
    // Seen in the ClientHellos, not inferred from the time: the retry asked for P-256.
    assert_eq!(
        exchange(&["-l", &all, "-Y"], &dir, &roots),
        [vec![X25519], vec![P256]],
        "the HelloRetryRequest did not switch the group"
    );
    // A certificate for another name is refused.
    let port = free_port();
    let _server = serve(&["-l", &all], &dir, port);
    let refused = connect(port, &roots, "other.test").map(|_| ());
    assert_eq!(
        refused,
        Err(DtlsError::Certificate),
        "dtls.test taken for other.test"
    );
    std::fs::remove_dir_all(&dir).ok();
}
