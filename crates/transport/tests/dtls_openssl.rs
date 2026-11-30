//! DTLS against another implementation: OpenSSL's `s_server`, over UDP on loopback. Run by
//! the `dtls-interop` job of CI, where `openssl` is installed:
//!
//! ```sh
//! cargo test -p transport --test dtls_openssl -- --ignored
//! ```
//!
//! Each DTLS 1.2 suite the transport offers with an ECDSA certificate, with each group. (The
//! OpenSSL of CI, 3.5, answers with DTLS 1.2 also when the client offers 1.3; the in-process
//! tests of `tests/dtls.rs` cover 1.3 against the server side of `dimpl` itself.)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::io::{Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engine::egress::{Arrived, Stream};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls::RootCertStore;
use transport::dtls::{DtlsError, DtlsStream, Trust};
use transport::udp::Udp;

const HOST: &str = "dtls.test";

struct Server {
    child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A CA and a leaf for `HOST` (both P-256), written as DER into `dir`.
fn certificates(dir: &std::path::Path) -> Arc<RootCertStore> {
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
    std::fs::write(dir.join("leaf.der"), leaf.der()).unwrap();
    std::fs::write(dir.join("leaf.key"), key.serialize_der()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    Arc::new(roots)
}

/// `s_server` on `port` with `options` (a version flag, and maybe `-cipher`, `-groups`).
fn serve(options: &[&str], dir: &std::path::Path, port: u16) -> Server {
    let child = Command::new(std::env::var("OPENSSL").unwrap_or_else(|_| "openssl".into()))
        .arg("s_server")
        .args(options)
        .args(["-quiet", "-naccept", "1", "-accept"])
        .arg(format!("127.0.0.1:{port}"))
        .args(["-certform", "DER", "-keyform", "DER", "-cert"])
        .arg(dir.join("leaf.der"))
        .arg("-key")
        .arg(dir.join("leaf.key"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("openssl");
    Server { child }
}

/// Connects, retrying only while the server is not listening yet (the socket fails, or
/// nothing answers): any other error is the result.
fn connect(port: u16, roots: &Arc<RootCertStore>, host: &str) -> Result<DtlsStream, DtlsError> {
    let address: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let result = DtlsStream::connect(
            Box::new(Udp::connect(address).unwrap()),
            Trust::new(Arc::clone(roots), host, &[], &[]),
            Duration::from_secs(2),
            Instant::now() + Duration::from_secs(5),
        );
        match result {
            Err(e @ (DtlsError::Io | DtlsError::Timeout)) if Instant::now() < until => {
                eprintln!("retrying: {e}");
                std::thread::sleep(Duration::from_millis(200));
            }
            other => return other,
        }
    }
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A handshake with `s_server` run with `options`, then a record each way: the version taken.
fn exchange(options: &[&str], dir: &std::path::Path, roots: &Arc<RootCertStore>) -> &'static str {
    let port = free_port();
    let mut server = serve(options, dir, port);
    // What s_server prints, read as it comes: the test waits for the ping to be printed
    // rather than killing the server right after the pong.
    let printed = Arc::new(Mutex::new(Vec::new()));
    let mut out = server.child.stdout.take().unwrap();
    let reader = {
        let printed = Arc::clone(&printed);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = out.read(&mut chunk) {
                printed.lock().unwrap().extend_from_slice(&chunk[..n]);
            }
        })
    };
    let has_ping = |printed: &Mutex<Vec<u8>>| {
        printed
            .lock()
            .unwrap()
            .windows(14)
            .any(|w| w == b"ping-from-node")
    };
    let started = Instant::now();
    let mut stream = connect(port, roots, HOST)
        .unwrap_or_else(|e| panic!("{options:?}: no DTLS with s_server: {e}"));
    let version = stream.version().unwrap();
    eprintln!("{options:?}: DTLS {version} in {:?}", started.elapsed());
    // To the server: what s_server prints; from it: what it reads on its input.
    stream.write(b"ping-from-node\n").unwrap();
    let mut input = server.child.stdin.take().unwrap();
    input.write_all(b"pong-from-openssl\n").unwrap();
    input.flush().unwrap();
    let mut got = Vec::new();
    let until = Instant::now() + Duration::from_secs(5);
    while !got.windows(17).any(|w| w == b"pong-from-openssl") && Instant::now() < until {
        if let Arrived::Bytes(bytes) = stream.read_some(1024, Duration::from_millis(500)).unwrap() {
            got.extend_from_slice(&bytes);
        }
    }
    assert!(
        got.windows(17).any(|w| w == b"pong-from-openssl"),
        "{options:?}: {got:?}"
    );
    // The server may take the pong from its input before the ping from the socket.
    let until = Instant::now() + Duration::from_secs(5);
    while !has_ping(&printed) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    stream.close().unwrap();
    drop(stream);
    drop(input);
    let _ = server.child.kill();
    let _ = reader.join();
    let printed = String::from_utf8_lossy(&printed.lock().unwrap()).into_owned();
    assert!(printed.contains("ping-from-node"), "{options:?}: {printed}");
    version
}

/// The DTLS 1.2 suites and groups the transport offers with an ECDSA certificate.
const CIPHERS: [&str; 3] = [
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
];
const GROUPS: [&str; 3] = ["X25519", "P-256", "P-384"];

#[test]
#[ignore = "needs openssl; run by the dtls-interop job"]
fn records_cross_both_ways_with_openssl() {
    let dir = std::env::temp_dir().join(format!("dtls-openssl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let roots = certificates(&dir);
    // The highest version both have: 1.2, or 1.3 once the server speaks it.
    let version = exchange(&["-dtls"], &dir, &roots);
    assert!(matches!(version, "1.2" | "1.3"), "{version}");
    // DTLS 1.2, each suite with each group: the server allows only that one.
    for cipher in CIPHERS {
        for group in GROUPS {
            let version = exchange(
                &["-dtls1_2", "-cipher", cipher, "-groups", group],
                &dir,
                &roots,
            );
            assert_eq!(version, "1.2", "{cipher} {group}");
        }
    }
    // A certificate for another name is refused.
    let port = free_port();
    let _server = serve(&["-dtls"], &dir, port);
    let refused = connect(port, &roots, "other.test").map(|_| ());
    assert_eq!(
        refused,
        Err(DtlsError::Certificate),
        "dtls.test taken for other.test"
    );
    std::fs::remove_dir_all(&dir).ok();
}
