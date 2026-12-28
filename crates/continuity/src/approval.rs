//! The approval of a release: a second signature, by a key kept away from GitHub.
//!
//! The signature of the release workflow shows that GitHub ran the workflow of this repository
//! at a tag. Whoever takes over the account that may push the tag gets that signature for any
//! code. So a person approves each release too, with an OpenSSH key of theirs:
//!
//! ```sh
//! ssh-keygen -Y sign -f release-key -n credentials-release   # what `credentials release approve` runs
//! ```
//!
//! signs the [`message`] of the measurements: the release, its commit and PCR0, PCR1 and PCR2.
//! The public keys are compiled in ([`ReleaseKeys::production`]), so they are part of the
//! measured image of a node and of the client library. One approval serves the measurements of
//! a release and every successor statement to it.

use attest::Measurement;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

use crate::release::Version;
use crate::{Error, Result};

/// What the signature is for, as `ssh-keygen -n` takes it: one made for anything else, such as
/// a git commit, approves nothing.
pub const NAMESPACE: &str = "credentials-release";
/// The largest approval read, in bytes: some 300 are used.
pub const MAX_APPROVAL_LEN: usize = 4 * 1024;

const COMPILED_KEYS: &str = include_str!("../trust/release_keys");
const KEY_TYPE: &[u8] = b"ssh-ed25519";
const MAGIC: &[u8; 6] = b"SSHSIG";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";

/// The public keys whose approval counts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseKeys(Vec<VerifyingKey>);

impl ReleaseKeys {
    /// The keys compiled into this build (`crates/continuity/trust/release_keys`).
    pub fn production() -> Result<Self> {
        Self::from_lines(COMPILED_KEYS)
    }

    /// Reads public keys as OpenSSH writes them, one a line. Lines that are empty or start with
    /// `#` say nothing; any other line that is no Ed25519 key fails, so a typing error does not
    /// turn the check off.
    pub fn from_lines(text: &str) -> Result<Self> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                key(line).ok_or(Error::TrustRootInvalid(
                    "a release key is no ssh-ed25519 key",
                ))
            })
            .collect::<Result<_>>()
            .map(Self)
    }

    /// Whether there is no key: then no approval is asked for.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Checks that one of the keys approved the release of `measurement`. `approval` is what
    /// `ssh-keygen -Y sign` wrote for its [`message`].
    pub fn check(&self, measurement: &Measurement, approval: Option<&str>) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        let approval = approval.ok_or(Error::NotApproved("no approval of the release is given"))?;
        let signed = SshSignature::read(approval).ok_or(Error::NotApproved(
            "not an OpenSSH signature of an Ed25519 key",
        ))?;
        if !self.0.contains(&signed.key) {
            return Err(Error::NotApproved(
                "the key is no release key of this build",
            ));
        }
        let message = message(measurement)?;
        signed
            .key
            .verify_strict(&signed.covers(message.as_bytes()), &signed.signature)
            .map_err(|_| Error::NotApproved("the signature is not one of this release"))
    }
}

/// What a person signs to approve a release.
pub fn message(measurement: &Measurement) -> Result<String> {
    Version::parse(&measurement.release)?;
    let commit = measurement
        .git_commit
        .as_deref()
        .filter(|c| matches!(c.len(), 40 | 64) && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(Error::NotApproved("the measurements name no commit"))?;
    let [pcr0, pcr1, pcr2] =
        [&measurement.pcr0, &measurement.pcr1, &measurement.pcr2].map(|pcr| attest::to_hex(pcr));
    Ok(format!(
        "credentials release approval v1\nrelease {}\ncommit {commit}\npcr0 {pcr0}\npcr1 {pcr1}\npcr2 {pcr2}\n",
        measurement.release
    ))
}

/// A signature in the format of OpenSSH (`PROTOCOL.sshsig`).
struct SshSignature {
    key: VerifyingKey,
    sha512: bool,
    signature: Signature,
}

impl SshSignature {
    /// `None` unless it is one of an Ed25519 key in [`NAMESPACE`], with nothing after it.
    fn read(armored: &str) -> Option<Self> {
        if armored.len() > MAX_APPROVAL_LEN {
            return None;
        }
        let body = armored.trim().strip_prefix(BEGIN)?.strip_suffix(END)?;
        let body: String = body.split_ascii_whitespace().collect();
        let bytes = STANDARD.decode(body).ok()?;
        let mut rest = bytes
            .strip_prefix(MAGIC)?
            .strip_prefix(&1u32.to_be_bytes())?;
        let key = key_blob(string(&mut rest)?)?;
        let (namespace, reserved) = (string(&mut rest)?, string(&mut rest)?);
        let hash = string(&mut rest)?;
        let mut signature = string(&mut rest)?;
        if namespace != NAMESPACE.as_bytes() || !reserved.is_empty() || !rest.is_empty() {
            return None;
        }
        let kind = string(&mut signature)?;
        let value = string(&mut signature)?;
        if kind != KEY_TYPE || !signature.is_empty() {
            return None;
        }
        Some(Self {
            key,
            sha512: match hash {
                b"sha512" => true,
                b"sha256" => false,
                _ => return None,
            },
            signature: Signature::from_slice(value).ok()?,
        })
    }

    /// The bytes the key signed when it signed `message`.
    fn covers(&self, message: &[u8]) -> Vec<u8> {
        let (name, hash): (&[u8], Vec<u8>) = if self.sha512 {
            (b"sha512", Sha512::digest(message).to_vec())
        } else {
            (b"sha256", Sha256::digest(message).to_vec())
        };
        let mut out = MAGIC.to_vec();
        for part in [NAMESPACE.as_bytes(), b"", name, &hash] {
            put_string(&mut out, part);
        }
        out
    }
}

/// The next length-prefixed string of `rest`.
fn string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, after) = rest.split_first_chunk::<4>()?;
    let (value, after) = after.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)?;
    *rest = after;
    Some(value)
}

pub(crate) fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
}

fn key_blob(mut blob: &[u8]) -> Option<VerifyingKey> {
    let kind = string(&mut blob)?;
    let key = string(&mut blob)?;
    if kind != KEY_TYPE || !blob.is_empty() {
        return None;
    }
    VerifyingKey::from_bytes(key.try_into().ok()?).ok()
}

/// A line `ssh-ed25519 <base64> [comment]`.
fn key(line: &str) -> Option<VerifyingKey> {
    let mut parts = line.split_ascii_whitespace();
    if parts.next()?.as_bytes() != KEY_TYPE {
        return None;
    }
    key_blob(&STANDARD.decode(parts.next()?).ok()?)
}

/// Reads an approval and a list of keys, for the fuzz target.
pub(crate) fn fuzz(text: &str) {
    if let Some(signed) = SshSignature::read(text) {
        let _ = signed.covers(b"");
    }
    let _ = ReleaseKeys::from_lines(text);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    // Made with OpenSSH 10.3 (`ssh-keygen -t ed25519`, `ssh-keygen -Y sign`) by a key that was
    // thrown away.
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMTgwvjrUXdaZukU2IB0Ru2F7jLCIK7ZPxc2yfox6q0U test only";
    const SIGNED: &str = "-----BEGIN SSH SIGNATURE-----\n\
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgxODC+OtRd1pm6RTYgHRG7YXuMs\n\
Igrtk/FzbJ+jHqrRQAAAATY3JlZGVudGlhbHMtcmVsZWFzZQAAAAAAAAAGc2hhNTEyAAAA\n\
UwAAAAtzc2gtZWQyNTUxOQAAAEBXPR0VALz5QOEeJ8dVFWrw0EVE21GfXABGU3RsvDBCcX\n\
XfQNs4WiwjwyLqIoljHJ5YCjskZR9LHFz7kup3IwoE\n\
-----END SSH SIGNATURE-----\n\
";
    const SIGNED_SHA256: &str = "-----BEGIN SSH SIGNATURE-----\n\
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgxODC+OtRd1pm6RTYgHRG7YXuMs\n\
Igrtk/FzbJ+jHqrRQAAAATY3JlZGVudGlhbHMtcmVsZWFzZQAAAAAAAAAGc2hhMjU2AAAA\n\
UwAAAAtzc2gtZWQyNTUxOQAAAEDLhnVLb0xNFePHKtr0DH+kf2Bn9/2Snn8jnCi9fCSRYz\n\
xAkg5G+0Tuz5C41JLhN6m3tGyVrxJb9RKpw5+m9CsN\n\
-----END SSH SIGNATURE-----\n\
";
    const SIGNED_FOR_GIT: &str = "-----BEGIN SSH SIGNATURE-----\n\
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgxODC+OtRd1pm6RTYgHRG7YXuMs\n\
Igrtk/FzbJ+jHqrRQAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5\n\
AAAAQDZ1pnuWu5kqGRmbVPAuHaKZO57yO5CP8aKtswsTcptRElRTWQiirZAJuOXha9Sdkq\n\
Vl9KMctXxWRhQVt0xGOQY=\n\
-----END SSH SIGNATURE-----\n\
";
    const SIGNED_BY_ECDSA: &str = "-----BEGIN SSH SIGNATURE-----\n\
U1NIU0lHAAAAAQAAAGgAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAAhuaXN0cDI1NgAAAE\n\
EEM6tEVEcnzfQj/EoHKjrDwUcYaakVCzcdEk2Pr9TLLh+Y7WlDSeyPb8Js7Xhrc2LWCU6z\n\
LYh2y6eL8EWOqdfkhQAAABNjcmVkZW50aWFscy1yZWxlYXNlAAAAAAAAAAZzaGE1MTIAAA\n\
BjAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAABIAAAAIFovjD6AC5n9GzHNu0+TYZiYWCKz\n\
0wJs5n0X/eHOeWaOAAAAIC4TPg4ZMdlsfT+0Go8OH05bBDFBRCV74t4CSgRLOqW0\n\
-----END SSH SIGNATURE-----\n\
";
    const ECDSA_KEY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDOrRFRHJ830I/xKByo6w8FHGGmpFQs3HRJNj6/Uyy4fmO1pQ0nsj2/CbO14a3Ni1glOsy2Idsuni/BFjqnX5IU= x";

    fn measurement() -> Measurement {
        Measurement {
            release: "v1.0.0".into(),
            git_commit: Some("01".repeat(20)),
            pcr0: [1; 48],
            pcr1: [2; 48],
            pcr2: [3; 48],
        }
    }

    fn refusal(keys: &ReleaseKeys, measurement: &Measurement, approval: &str) -> String {
        keys.check(measurement, Some(approval))
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn what_openssh_signed_approves_that_release_only() {
        let keys = ReleaseKeys::from_lines(KEY).unwrap();
        for approval in [SIGNED, SIGNED_SHA256] {
            keys.check(&measurement(), Some(approval)).unwrap();
            // As a Windows editor saves it.
            let crlf = approval.replace('\n', "\r\n");
            keys.check(&measurement(), Some(&crlf)).unwrap();
        }
        let good = measurement();
        let others = [
            Measurement {
                release: "v1.0.1".into(),
                ..good.clone()
            },
            Measurement {
                git_commit: Some("02".repeat(20)),
                ..good.clone()
            },
            Measurement {
                pcr0: [9; 48],
                ..good.clone()
            },
            Measurement {
                pcr1: [9; 48],
                ..good.clone()
            },
            Measurement {
                pcr2: [9; 48],
                ..good.clone()
            },
        ];
        for other in &others {
            assert!(refusal(&keys, other, SIGNED).contains("not one of this release"));
        }
        for commit in [
            None,
            Some("01".into()),
            Some(format!("{}\n", "01".repeat(19) + "0")),
        ] {
            let unnamed = Measurement {
                git_commit: commit,
                ..good.clone()
            };
            assert!(refusal(&keys, &unnamed, SIGNED).contains("no commit"));
        }
        assert!(keys.check(&good, None).is_err());
    }

    #[test]
    fn signatures_for_something_else_or_by_someone_else_approve_nothing() {
        let keys = ReleaseKeys::from_lines(KEY).unwrap();
        for approval in [SIGNED_FOR_GIT, SIGNED_BY_ECDSA, "", KEY] {
            assert!(refusal(&keys, &measurement(), approval).contains("not an OpenSSH"));
        }
        let long = format!("{SIGNED}{}", "\n".repeat(MAX_APPROVAL_LEN));
        assert!(refusal(&keys, &measurement(), &long).contains("not an OpenSSH"));
        // Every bit of it counts.
        let body: String = SIGNED.lines().filter(|l| !l.starts_with('-')).collect();
        let bytes = STANDARD.decode(body).unwrap();
        for at in 0..bytes.len() {
            let mut changed = bytes.clone();
            if let Some(byte) = changed.get_mut(at) {
                *byte ^= 1;
            }
            let armored = format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(&changed));
            refusal(&keys, &measurement(), &armored);
        }
        for cut in [bytes.len() - 1, 10, 0] {
            let part = bytes.get(..cut).unwrap();
            let armored = format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(part));
            refusal(&keys, &measurement(), &armored);
        }
        let more = [bytes.as_slice(), b"x"].concat();
        let armored = format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(more));
        refusal(&keys, &measurement(), &armored);
    }

    #[test]
    fn a_list_with_a_line_that_is_no_key_is_refused() {
        assert!(
            ReleaseKeys::from_lines("# none yet\n\n")
                .unwrap()
                .is_empty()
        );
        let two = format!("# main\n{KEY}\n\n  {KEY}\n");
        assert_eq!(ReleaseKeys::from_lines(&two).unwrap().0.len(), 2);
        let cut = KEY.get(..40).unwrap();
        for bad in [ECDSA_KEY, cut, "ssh-ed25519", "key"] {
            assert!(ReleaseKeys::from_lines(bad).is_err(), "{bad}");
        }
        // Without a key nothing is asked for.
        ReleaseKeys::default().check(&measurement(), None).unwrap();
    }

    #[test]
    fn the_compiled_keys_parse() {
        ReleaseKeys::production().unwrap();
    }
}
