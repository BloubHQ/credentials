//! Callers: who asks a node to use a record.
//!
//! Every call carries an [`Authorization`]: the caller signs the node, the record (owner, id,
//! generation), the operation, a digest of what it asks for ([`Payload`]), the time and a
//! random nonce. A node accepts it only from a caller the policy lists for that operation,
//! within [`MAX_SKEW_MS`] of its clock, once.

use getrandom::SysRng;
use getrandom::rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::encoding::{b64_array, canonical};
use crate::keys::{CallerKey, CallerPublicKey, NodePublicKey};
use crate::policy::Destination;
use crate::record::Record;
use crate::request::Request;
use crate::{Error, Result};

const AUTH_DOMAIN: &[u8] = b"call/v1\0";

/// The operation name a caller signs to ask for the description of a typed item. It is not a
/// token, so no operation of a policy can have it.
pub const DESCRIBE: &str = ":describe";

/// The rule of [`Error::CallerInvalid`] when the signature of a call does not verify.
pub const BAD_SIGNATURE: &str = concat!(
    "signature does not verify: sign the same record generation, operation and request ",
    "the node is given (a SignedCall keeps them together)"
);

/// A caller key no caller has, made at random once: [`Authorization::refuse`] checks against it.
static DECOY_CALLER: std::sync::LazyLock<CallerPublicKey> =
    std::sync::LazyLock::new(|| CallerKey::generate().public());

/// Largest difference between the time of an authorization and the clock of the node.
pub const MAX_SKEW_MS: u64 = 5 * 60 * 1000;

/// One exchange of the caller on an authenticated stream: bytes written, then bytes read up to
/// and including the first of the delimiters `until`.
///
/// In JSON the bytes are base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerExchange {
    /// What is written.
    #[serde(with = "crate::encoding::b64_vec")]
    pub send: Vec<u8>,
    /// The delimiters that end the read.
    #[serde(with = "crate::encoding::b64_list")]
    pub until: Vec<Vec<u8>>,
}

/// A command of the caller on a protocol connection: the name of a command rule of the
/// policy and the caller's parameters, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerCommand {
    /// The rule.
    pub name: String,
    /// The caller's parameters, one per caller parameter of the rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
}

/// A message of the caller over SMTP: the envelope and the message (headers and body, lines
/// ending in CRLF).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerMail {
    /// The envelope sender.
    pub from: String,
    /// The envelope recipients.
    pub to: Vec<String>,
    /// The message.
    #[serde(with = "crate::encoding::b64_vec")]
    pub data: Vec<u8>,
}

/// What a call asks for.
#[derive(Clone, Copy, Debug)]
pub enum Payload<'a> {
    /// An HTTP operation, with the request of the caller when it sends one.
    Http(Option<&'a Request>),
    /// A stream operation.
    Stream {
        /// Where.
        destination: &'a Destination,
        /// The exchanges.
        exchanges: &'a [CallerExchange],
    },
    /// A derivation.
    Derive(&'a [u8]),
    /// The description of a typed item.
    Describe,
    /// Goes on with the waiting operation of this id.
    Resume(&'a [u8; 16]),
    /// A WebSocket operation, with the caller's handshake request when its first send takes
    /// one.
    Socket(Option<&'a Request>),
    /// A protocol connection (SSH, a database, mail, a queue): the destination, the caller's
    /// commands and messages.
    Session {
        /// Where.
        destination: &'a Destination,
        /// The commands.
        commands: &'a [CallerCommand],
        /// The messages (SMTP).
        mail: &'a [CallerMail],
    },
}

fn part(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn request_parts(h: &mut Sha256, r: &Request) {
    part(h, r.method.as_str().as_bytes());
    part(h, r.destination.host.as_bytes());
    part(h, &r.destination.port.to_be_bytes());
    part(h, r.path.as_bytes());
    part(h, &(r.headers.len() as u64).to_be_bytes());
    for (name, value) in &r.headers {
        part(h, name.as_bytes());
        part(h, value.as_bytes());
    }
    part(h, &r.body);
}

impl Payload<'_> {
    /// SHA-256 over the parts of the payload, each prefixed by its length.
    pub fn sha256(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        match self {
            Payload::Http(None) => part(&mut h, b"http"),
            Payload::Http(Some(r)) => {
                part(&mut h, b"http-request");
                request_parts(&mut h, r);
            }
            Payload::Socket(None) => part(&mut h, b"socket"),
            Payload::Socket(Some(r)) => {
                part(&mut h, b"socket-request");
                request_parts(&mut h, r);
            }
            Payload::Stream {
                destination,
                exchanges,
            } => {
                part(&mut h, b"stream");
                part(&mut h, destination.host.as_bytes());
                part(&mut h, &destination.port.to_be_bytes());
                part(&mut h, &(exchanges.len() as u64).to_be_bytes());
                for e in *exchanges {
                    part(&mut h, &e.send);
                    part(&mut h, &(e.until.len() as u64).to_be_bytes());
                    for u in &e.until {
                        part(&mut h, u);
                    }
                }
            }
            Payload::Derive(input) => {
                part(&mut h, b"derive");
                part(&mut h, input);
            }
            Payload::Session {
                destination,
                commands,
                mail,
            } => {
                part(&mut h, b"session");
                part(&mut h, destination.host.as_bytes());
                part(&mut h, &destination.port.to_be_bytes());
                part(&mut h, &(commands.len() as u64).to_be_bytes());
                for c in *commands {
                    part(&mut h, c.name.as_bytes());
                    part(&mut h, &(c.params.len() as u64).to_be_bytes());
                    for p in &c.params {
                        part(&mut h, p.as_bytes());
                    }
                }
                part(&mut h, &(mail.len() as u64).to_be_bytes());
                for m in *mail {
                    part(&mut h, m.from.as_bytes());
                    part(&mut h, &(m.to.len() as u64).to_be_bytes());
                    for t in &m.to {
                        part(&mut h, t.as_bytes());
                    }
                    part(&mut h, &m.data);
                }
            }
            Payload::Describe => part(&mut h, b"describe"),
            Payload::Resume(id) => {
                part(&mut h, b"resume");
                part(&mut h, id.as_slice());
            }
        }
        h.finalize().into()
    }
}

/// The signature of a caller over one call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    /// The name of the caller in the policy.
    pub caller: String,
    /// When the caller signed, Unix milliseconds.
    pub time_ms: u64,
    /// Random; a node accepts each nonce once.
    #[serde(with = "b64_array")]
    pub nonce: [u8; 16],
    /// Ed25519 signature of the caller.
    #[serde(with = "b64_array")]
    pub signature: [u8; 64],
    /// The delegation the call runs under, for a caller of another owner's delegated policy
    /// ([`crate::delegation`]); absent for the owner's own callers.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::encoding::b64_option_array"
    )]
    pub delegation: Option<[u8; 16]>,
    /// Names the call for its caller: a node that ran a call of this caller on this owner
    /// with this key does not run another, but answers it as it answered the first. Absent
    /// when each call the node takes is to run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

/// What a caller may add to a call.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallTerms<'a> {
    /// [`Authorization::delegation`].
    pub delegation: Option<[u8; 16]>,
    /// [`Authorization::idempotency_key`]: 1 to [`MAX_IDEMPOTENCY_KEY`] visible ASCII
    /// characters.
    pub idempotency_key: Option<&'a str>,
}

/// The longest idempotency key, in characters.
pub const MAX_IDEMPOTENCY_KEY: usize = 128;

/// Checks the form of an idempotency key.
pub(crate) fn check_idempotency_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > MAX_IDEMPOTENCY_KEY
        || !key.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Error::CallerInvalid {
            rule: "an idempotency key is 1 to 128 visible ASCII characters",
        });
    }
    Ok(())
}

#[derive(Serialize)]
struct Body<'a> {
    node: &'a NodePublicKey,
    owner: &'a str,
    record_id: &'a str,
    generation: u64,
    operation: &'a str,
    #[serde(with = "b64_array")]
    payload: [u8; 32],
    caller: &'a str,
    time_ms: u64,
    #[serde(with = "b64_array")]
    nonce: [u8; 16],
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "crate::encoding::b64_option_array"
    )]
    delegation: Option<[u8; 16]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotency_key: Option<&'a str>,
}

/// What an authorization is about.
pub(crate) struct Call<'a> {
    pub node: &'a NodePublicKey,
    pub record: &'a Record,
    pub operation: &'a str,
    pub payload: [u8; 32],
}

impl Authorization {
    fn message(&self, call: &Call<'_>) -> Result<Vec<u8>> {
        canonical(
            AUTH_DOMAIN,
            &Body {
                node: call.node,
                owner: &call.record.owner,
                record_id: &call.record.id,
                generation: call.record.generation,
                operation: call.operation,
                payload: call.payload,
                caller: &self.caller,
                time_ms: self.time_ms,
                nonce: self.nonce,
                delegation: self.delegation,
                idempotency_key: self.idempotency_key.as_deref(),
            },
        )
    }

    pub(crate) fn verify(&self, key: &CallerPublicKey, call: &Call<'_>) -> Result<()> {
        key.verify(&self.message(call)?, &self.signature)
            .map_err(|_| Error::CallerInvalid {
                rule: BAD_SIGNATURE,
            })
    }

    /// The refusal of a call the node has no caller key to check against: it is checked
    /// against a key no caller has, so it takes the time of a wrong signature and reads as one.
    pub(crate) fn refuse(&self, call: &Call<'_>) -> Error {
        match self.verify(&DECOY_CALLER, call) {
            Err(refused) => refused,
            Ok(()) => Error::CallerInvalid {
                rule: BAD_SIGNATURE,
            },
        }
    }
}

impl CallerKey {
    /// Signs one call of the caller named `caller` to `node`: `operation` of `record` with
    /// `payload`, at `time_ms`.
    pub fn authorize(
        &self,
        caller: &str,
        node: &NodePublicKey,
        record: &Record,
        operation: &str,
        payload: &Payload<'_>,
        time_ms: u64,
    ) -> Result<Authorization> {
        let terms = CallTerms::default();
        self.authorize_with(caller, node, record, operation, payload, time_ms, terms)
    }

    /// [`CallerKey::authorize`] with `terms`, which the signature covers: the delegation the
    /// call runs under, and its idempotency key.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_with(
        &self,
        caller: &str,
        node: &NodePublicKey,
        record: &Record,
        operation: &str,
        payload: &Payload<'_>,
        time_ms: u64,
        terms: CallTerms<'_>,
    ) -> Result<Authorization> {
        if let Some(key) = terms.idempotency_key {
            check_idempotency_key(key)?;
        }
        let mut nonce = [0u8; 16];
        UnwrapErr(SysRng).fill_bytes(&mut nonce);
        let mut auth = Authorization {
            caller: caller.to_string(),
            time_ms,
            nonce,
            signature: [0; 64],
            delegation: terms.delegation,
            idempotency_key: terms.idempotency_key.map(str::to_string),
        };
        let call = Call {
            node,
            record,
            operation,
            payload: payload.sha256(),
        };
        auth.signature = self.sign(&auth.message(&call)?);
        Ok(auth)
    }
}

const FRAME_DOMAIN: &[u8] = b"frame/v1\0";

/// The message a caller signs for one frame it sends on a WebSocket call: the signature of
/// the call (which binds the node, record, operation and handshake), the frame's sequence
/// number (from 0, one more each frame), its kind and the hash of its bytes. The operator
/// between caller and node can neither inject a frame, nor reorder, replay or move one to
/// another call.
fn frame_message(call: &[u8; 64], seq: u64, binary: bool, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_DOMAIN.len() + 64 + 8 + 1 + 32);
    out.extend_from_slice(FRAME_DOMAIN);
    out.extend_from_slice(call);
    out.extend_from_slice(&seq.to_be_bytes());
    out.push(u8::from(binary));
    out.extend_from_slice(&Sha256::digest(data));
    out
}

impl CallerKey {
    /// Signs frame `seq` of the WebSocket call whose authorization is `auth`.
    pub fn sign_frame(
        &self,
        auth: &Authorization,
        seq: u64,
        binary: bool,
        data: &[u8],
    ) -> [u8; 64] {
        self.sign(&frame_message(&auth.signature, seq, binary, data))
    }
}

impl Authorization {
    pub(crate) fn verify_frame(
        &self,
        key: &CallerPublicKey,
        seq: u64,
        binary: bool,
        data: &[u8],
        signature: &[u8; 64],
    ) -> Result<()> {
        key.verify(
            &frame_message(&self.signature, seq, binary, data),
            signature,
        )
        .map_err(|_| Error::FrameRefused {
            rule: "frame signature does not verify",
        })
    }
}
