//! The write-ahead log.
//!
//! Every act of a node (a grant, a use of a value, an update of a record) is an entry that the
//! node signs and chains to the entry before it. The node performs the act only after its
//! [`LogSink`] confirmed the entry: the act needs a [`Confirmed`], and only [`Log::commit`]
//! makes one, after the sink returned `Ok`.
//!
//! An entry has a public part ([`Public`]: its position, time, an owner tag, a
//! retention class and the hash of its body), which the node signs and the chain runs over,
//! and a body ([`Content`]: the owner, record, caller and act), sealed under a log key of the
//! owner that the sink keeps apart from the chain ([`KeyRecord`]). Deleting a body, or the
//! key of an owner, makes what it held unreadable in that store while the chain still
//! verifies; a copy of the key made before still opens it, and [`Log::resume`] refuses a log
//! with an entry it cannot open.
//!
//! The body also chains each entry to the previous entry of the same owner (`owner_prev`), so
//! an owner can verify its own entries without the entries of other owners
//! ([`Log::owner_entries`], [`verify_owner_chain`]). A [`SignedHead`] fixes the head of the
//! chain at a point in time: given to owners or published, it makes a cut tail visible.
//!
//! ```compile_fail
//! // A confirmation cannot be made outside this module.
//! let _ = engine::log::Confirmed { seq: 0 };
//! ```

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use getrandom::SysRng;
use getrandom::rand_core::{Rng as _, UnwrapErr};
use zeroize::Zeroizing;

use crate::encoding::{b64_array, b64_vec, canonical};
use crate::grant::{NodeIdentity, RecordPin};
use crate::keys::{CallerPublicKey, DevicePublicKey, NodeKey, NodePublicKey, UserKey};
use crate::policy::Method;
use crate::secret::Secret;
use crate::{Error, Result};

const ENTRY_DOMAIN: &[u8] = b"entry/v3\0";
const HASH_DOMAIN: &[u8] = b"entry-hash/v3\0";
const BODY_DOMAIN: &[u8] = b"entry-body/v1\0";
const HEAD_DOMAIN: &[u8] = b"head/v1\0";
const KEY_WRAP_INFO: &[u8] = b"log-key-wrap/v1\0";
const TAG_KEY_INFO: &[u8] = b"log-tag/v1\0";
/// Length of the owner tag of an entry.
pub const TAG_LEN: usize = 16;
const BODY_KEY_INFO: &[u8] = b"log-body/v1\0";

/// What an entry records, inside its sealed [`Content`]. The details of a use (where it
/// went, what was sent) are sealed once more, to the owner ([`SealedDetail`]): the node reads
/// which record was used, when, by which caller and for which operation, but not where or
/// with what.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    /// The node took the user key of the owner until `expires_ms`.
    Grant {
        /// End of the grant, Unix milliseconds.
        expires_ms: u64,
        /// The device that signed the grant.
        device: DevicePublicKey,
        /// When the device made the grant.
        issued_ms: u64,
        /// The record generations the grant pinned.
        pins: Vec<RecordPin>,
        /// How the node finds what the owner takes back at other nodes, sealed under the
        /// node's own state key; absent on a node that shares no store.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stops: Option<Box<SealedDetail>>,
    },
    /// A known device endorsed another device.
    Device {
        /// The added device.
        device: DevicePublicKey,
        /// When the endorsement was made.
        issued_ms: u64,
    },
    /// A known device withdrew another device.
    Retire {
        /// The withdrawn device.
        device: DevicePublicKey,
        /// When the retirement was made.
        issued_ms: u64,
        /// The device that signed it; absent in entries of nodes that did not say so.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<DevicePublicKey>,
        /// The number of the [stop](crate::stops) that told every node of it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop: Option<u64>,
    },
    /// The node erased the user key of the owner, as a device of the owner signed.
    Revoke {
        /// When the device made the revocation.
        issued_ms: u64,
        /// The device that signed it.
        device: DevicePublicKey,
        /// The number of the [stop](crate::stops) that told every node of it. The device may
        /// have signed it for another node.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop: Option<u64>,
    },
    /// The owner pinned the lowest generation of a record.
    Pin {
        /// The lowest generation accepted.
        generation: u64,
    },
    /// The node sent one request that carries the value of a record (one step of an HTTP
    /// operation).
    Use {
        /// The operation.
        operation: String,
        /// The generation of the record.
        generation: u64,
        /// [`Detail::Use`], sealed to the owner.
        detail: SealedDetail,
        /// The idempotency key of the call, when it has one: a repeat of the call writes no
        /// entry, a second run would write another with the same key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency: Option<Box<Idempotency>>,
    },
    /// The node opened one connection for a stream operation.
    Stream {
        /// The operation.
        operation: String,
        /// The generation of the record.
        generation: u64,
        /// [`Detail::Stream`], sealed to the owner.
        detail: SealedDetail,
        /// The idempotency key of the call, when it has one: a repeat of the call writes no
        /// entry, a second run would write another with the same key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency: Option<Box<Idempotency>>,
    },
    /// The node rendered a derivation and handed the output back.
    Derive {
        /// The operation.
        operation: String,
        /// The generation of the record.
        generation: u64,
        /// [`Detail::Derive`], sealed to the owner.
        detail: SealedDetail,
        /// The idempotency key of the call, when it has one: a repeat of the call writes no
        /// entry, a second run would write another with the same key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency: Option<Box<Idempotency>>,
    },
    /// The node told a caller the public fields and masked projections of a typed item.
    Describe {
        /// The generation of the record.
        generation: u64,
    },
    /// The node sealed the record again with values an operation captured.
    Update {
        /// The operation.
        operation: String,
        /// The new generation.
        generation: u64,
        /// The fields that changed.
        fields: Vec<String>,
    },
    /// A device of the owner answered a challenge an operation waited for. The code is never
    /// written anywhere.
    Answer {
        /// The operation that waited.
        operation: String,
        /// The device that answered.
        device: DevicePublicKey,
    },
    /// A device of the owner approved the summary of an operation that waited.
    Approve {
        /// The operation.
        operation: String,
        /// The generation of the record.
        generation: u64,
        /// The device that approved.
        device: DevicePublicKey,
        /// The SHA-256 of the summary it approved.
        #[serde(with = "b64_array")]
        summary_sha256: [u8; 32],
    },
    /// A device of the owner set the spending limits of the record, sealed so only this node
    /// reads them.
    Limits {
        /// When the device signed them.
        issued_ms: u64,
        /// The device.
        device: DevicePublicKey,
        /// The rules, sealed under the node's own state key.
        sealed: SealedDetail,
    },
    /// The node counted a payment of the record against its spending limits; the amount and
    /// the merchant are sealed so only this node reads them.
    Spend {
        /// The operation that pays.
        operation: String,
        /// The generation of the record.
        generation: u64,
        /// The payment, sealed under the node's own state key.
        sealed: SealedDetail,
    },
    /// A device of the owner delegated the record to another owner's callers (written under
    /// the owner of the record). The delegated policy and the keys are sealed so only this
    /// node reads them.
    Delegate {
        /// The delegation.
        #[serde(with = "b64_array")]
        id: [u8; 16],
        /// The other owner.
        delegate: String,
        /// 0, or the waiting period of emergency access.
        wait_ms: u64,
        /// When it ends.
        expires_ms: u64,
        /// When the device signed it.
        issued_ms: u64,
        /// The device.
        device: Box<DevicePublicKey>,
        /// The signed delegation, sealed under the node's own state key.
        sealed: Box<SealedDetail>,
    },
    /// Another owner delegated one of its records to this owner's callers (written under the
    /// delegate).
    Delegated {
        /// The delegation.
        #[serde(with = "b64_array")]
        id: [u8; 16],
        /// The owner of the record.
        from: String,
        /// The record.
        record_id: String,
        /// 0, or the waiting period of emergency access.
        wait_ms: u64,
        /// When it ends.
        expires_ms: u64,
    },
    /// A delegate's caller asked for emergency access: it opens at `opens_ms` unless a device
    /// of the owner cancels it. Written under both owners.
    AccessRequest {
        /// The delegation.
        #[serde(with = "b64_array")]
        id: [u8; 16],
        /// When the access opens.
        opens_ms: u64,
    },
    /// A device of the owner cancelled the open request of emergency access, or revoked the
    /// delegation. Written under both owners.
    Undelegate {
        /// The delegation.
        #[serde(with = "b64_array")]
        id: [u8; 16],
        /// True when the delegation ended; false when only the request was cancelled.
        revoke: bool,
        /// When the device signed it.
        issued_ms: u64,
        /// The device.
        device: DevicePublicKey,
    },
    /// The node handed a vended credential to the caller: it is valid until `expires_ms`.
    Vend {
        /// The operation.
        operation: String,
        /// The generation of the record.
        generation: u64,
        /// When the credential ends, as the node read it.
        expires_ms: u64,
    },
    /// The node handed its grants, devices, floors and limits over to its successor, sealed
    /// to the successor's key, and stopped: the last entry of its chain. The next entry of the
    /// chain is the successor's [`Event::Continue`], signed by `successor.log_key`.
    HandOver {
        /// The successor: the node the package is sealed to and that continues the chain.
        successor: Box<NodeIdentity>,
        /// The release the successor runs, as its successor statement names it.
        release: String,
        /// SHA-256 of the successor statement the hand-over was checked against.
        #[serde(with = "crate::encoding::b64_box_array")]
        statement_sha256: Box<[u8; 32]>,
        /// SHA-256 of the sealed package ([`crate::node::HandOver::package_sha256`]).
        #[serde(with = "crate::encoding::b64_box_array")]
        package_sha256: Box<[u8; 32]>,
        /// Owners whose devices, floors and limits the package carries.
        owners: u64,
        /// Grants (user keys) the package carries: those whose owners allowed a successor.
        grants: u64,
    },
    /// The first entry of a node that took over from a predecessor: it chains to the
    /// predecessor's [`Event::HandOver`] entry, so one chain runs across both nodes.
    Continue {
        /// The log key of the predecessor.
        predecessor: NodePublicKey,
        /// Owners taken over.
        owners: u64,
        /// Grants taken over.
        grants: u64,
    },
    /// What a successor took over for one owner from its predecessor (boxed: the largest
    /// event, and a rare one).
    Carry(Box<Carried>),
    /// The node admitted a standby: an enclave of its own image that holds the key of the node
    /// and may take its place ([`crate::node::Node::admit_standby`]).
    Standby {
        /// The keys the standby attested, not those it signs entries with.
        standby: Box<NodeIdentity>,
    },
    /// A standby took the place of the node: this entry and the next ones are its, signed with
    /// the same key.
    TookPlace {
        /// The standby, as its [`Event::Standby`] entry names it.
        standby: Box<NodeIdentity>,
    },
    /// How the act of an earlier entry ended.
    Done {
        /// The sequence number of the act.
        of: u64,
        /// The HTTP status, when there was a response.
        status: Option<u16>,
        /// True when the result went back to the caller.
        ok: bool,
    },
    /// How a connection that stayed open (a WebSocket, a streamed response) ended, with what
    /// went each way: the one entry after the one that opened it.
    Closed {
        /// The sequence number of the entry that opened it.
        of: u64,
        /// The HTTP status of the handshake or the response.
        status: Option<u16>,
        /// True when it ended normally (either side closed, the response ended).
        ok: bool,
        /// Why it ended, as a fixed word (`server`, `caller`, `idle`, `duration`, `bytes`,
        /// `refused`, `reflection`, `error`; for a browser fill `navigated`, `submitted`,
        /// `refused` or `limit`).
        reason: String,
        /// Messages (or body parts) and bytes sent to the server after the opening request.
        to_server: (u64, u64),
        /// Messages (or body parts) and bytes handed to the caller.
        to_caller: (u64, u64),
        /// How long it was open, in milliseconds.
        duration_ms: u64,
    },
}

/// The idempotency key a caller signed with its call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Idempotency {
    /// The key, as the caller chose it.
    pub key: String,
    /// The caller; another caller's call with the same key is another call.
    pub caller: CallerPublicKey,
}

/// What a successor took over for one owner: the content of [`Event::Carry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carried {
    /// The devices the predecessor knew for the owner.
    pub devices: Vec<DevicePublicKey>,
    /// The devices the owner withdrew.
    pub retired: Vec<DevicePublicKey>,
    /// The issue time of the owner's last grant, revocation or device change.
    pub issued_ms: u64,
    /// The lowest generation of each record of the owner (the predecessor's floors).
    pub pins: Vec<RecordPin>,
    /// The end of the grant taken over, if the owner allowed it to move.
    pub grant_expires_ms: Option<u64>,
    /// The spending limits and counted payments of each record, sealed under this node's own
    /// state key.
    pub limits: Vec<CarriedLimits>,
    /// The recent calls with an idempotency key: a repeat of one does not run here either.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<CarriedCall>,
    /// How the node finds what the owner takes back at other nodes, sealed as in a grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stops: Option<Box<SealedDetail>>,
}

/// A call with an idempotency key that ran on the predecessor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarriedCall {
    /// SHA-256 of the owner, the caller's public key and the idempotency key.
    #[serde(with = "b64_array")]
    pub call_sha256: [u8; 32],
    /// SHA-256 of what the call asked for, if the predecessor knew it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::encoding::b64_option_array"
    )]
    pub asked_sha256: Option<[u8; 32]>,
    /// Until when it is remembered, Unix milliseconds.
    pub until_ms: u64,
}

/// The spending limits of one record a successor took over, sealed so only it reads them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarriedLimits {
    /// The record.
    pub record_id: String,
    /// The rules and the counted payments, sealed under the node's own state key.
    pub sealed: SealedDetail,
}

/// Where a use went and what it carried, readable by the owner only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum Detail {
    /// One request.
    Use {
        /// Method.
        method: Method,
        /// Destination host.
        host: String,
        /// Destination port.
        port: u16,
        /// Path and query before injections (without the value).
        path: String,
        /// SHA-256 of the request body before injections.
        #[serde(with = "b64_array")]
        body_sha256: [u8; 32],
        /// Length of the request body before injections.
        body_len: u64,
    },
    /// One connection.
    Stream {
        /// Destination host.
        host: String,
        /// Destination port.
        port: u16,
        /// SHA-256 over the sends of the caller, each prefixed by its length (u32,
        /// big-endian).
        #[serde(with = "b64_array")]
        sends_sha256: [u8; 32],
        /// Number of exchanges of the caller.
        exchanges: u32,
    },
    /// One derivation.
    Derive {
        /// SHA-256 of the input.
        #[serde(with = "b64_array")]
        input_sha256: [u8; 32],
        /// Length of the input.
        input_len: u64,
    },
}

/// A [`Detail`] encrypted with ChaCha20-Poly1305 under a key derived from the user key of the
/// owner, bound to the owner and the record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedDetail {
    /// Random nonce.
    #[serde(with = "b64_array")]
    pub nonce: [u8; 12],
    /// Ciphertext and tag.
    #[serde(with = "b64_vec")]
    pub ct: Vec<u8>,
}

const DETAIL_KEY_INFO: &[u8] = b"log-detail/v1\0";

/// The key log details of an owner are sealed under: HKDF-SHA256 of the user key.
pub(crate) fn detail_key(user_key: &UserKey) -> Result<Secret<[u8; 32]>> {
    let mut key = Secret::new([0u8; 32]);
    hkdf::Hkdf::<Sha256>::new(None, user_key.bytes())
        .expand(DETAIL_KEY_INFO, key.expose_mut().as_mut_slice())
        .map_err(|_| Error::KeyInvalid)?;
    Ok(key)
}

fn detail_cipher(key: &Secret<[u8; 32]>) -> Result<ChaCha20Poly1305> {
    ChaCha20Poly1305::new_from_slice(key.expose().as_slice()).map_err(|_| Error::KeyInvalid)
}

fn detail_aad(owner: &str, record_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(owner.len() + record_id.len() + 1);
    aad.extend_from_slice(owner.as_bytes());
    aad.push(0);
    aad.extend_from_slice(record_id.as_bytes());
    aad
}

impl Detail {
    /// Seals the detail of a use of `record_id` of `owner`, under the owner's detail key
    /// (from the user key, or carried by a delegation).
    pub(crate) fn seal(
        &self,
        keys: &crate::delegation::RecordKeys,
        owner: &str,
        record_id: &str,
    ) -> Result<SealedDetail> {
        use chacha20poly1305::aead::{Aead, Payload};
        let plain = serde_json::to_vec(self).map_err(|_| Error::Encoding)?;
        use chacha20poly1305::aead::Generate as _;
        let nonce: [u8; 12] = Nonce::generate().into();
        let ct = detail_cipher(&keys.detail)?
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: &detail_aad(owner, record_id),
                },
            )
            .map_err(|_| Error::Encoding)?;
        Ok(SealedDetail { nonce, ct })
    }
}

/// The detail of `entry`, for its owner. `None` for an entry without one.
pub fn open_detail(user_key: &UserKey, entry: &Entry) -> Result<Option<Detail>> {
    use chacha20poly1305::aead::{Aead, Payload};
    let sealed = match &entry.event {
        Event::Use { detail, .. } | Event::Stream { detail, .. } | Event::Derive { detail, .. } => {
            detail
        }
        _ => return Ok(None),
    };
    let plain = detail_cipher(&detail_key(user_key)?)?
        .decrypt(
            &Nonce::from(sealed.nonce),
            Payload {
                msg: &sealed.ct,
                aad: &detail_aad(&entry.owner, &entry.record_id),
            },
        )
        .map_err(|_| Error::RecordOpen)?;
    serde_json::from_slice(&plain)
        .map(Some)
        .map_err(|_| Error::Encoding)
}

/// One log entry, as the node and the owner read it: the public part of a [`SignedEntry`]
/// together with its opened [`Content`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Position in the chain of the node, from 0.
    pub seq: u64,
    /// Hash of the entry before; all zeros for the first.
    #[serde(with = "b64_array")]
    pub prev: [u8; 32],
    /// Hash of the previous entry of the same owner; all zeros for its first.
    #[serde(with = "b64_array")]
    pub owner_prev: [u8; 32],
    /// Time of the entry, Unix milliseconds; never less than the time before it.
    pub time_ms: u64,
    /// The owner; empty for an entry of the node itself (a hand-over, a continue).
    pub owner: String,
    /// The record, or empty.
    pub record_id: String,
    /// The caller, or empty.
    pub caller: String,
    /// The act.
    pub event: Event,
}

/// What the chain commits to: an entry without its owner, record, caller and act. A
/// verifier checks the whole chain from these alone, so the content of an entry can be
/// erased while the chain still verifies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Public {
    /// Position in the chain of the node, from 0.
    pub seq: u64,
    /// Hash of the entry before; all zeros for the first.
    #[serde(with = "b64_array")]
    pub prev: [u8; 32],
    /// Time of the entry, Unix milliseconds; never less than the time before it.
    pub time_ms: u64,
    /// The owner, blinded: HMAC-SHA256 (first 16 bytes) of the owner's entry count before
    /// this entry, under a tag key derived from the owner's log key. Two entries of one owner
    /// do not look alike, and once the owner's log key is deleted nobody can link them. Empty
    /// for an entry of the node itself.
    #[serde(with = "b64_vec")]
    pub tag: Vec<u8>,
    /// The retention class of the entry, a word the operator defines.
    pub class: String,
    /// SHA-256 of the [`Body`] (its ciphertext, nonce included, when sealed).
    #[serde(with = "b64_array")]
    pub body_sha256: [u8; 32],
}

/// The owner, record, caller and act of an entry, and the link to the owner's previous
/// entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Content {
    /// Hash of the previous entry of the same owner; all zeros for its first.
    #[serde(with = "b64_array")]
    pub owner_prev: [u8; 32],
    /// The owner; empty for an entry of the node itself.
    pub owner: String,
    /// The record, or empty.
    pub record_id: String,
    /// The caller, or empty.
    pub caller: String,
    /// The act.
    pub event: Event,
}

/// The content of an entry as stored: sealed under the owner's log key, or open for an
/// entry of the node itself (a hand-over and a continue, which a verifier must read).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    /// [`Content`], encrypted under a key derived from the owner's log key and the sequence
    /// number.
    Sealed(SealedDetail),
    /// [`Content`] of an entry of the node itself, in the clear.
    Open(Box<Content>),
}

/// An entry as the sink stores it: the public part, the signature of the node over it, and
/// the body, which is `None` once erased.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEntry {
    /// The public part.
    pub public: Public,
    /// Ed25519 signature of the node over the canonical bytes of the public part.
    #[serde(with = "b64_array")]
    pub signature: [u8; 64],
    /// The body; `None` once the operator deleted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
}

fn body_sha256(body: &Body) -> Result<[u8; 32]> {
    Ok(Sha256::digest(canonical(BODY_DOMAIN, body)?).into())
}

impl SignedEntry {
    /// The sequence number.
    pub fn seq(&self) -> u64 {
        self.public.seq
    }

    /// The hash the next entry chains to.
    pub fn hash(&self) -> Result<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(canonical(HASH_DOMAIN, &self.public)?);
        hasher.update(self.signature);
        Ok(hasher.finalize().into())
    }

    /// Verifies the signature of `node` over the public part, and that the body, when
    /// present, is the one the public part names.
    pub fn verify(&self, node: &NodePublicKey) -> Result<()> {
        node.verify(&canonical(ENTRY_DOMAIN, &self.public)?, &self.signature)?;
        match &self.body {
            Some(body) if body_sha256(body)? != self.public.body_sha256 => {
                Err(Error::EntrySignature {
                    seq: self.public.seq,
                })
            }
            _ => Ok(()),
        }
    }

    /// The content of an entry of the node itself; `None` for an owner's entry (sealed) or
    /// an erased one.
    pub fn open_content(&self) -> Option<&Content> {
        match &self.body {
            Some(Body::Open(content)) => Some(content),
            _ => None,
        }
    }

    /// True once the body was deleted.
    pub fn is_erased(&self) -> bool {
        self.body.is_none()
    }

    /// The same entry without its body: what remains after the operator deleted it.
    pub fn erased(&self) -> Self {
        Self {
            public: self.public.clone(),
            signature: self.signature,
            body: None,
        }
    }
}

fn entry_of(public: &Public, content: Content) -> Entry {
    Entry {
        seq: public.seq,
        prev: public.prev,
        owner_prev: content.owner_prev,
        time_ms: public.time_ms,
        owner: content.owner,
        record_id: content.record_id,
        caller: content.caller,
        event: content.event,
    }
}

/// The key an owner's log entries are sealed under, kept by the sink outside the chain
/// ([`LogSink::put_key`]). It is wrapped under a key only the node holds. Deleting it makes
/// every entry of the owner unreadable in that store while the chain still verifies; a copy
/// of the record made before still opens them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    /// The key id: [`Log::key_id`] names it, to delete the record.
    #[serde(with = "b64_array")]
    pub kid: [u8; 12],
    /// The owner and the key, sealed under the node's key wrapping key.
    pub sealed: SealedDetail,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyContent {
    owner: String,
    #[serde(with = "b64_array")]
    key: [u8; 32],
}

impl Drop for KeyContent {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

const COPY_KEY_INFO: &[u8] = b"log-owner-copy/v1\0";
const COPY_NAME_INFO: &[u8] = b"log-owner-copy-name/v1\0";

/// An owner's log key, sealed to the owner: a key derived from the user key opens it, so the
/// owner reads its entries when the node, which holds the other copy ([`KeyRecord`]), is gone.
/// A store that cannot delete it keeps the owner's entries readable to whoever holds the user
/// key, and to nobody else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerCopy {
    /// What the owner finds the copy by ([`OwnerCopy::name_for`]); it tells nobody else whose
    /// it is.
    #[serde(with = "b64_array")]
    pub name: [u8; 32],
    /// The owner and the key.
    pub sealed: SealedDetail,
}

impl OwnerCopy {
    /// The name of the copy a node keeps for the owner of `user_key`.
    pub fn name_for(user_key: &UserKey, node: &NodePublicKey) -> Result<[u8; 32]> {
        let node = node.to_b64();
        Ok(*hkdf(user_key.bytes(), &[COPY_NAME_INFO, node.as_bytes()])?.expose())
    }

    fn seal(user_key: &UserKey, node: &NodePublicKey, owner: &str, key: &OwnerKey) -> Result<Self> {
        use chacha20poly1305::aead::{Aead, Generate as _, Payload};
        let name = Self::name_for(user_key, node)?;
        let plain = Zeroizing::new(
            serde_json::to_vec(&KeyContent {
                owner: owner.to_string(),
                key: *key.key.expose(),
            })
            .map_err(|_| Error::Encoding)?,
        );
        let nonce: [u8; 12] = Nonce::generate().into();
        let ct = detail_cipher(&hkdf(user_key.bytes(), &[COPY_KEY_INFO])?)?
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: &name,
                },
            )
            .map_err(|_| Error::Encoding)?;
        Ok(Self {
            name,
            sealed: SealedDetail { nonce, ct },
        })
    }

    /// Opens the copy `node` made for the owner of `user_key`.
    pub fn open(&self, user_key: &UserKey, node: &NodePublicKey) -> Result<OwnerReader> {
        use chacha20poly1305::aead::{Aead, Payload};
        if self.name != Self::name_for(user_key, node)? {
            return Err(Error::RecordOpen);
        }
        let plain = Zeroizing::new(
            detail_cipher(&hkdf(user_key.bytes(), &[COPY_KEY_INFO])?)?
                .decrypt(
                    &Nonce::from(self.sealed.nonce),
                    Payload {
                        msg: &self.sealed.ct,
                        aad: &self.name,
                    },
                )
                .map_err(|_| Error::RecordOpen)?,
        );
        let content: KeyContent = serde_json::from_slice(&plain).map_err(|_| Error::Encoding)?;
        let key = OwnerKey::new([0; 12], Secret::new(content.key))?;
        Ok(OwnerReader {
            owner: content.owner.clone(),
            keys: HashMap::from([(content.owner.clone(), key)]),
        })
    }
}

/// Reads one owner's entries of a log without its node ([`OwnerCopy::open`]).
pub struct OwnerReader {
    owner: String,
    keys: HashMap<String, OwnerKey>,
}

impl OwnerReader {
    /// The owner.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// The owner's entries among `entries` (all of the node's, from its first), as
    /// [`Log::owner_entries`] hands them out. Check `entries` with [`ChainVerifier`] against a
    /// [`SignedHead`] first: a cut tail is not visible here.
    pub fn owner_entries(&self, entries: &[SignedEntry]) -> Result<Vec<OwnerEntry>> {
        owner_entries(&self.keys, entries, &self.owner)
    }
}

fn owner_entries(
    keys: &HashMap<String, OwnerKey>,
    entries: &[SignedEntry],
    owner: &str,
) -> Result<Vec<OwnerEntry>> {
    let mut walk = Walk::new(keys)?;
    let mut out = Vec::new();
    for signed in entries {
        if let Found::Owner(of, key, _) = walk.find(signed)?
            && of == owner
            && signed.body.is_some()
        {
            out.push(OwnerEntry {
                entry: signed.clone(),
                key: *key.entry_key(signed.public.seq)?.expose(),
            });
        }
    }
    Ok(out)
}

struct OwnerKey {
    kid: [u8; 12],
    key: Secret<[u8; 32]>,
    /// The key of the owner's tags, derived from `key`.
    tag: Secret<[u8; 32]>,
    /// The number of the owner's entries in the chain so far: the input of the next tag.
    next: u64,
    /// The names of the [`OwnerCopy`]s the sink stored: one, until the owner's user key
    /// changes.
    copies: Vec<[u8; 32]>,
}

/// The keys of the log of a node: the key wrapping key (from the node key), and the log key
/// of each owner.
struct LogKeys {
    wrap: Secret<[u8; 32]>,
    by_owner: HashMap<String, OwnerKey>,
}

fn hkdf(ikm: &[u8], info: &[&[u8]]) -> Result<Secret<[u8; 32]>> {
    let mut key = Secret::new([0u8; 32]);
    hkdf::Hkdf::<Sha256>::new(None, ikm)
        .expand_multi_info(info, key.expose_mut().as_mut_slice())
        .map_err(|_| Error::KeyInvalid)?;
    Ok(key)
}

fn body_aad(seq: u64, tag: &[u8]) -> Vec<u8> {
    let mut aad = seq.to_be_bytes().to_vec();
    aad.extend_from_slice(tag);
    aad
}

impl OwnerKey {
    fn new(kid: [u8; 12], key: Secret<[u8; 32]>) -> Result<Self> {
        let tag = hkdf(key.expose().as_slice(), &[TAG_KEY_INFO])?;
        Ok(Self {
            kid,
            key,
            tag,
            next: 0,
            copies: Vec::new(),
        })
    }

    /// The tag of the owner's entry number `n` (from 0).
    fn tag(&self, n: u64) -> Result<[u8; TAG_LEN]> {
        use hmac::{KeyInit as _, Mac as _};
        let mut mac = hmac::Hmac::<Sha256>::new_from_slice(self.tag.expose().as_slice())
            .map_err(|_| Error::KeyInvalid)?;
        mac.update(&n.to_be_bytes());
        let full: [u8; 32] = mac.finalize().into_bytes().into();
        let mut tag = [0u8; TAG_LEN];
        for (to, from) in tag.iter_mut().zip(full) {
            *to = from;
        }
        Ok(tag)
    }

    /// The key of the owner's entry `seq`.
    fn entry_key(&self, seq: u64) -> Result<Secret<[u8; 32]>> {
        hkdf(
            self.key.expose().as_slice(),
            &[BODY_KEY_INFO, &seq.to_be_bytes()],
        )
    }
}

impl LogKeys {
    fn of(node: &NodeKey) -> Self {
        let bytes = node.to_bytes();
        let mut hash = Sha256::new();
        hash.update(KEY_WRAP_INFO);
        hash.update(bytes.as_slice());
        Self {
            wrap: Secret::new(hash.finalize().into()),
            by_owner: HashMap::new(),
        }
    }

    /// Takes the key records the sink holds.
    fn load(&mut self, records: &[KeyRecord]) -> Result<()> {
        for record in records {
            let (owner, key) = self.open(record)?;
            self.by_owner.insert(owner, key);
        }
        Ok(())
    }

    fn open(&self, record: &KeyRecord) -> Result<(String, OwnerKey)> {
        use chacha20poly1305::aead::{Aead, Payload};
        let plain = Zeroizing::new(
            detail_cipher(&self.wrap)?
                .decrypt(
                    &Nonce::from(record.sealed.nonce),
                    Payload {
                        msg: &record.sealed.ct,
                        aad: &record.kid,
                    },
                )
                .map_err(|_| Error::KeyInvalid)?,
        );
        let content: KeyContent = serde_json::from_slice(&plain).map_err(|_| Error::Encoding)?;
        let key = OwnerKey::new(record.kid, Secret::new(content.key))?;
        Ok((content.owner.clone(), key))
    }

    /// Makes a key for `owner` and has the sink store it.
    fn create<S: LogSink>(&mut self, sink: &mut S, owner: &str) -> Result<KeyRecord> {
        use chacha20poly1305::aead::Generate as _;
        let kid: [u8; 12] = Nonce::generate().into();
        let mut key = Secret::new([0u8; 32]);
        UnwrapErr(SysRng).fill_bytes(key.expose_mut());
        let key = OwnerKey::new(kid, key)?;
        let record = self.seal(owner, &key)?;
        sink.put_key(&record)?;
        self.by_owner.insert(owner.to_string(), key);
        Ok(record)
    }

    fn seal(&self, owner: &str, key: &OwnerKey) -> Result<KeyRecord> {
        use chacha20poly1305::aead::{Aead, Generate as _, Payload};
        let kid = key.kid;
        let plain = Zeroizing::new(
            serde_json::to_vec(&KeyContent {
                owner: owner.to_string(),
                key: *key.key.expose(),
            })
            .map_err(|_| Error::Encoding)?,
        );
        let nonce: [u8; 12] = Nonce::generate().into();
        let ct = detail_cipher(&self.wrap)?
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: &kid,
                },
            )
            .map_err(|_| Error::Encoding)?;
        Ok(KeyRecord {
            kid,
            sealed: SealedDetail { nonce, ct },
        })
    }
}

/// Finds whose entry is which, walking a chain from its first entry: an owner's n-th entry
/// carries the tag of `n` under that owner's tag key, so a map from the next tag of each owner
/// to the owner answers each entry with one lookup.
struct Walk<'a> {
    expected: HashMap<[u8; TAG_LEN], (&'a str, &'a OwnerKey, u64)>,
}

/// What a walk finds for one entry.
enum Found<'a> {
    /// An entry of the node itself, open.
    Node(&'a Content),
    /// An entry of `owner`, the `n`-th, with its key.
    Owner(&'a str, &'a OwnerKey, u64),
    /// An owner's entry whose owner the node holds no key for.
    Unknown,
}

impl<'a> Walk<'a> {
    fn new(keys: &'a HashMap<String, OwnerKey>) -> Result<Self> {
        let mut expected = HashMap::with_capacity(keys.len());
        for (owner, key) in keys {
            expected.insert(key.tag(0)?, (owner.as_str(), key, 0));
        }
        Ok(Self { expected })
    }

    fn find<'e>(&mut self, signed: &'e SignedEntry) -> Result<Found<'e>>
    where
        'a: 'e,
    {
        if let Some(content) = signed.open_content() {
            return Ok(Found::Node(content));
        }
        let Ok(tag) = <[u8; TAG_LEN]>::try_from(signed.public.tag.as_slice()) else {
            return Ok(Found::Unknown);
        };
        let Some((owner, key, n)) = self.expected.remove(&tag) else {
            return Ok(Found::Unknown);
        };
        let next = n.checked_add(1).ok_or(Error::LogMismatch)?;
        self.expected.insert(key.tag(next)?, (owner, key, next));
        Ok(Found::Owner(owner, key, n))
    }
}

fn seal_content(key: &Secret<[u8; 32]>, public: &Public, content: &Content) -> Result<Body> {
    use chacha20poly1305::aead::{Aead, Generate as _, Payload};
    let plain = Zeroizing::new(serde_json::to_vec(content).map_err(|_| Error::Encoding)?);
    let nonce: [u8; 12] = Nonce::generate().into();
    let ct = detail_cipher(key)?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &plain,
                aad: &body_aad(public.seq, &public.tag),
            },
        )
        .map_err(|_| Error::Encoding)?;
    Ok(Body::Sealed(SealedDetail { nonce, ct }))
}

fn open_sealed(key: &Secret<[u8; 32]>, public: &Public, sealed: &SealedDetail) -> Result<Content> {
    use chacha20poly1305::aead::{Aead, Payload};
    let plain = Zeroizing::new(
        detail_cipher(key)?
            .decrypt(
                &Nonce::from(sealed.nonce),
                Payload {
                    msg: &sealed.ct,
                    aad: &body_aad(public.seq, &public.tag),
                },
            )
            .map_err(|_| Error::RecordOpen)?,
    );
    serde_json::from_slice(&plain).map_err(|_| Error::Encoding)
}

/// One entry of an owner, as the node hands it to that owner: the entry as stored and the
/// key of its body (derived for this entry alone, so it opens nothing else).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerEntry {
    /// The entry as stored.
    pub entry: SignedEntry,
    /// The key of its body.
    #[serde(with = "b64_array")]
    pub key: [u8; 32],
}

impl OwnerEntry {
    /// The entry with its content, after checking that the body is the one the signed part
    /// names. It does not check the signature: [`verify_owner_chain`] does.
    pub fn open(&self) -> Result<Entry> {
        let public = &self.entry.public;
        let broken = Error::ChainBroken { seq: public.seq };
        let Some(Body::Sealed(sealed)) = &self.entry.body else {
            return Err(broken);
        };
        if body_sha256(&Body::Sealed(sealed.clone()))? != public.body_sha256 {
            return Err(broken);
        }
        let content = open_sealed(&Secret::new(self.key), public, sealed)?;
        Ok(entry_of(public, content))
    }
}

/// The head of a chain at a point in time, signed by its node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHead {
    /// Number of entries in the chain.
    pub len: u64,
    /// Hash of the last entry; all zeros for an empty chain.
    #[serde(with = "b64_array")]
    pub head: [u8; 32],
    /// Time of the checkpoint, Unix milliseconds.
    pub time_ms: u64,
    /// Ed25519 signature of the node.
    #[serde(with = "b64_array")]
    pub signature: [u8; 64],
}

#[derive(Serialize)]
struct HeadBody {
    len: u64,
    #[serde(with = "b64_array")]
    head: [u8; 32],
    time_ms: u64,
}

impl SignedHead {
    fn message(&self) -> Result<Vec<u8>> {
        canonical(
            HEAD_DOMAIN,
            &HeadBody {
                len: self.len,
                head: self.head,
                time_ms: self.time_ms,
            },
        )
    }

    /// Verifies the signature of the node.
    pub fn verify(&self, node: &NodePublicKey) -> Result<()> {
        node.verify(&self.message()?, &self.signature)
    }
}

/// Durable storage of entries, and of the owners' log keys next to them.
pub trait LogSink {
    /// Stores one entry. Returns `Ok` only once the entry is stored for good.
    fn append(&mut self, entry: &SignedEntry) -> Result<()>;

    /// Stores the log key of an owner, before the first entry sealed under it. Returns `Ok`
    /// only once it is stored for good. Unlike the entries, a key record can be deleted: that
    /// erases the owner's entries.
    fn put_key(&mut self, key: &KeyRecord) -> Result<()>;

    /// Stores the log key of an owner sealed to the owner, before the node takes the owner's
    /// grant. Returns `Ok` only once it is stored for good. The default keeps none: the owner
    /// then reads its entries only through the node.
    fn put_owner_copy(&mut self, copy: &OwnerCopy) -> Result<()> {
        let _ = copy;
        Ok(())
    }

    /// Stores what a standby needs besides the log, before any entry written after it is
    /// confirmed. From the first call on, the sink also makes sure that no other node of the
    /// same key took the place of this one before it confirms an entry. The default refuses:
    /// such a sink cannot have a standby.
    fn keep(&mut self, kept: &Kept) -> Result<()> {
        let _ = kept;
        Err(Error::HandOverInvalid {
            rule: "only a log in a bucket can have a standby",
        })
    }

    /// Takes one entry and returns the receipt of its storage, so the entries of acts that run
    /// side by side can be stored together. A sink that takes an entry must store it or fail
    /// for good: it never drops it and takes a later one. The default stores it at once
    /// ([`LogSink::append`]).
    fn write(&mut self, entry: &SignedEntry) -> Result<Receipt> {
        self.append(entry).map(|()| Receipt::stored())
    }

    /// The receipt of every entry taken so far.
    fn settled(&self) -> Receipt {
        Receipt::stored()
    }
}

/// What a node with a standby keeps next to its log, sealed under its own key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// The number of the next entry when it was kept: a reader of the log needs it from there
    /// on, or from the start if it is about an earlier entry.
    pub at: u64,
    /// What is kept.
    pub item: KeptItem,
}

/// See [`Kept`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum KeptItem {
    /// The log key of an owner.
    Key(KeyRecord),
    /// The user key of a grant.
    Grant {
        /// The entry of the grant.
        seq: u64,
        /// The key, which only the node and its standbys open.
        sealed: SealedDetail,
    },
}

impl Kept {
    /// A name of its own: letters, digits, `-` and `_`.
    pub fn name(&self) -> String {
        match &self.item {
            KeptItem::Key(record) => format!("key-{}", crate::encoding::to_b64(&record.kid)),
            KeptItem::Grant { seq, .. } => format!("grant-{seq}"),
        }
    }
}

impl<S: LogSink + ?Sized> LogSink for Box<S> {
    fn keep(&mut self, kept: &Kept) -> Result<()> {
        (**self).keep(kept)
    }

    fn append(&mut self, entry: &SignedEntry) -> Result<()> {
        (**self).append(entry)
    }

    fn put_key(&mut self, key: &KeyRecord) -> Result<()> {
        (**self).put_key(key)
    }

    fn put_owner_copy(&mut self, copy: &OwnerCopy) -> Result<()> {
        (**self).put_owner_copy(copy)
    }

    fn write(&mut self, entry: &SignedEntry) -> Result<Receipt> {
        (**self).write(entry)
    }

    fn settled(&self) -> Receipt {
        (**self).settled()
    }
}

/// Tells when entries a sink took ([`LogSink::write`]) are stored for good.
#[must_use = "an entry is not stored until its receipt was waited for"]
pub struct Receipt(Option<Box<dyn FnOnce() -> Result<()> + Send>>);

impl Receipt {
    /// The receipt of entries that are stored already.
    pub fn stored() -> Self {
        Self(None)
    }

    /// A receipt that `wait` settles: it returns `Ok` only once the entries are stored.
    pub fn pending(wait: impl FnOnce() -> Result<()> + Send + 'static) -> Self {
        Self(Some(Box::new(wait)))
    }

    /// Waits until the entry and all before it are stored.
    pub fn wait(self) -> Result<()> {
        self.0.map_or(Ok(()), |wait| wait())
    }
}

/// An entry that is part of the chain and that the sink took. The act it describes waits for
/// [`Written::confirm`].
#[must_use = "an act needs the confirmation of its entry"]
pub struct Written {
    seq: u64,
    receipt: Receipt,
}

impl Written {
    /// The sequence number of the entry.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Waits until the entry is stored, and returns the confirmation of its act. After an
    /// error the entry stays in the chain, as an act that did not happen.
    pub fn confirm(self) -> Result<Confirmed> {
        self.receipt.wait()?;
        Ok(Confirmed { seq: self.seq })
    }
}

/// Proof that the sink confirmed the entry of an act. Only [`Written::confirm`] makes one
/// ([`Log::commit`] calls it), and an act consumes it.
#[derive(Debug)]
pub struct Confirmed {
    seq: u64,
}

impl Confirmed {
    /// The sequence number of the confirmed entry.
    pub fn seq(&self) -> u64 {
        self.seq
    }
}

/// The class of every entry until retention is configured.
pub const DEFAULT_CLASS: &str = "default";

/// The chain state of a node.
pub struct Log {
    key: NodeKey,
    keys: LogKeys,
    next_seq: u64,
    head: [u8; 32],
    last_time: u64,
    owner_heads: HashMap<String, [u8; 32]>,
    /// An entry the sink did not confirm, and its owner.
    pending: Option<(SignedEntry, String)>,
    /// A standby follows: the sink keeps the log key of every new owner.
    keeps: bool,
    /// On a standby.
    follow: Option<Follow>,
}

/// How a standby reads the log of its node.
struct Follow {
    chain: ChainVerifier,
    /// The tag of the next entry of each owner.
    expected: HashMap<[u8; TAG_LEN], String>,
}

impl Log {
    /// A new, empty chain signed by `key`.
    pub fn new(key: NodeKey) -> Self {
        let keys = LogKeys::of(&key);
        Self {
            key,
            keys,
            next_seq: 0,
            head: [0; 32],
            last_time: 0,
            owner_heads: HashMap::new(),
            pending: None,
            keeps: false,
            follow: None,
        }
    }

    /// Continues the chain of `entries` (all of them, from seq 0), which `key` signed, with
    /// the owners' log keys the sink holds. Use it after a restart, with what the sink holds.
    /// Every entry must open: one whose body or owner's key is gone is
    /// [`Error::LogUnreadable`], since a node restored without it would forget what it held.
    ///
    /// A node that took over from a predecessor starts its chain with an [`Event::Continue`]
    /// entry that chains to the predecessor's hand-over: its `entries` start there.
    pub fn resume(key: NodeKey, entries: &[SignedEntry], keys: &[KeyRecord]) -> Result<Self> {
        let mut verifier = match entries.first() {
            Some(first) if is_continue(first) => ChainVerifier::continued(key.public(), first),
            _ => ChainVerifier::new(key.public()),
        };
        let start = verifier.len();
        for signed in entries {
            verifier.push(signed)?;
        }
        let mut log = Self::new(key);
        log.keys.load(keys)?;
        let mut counts: HashMap<String, u64> = HashMap::new();
        {
            let mut walk = Walk::new(&log.keys.by_owner)?;
            for signed in entries {
                let unreadable = Error::LogUnreadable {
                    seq: signed.public.seq,
                };
                match walk.find(signed)? {
                    Found::Node(_) => {}
                    Found::Owner(owner, key, n) => {
                        let Some(Body::Sealed(sealed)) = &signed.body else {
                            return Err(unreadable);
                        };
                        let content = open_sealed(
                            &key.entry_key(signed.public.seq)?,
                            &signed.public,
                            sealed,
                        )?;
                        if content.owner != owner {
                            return Err(Error::LogMismatch);
                        }
                        log.owner_heads.insert(content.owner, signed.hash()?);
                        counts.insert(owner.to_string(), n.saturating_add(1));
                    }
                    Found::Unknown => return Err(unreadable),
                }
                log.last_time = signed.public.time_ms;
            }
        }
        for (owner, next) in counts {
            if let Some(key) = log.keys.by_owner.get_mut(&owner) {
                key.next = next;
            }
        }
        log.head = verifier.head();
        log.next_seq = start
            .checked_add(u64::try_from(entries.len()).map_err(|_| Error::LogMismatch)?)
            .ok_or(Error::LogMismatch)?;
        Ok(log)
    }

    /// `entries` (all of them, from the first) with their content, as the node reads them:
    /// `None` for one that was erased (its body deleted, or the log key of its owner).
    pub fn open_all(&self, entries: &[SignedEntry]) -> Result<Vec<Option<Entry>>> {
        let mut walk = Walk::new(&self.keys.by_owner)?;
        let mut out = Vec::with_capacity(entries.len());
        for signed in entries {
            let public = &signed.public;
            let opened = match (walk.find(signed)?, &signed.body) {
                (Found::Node(content), _) => Some(entry_of(public, content.clone())),
                (Found::Owner(owner, key, _), Some(Body::Sealed(sealed))) => {
                    let content = open_sealed(&key.entry_key(public.seq)?, public, sealed)?;
                    if content.owner != owner {
                        return Err(Error::LogMismatch);
                    }
                    Some(entry_of(public, content))
                }
                _ => None,
            };
            out.push(opened);
        }
        Ok(out)
    }

    /// The entries of `owner` among `entries` (all of them, from the first), in the order of
    /// the chain, each with the key of its body: what a node operator hands an owner, so the
    /// owner can read and check its own chain without seeing the entries of other owners.
    ///
    /// The owner checks them with [`verify_owner_chain`], or offline with
    /// `credentials verify <file> <node-public-key> --owner <owner>` after writing them one
    /// JSON object per line (add `--user-key <file>` to read the details).
    pub fn owner_entries(&self, entries: &[SignedEntry], owner: &str) -> Result<Vec<OwnerEntry>> {
        owner_entries(&self.keys.by_owner, entries, owner)
    }

    /// Number of entries of the chain so far, counted from the first entry of the first node
    /// of the chain: the sequence number of the next entry.
    pub fn len(&self) -> u64 {
        self.next_seq
    }

    /// True before the first entry of a new chain.
    pub fn is_empty(&self) -> bool {
        self.next_seq == 0
    }

    /// The id of the key record of `owner` ([`KeyRecord::kid`]): deleting that record from the
    /// sink erases the owner's entries.
    pub fn key_id(&self, owner: &str) -> Option<[u8; 12]> {
        self.keys.by_owner.get(owner).map(|key| key.kid)
    }

    /// The hash of the last entry of `owner`, if the chain has one.
    pub fn owner_head(&self, owner: &str) -> Option<[u8; 32]> {
        self.owner_heads.get(owner).copied()
    }

    /// Makes an empty chain go on after `hand_over`, the last entry of the predecessor's
    /// chain: the next entry has the sequence number after it and chains to its hash, and
    /// the chain of each owner goes on from `owner_heads`.
    pub(crate) fn rebase(
        &mut self,
        hand_over: &SignedEntry,
        owner_heads: HashMap<String, [u8; 32]>,
    ) -> Result<()> {
        if self.next_seq != 0 || self.pending.is_some() {
            return Err(Error::LogMismatch);
        }
        let hash = hand_over.hash()?;
        self.owner_heads = owner_heads;
        self.owner_heads.insert(String::new(), hash);
        self.head = hash;
        self.last_time = hand_over.public.time_ms;
        self.next_seq = hand_over
            .public
            .seq
            .checked_add(1)
            .ok_or(Error::LogMismatch)?;
        Ok(())
    }

    /// The public key that verifies the entries.
    pub fn public_key(&self) -> NodePublicKey {
        self.key.public()
    }

    pub(crate) fn node_key(&self) -> &NodeKey {
        &self.key
    }

    fn create_key<S: LogSink>(&mut self, sink: &mut S, owner: &str) -> Result<()> {
        let record = self.keys.create(sink, owner)?;
        if self.keeps {
            let kept = Kept {
                at: self.next_seq,
                item: KeptItem::Key(record),
            };
            if let Err(e) = sink.keep(&kept) {
                // The next entry of the owner makes another key.
                self.keys.by_owner.remove(owner);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Has the sink keep the log key of every owner, and of every new one from now on.
    pub(crate) fn keep_keys<S: LogSink>(&mut self, sink: &mut S) -> Result<()> {
        for (owner, key) in &self.keys.by_owner {
            sink.keep(&Kept {
                at: self.next_seq,
                item: KeptItem::Key(self.keys.seal(owner, key)?),
            })?;
        }
        self.keeps = true;
        Ok(())
    }

    /// The node a standby became, or one that restarts, goes on keeping.
    pub(crate) fn keeps_on(&mut self) {
        self.keeps = true;
    }

    fn following(&mut self) -> &mut Follow {
        let node = self.key.public();
        self.follow.get_or_insert_with(|| Follow {
            chain: ChainVerifier::new(node),
            expected: HashMap::new(),
        })
    }

    /// Takes a log key the node kept, unless it is known.
    pub(crate) fn follow_key(&mut self, record: &KeyRecord) -> Result<()> {
        let (owner, key) = self.keys.open(record)?;
        if self.keys.by_owner.contains_key(&owner) {
            return Ok(());
        }
        let tag = key.tag(0)?;
        self.following().expected.insert(tag, owner.clone());
        self.keys.by_owner.insert(owner, key);
        Ok(())
    }

    /// Verifies the next entry of the chain, moves past it and returns it opened.
    pub(crate) fn follow(&mut self, signed: &SignedEntry) -> Result<Entry> {
        let seq = signed.public.seq;
        let node = self.key.public();
        let follow = self.following();
        if follow.chain.is_empty() && is_continue(signed) {
            follow.chain = ChainVerifier::continued(node, signed);
        }
        follow.chain.push(signed)?;
        let (owner, content) = match signed.open_content() {
            Some(content) => (String::new(), content.clone()),
            None => {
                let unreadable = Error::LogUnreadable { seq };
                let (Ok(tag), Some(Body::Sealed(sealed))) = (
                    <[u8; TAG_LEN]>::try_from(signed.public.tag.as_slice()),
                    &signed.body,
                ) else {
                    return Err(unreadable);
                };
                let Some(owner) = follow.expected.remove(&tag) else {
                    return Err(unreadable);
                };
                let key = self.keys.by_owner.get(&owner).ok_or(Error::KeyInvalid)?;
                let content = open_sealed(&key.entry_key(seq)?, &signed.public, sealed)?;
                if content.owner != owner {
                    return Err(Error::LogMismatch);
                }
                let next = key.next.checked_add(1).ok_or(Error::LogMismatch)?;
                let tag = key.tag(next)?;
                self.following().expected.insert(tag, owner.clone());
                (owner, content)
            }
        };
        self.next_seq = seq;
        self.advance(signed, &owner)?;
        Ok(entry_of(&signed.public, content))
    }

    /// True after an unconfirmed entry, until [`Log::reconcile`].
    pub fn is_halted(&self) -> bool {
        self.pending.is_some()
    }

    /// The head of the chain now, signed.
    pub fn checkpoint(&self, time_ms: u64) -> Result<SignedHead> {
        let mut head = SignedHead {
            len: self.next_seq,
            head: self.head,
            time_ms,
            signature: [0; 64],
        };
        head.signature = self.key.sign(&head.message()?);
        Ok(head)
    }

    /// Ends a halt. `stored` is the last entry the sink holds now (read back from it). If it
    /// is the unconfirmed entry, the chain goes on after it; if it is the entry before, the
    /// unconfirmed entry is dropped. Anything else is [`Error::LogMismatch`].
    pub fn reconcile(&mut self, stored: Option<&SignedEntry>) -> Result<()> {
        let Some((pending, owner)) = self.pending.take() else {
            return Ok(());
        };
        if stored == Some(&pending) {
            self.advance(&pending, &owner)?;
            return Ok(());
        }
        let at_head = match stored {
            None => self.next_seq == 0,
            Some(entry) => entry.hash()? == self.head,
        };
        if at_head {
            Ok(())
        } else {
            self.pending = Some((pending, owner));
            Err(Error::LogMismatch)
        }
    }

    /// Moves the head past `signed`, an entry of `owner` (empty: the node's own).
    fn advance(&mut self, signed: &SignedEntry, owner: &str) -> Result<()> {
        let hash = signed.hash()?;
        self.head = hash;
        self.last_time = signed.public.time_ms;
        if let Some(key) = self.keys.by_owner.get_mut(owner) {
            key.next = key.next.checked_add(1).ok_or(Error::LogHalted)?;
        }
        self.owner_heads.insert(owner.to_string(), hash);
        self.next_seq = self.next_seq.checked_add(1).ok_or(Error::LogHalted)?;
        Ok(())
    }

    /// Has the sink store `owner`'s log key sealed to the owner, once per user key.
    pub(crate) fn copy_to_owner<S: LogSink>(
        &mut self,
        sink: &mut S,
        owner: &str,
        user_key: &UserKey,
    ) -> Result<()> {
        if self.pending.is_some() {
            return Err(Error::LogHalted);
        }
        if !self.keys.by_owner.contains_key(owner) {
            self.create_key(sink, owner)?;
        }
        let node = self.key.public();
        let name = OwnerCopy::name_for(user_key, &node)?;
        let key = self.keys.by_owner.get_mut(owner).ok_or(Error::KeyInvalid)?;
        if !key.copies.contains(&name) {
            sink.put_owner_copy(&OwnerCopy::seal(user_key, &node, owner, key)?)?;
            key.copies.push(name);
        }
        Ok(())
    }

    /// Writes an entry, waits until it is stored and returns the confirmation of the act.
    pub fn commit<S: LogSink>(
        &mut self,
        sink: &mut S,
        time_ms: u64,
        who: (&str, &str, &str),
        event: Event,
    ) -> Result<(SignedEntry, Confirmed)> {
        let (signed, written) = self.write(sink, time_ms, who, event)?;
        Ok((signed, written.confirm()?))
    }

    /// Writes an entry and returns it with what confirms it. The first entry of an owner has
    /// the sink store the owner's log key first.
    ///
    /// When the sink fails to store the entry, the entry may or may not be stored. The log
    /// halts: it refuses every later entry until [`Log::reconcile`], so no act happens on a
    /// chain whose state is unknown.
    pub fn write<S: LogSink>(
        &mut self,
        sink: &mut S,
        time_ms: u64,
        who: (&str, &str, &str),
        event: Event,
    ) -> Result<(SignedEntry, Written)> {
        if self.pending.is_some() {
            return Err(Error::LogHalted);
        }
        let (owner, record_id, caller) = who;
        if !owner.is_empty() && !self.keys.by_owner.contains_key(owner) {
            // Nothing was written: the log does not halt.
            self.create_key(sink, owner)?;
        }
        let content = Content {
            owner_prev: self.owner_heads.get(owner).copied().unwrap_or([0; 32]),
            owner: owner.to_string(),
            record_id: record_id.to_string(),
            caller: caller.to_string(),
            event,
        };
        let seq = self.next_seq;
        let mut public = Public {
            seq,
            prev: self.head,
            time_ms: time_ms.max(self.last_time),
            tag: Vec::new(),
            class: DEFAULT_CLASS.to_string(),
            body_sha256: [0; 32],
        };
        let body = match self.keys.by_owner.get(owner) {
            None => Body::Open(Box::new(content)),
            Some(key) => {
                public.tag = key.tag(key.next)?.to_vec();
                seal_content(&key.entry_key(seq)?, &public, &content)?
            }
        };
        public.body_sha256 = body_sha256(&body)?;
        let signature = self.key.sign(&canonical(ENTRY_DOMAIN, &public)?);
        let signed = SignedEntry {
            public,
            signature,
            body: Some(body),
        };
        let receipt = match sink.write(&signed) {
            Ok(receipt) => receipt,
            Err(e) => {
                self.pending = Some((signed, owner.to_string()));
                // Another node of the same key goes on with the chain: this one never does.
                return Err(match e {
                    Error::HandedOver => e,
                    _ => Error::LogUnconfirmed,
                });
            }
        };
        self.advance(&signed, owner)?;
        Ok((signed, Written { seq, receipt }))
    }
}

/// True for the first entry of a node that took over from another.
pub fn is_continue(signed: &SignedEntry) -> bool {
    matches!(
        signed.open_content().map(|c| &c.event),
        Some(Event::Continue { .. })
    )
}

/// Verifies a whole chain from its first entry and returns the hash of its head.
pub fn verify_chain(entries: &[SignedEntry], node: &NodePublicKey) -> Result<[u8; 32]> {
    let mut verifier = ChainVerifier::new(*node);
    for signed in entries {
        verifier.push(signed)?;
    }
    Ok(verifier.head())
}

/// Verifies a chain entry by entry, without holding it in memory. It reads only the public
/// part of each entry and the open bodies of the node's own entries, so it verifies a chain
/// whose owners' entries are sealed or erased.
///
/// A chain may run across nodes: after an [`Event::HandOver`] entry, the next entry must be
/// the [`Event::Continue`] of the successor the hand-over names, signed by the successor's
/// log key and naming this node as its predecessor; every later entry is checked under the
/// successor's key. An entry of the old node after its hand-over (a fork) breaks the chain.
pub struct ChainVerifier {
    node: NodePublicKey,
    next_seq: u64,
    prev: [u8; 32],
    last_time: u64,
    /// The log key of the successor, right after a hand-over entry.
    successor: Option<NodePublicKey>,
    /// True before the first entry of a verifier made by [`ChainVerifier::continued`].
    at_continue: bool,
    hand_overs: u64,
    erased: u64,
}

impl ChainVerifier {
    /// A verifier at the start of a chain.
    pub fn new(node: NodePublicKey) -> Self {
        Self {
            node,
            next_seq: 0,
            prev: [0; 32],
            last_time: 0,
            successor: None,
            at_continue: false,
            hand_overs: 0,
            erased: 0,
        }
    }

    /// A verifier of the chain of a successor alone, from its first entry `first` (an
    /// [`Event::Continue`] signed by `node`) on. It checks that chain from there, not that it
    /// continues a predecessor's: give the predecessor's entries to a verifier of the whole
    /// chain ([`ChainVerifier::new`]) for that.
    pub fn continued(node: NodePublicKey, first: &SignedEntry) -> Self {
        Self {
            node,
            next_seq: first.public.seq,
            prev: first.public.prev,
            last_time: first.public.time_ms,
            successor: None,
            at_continue: true,
            hand_overs: 0,
            erased: 0,
        }
    }

    /// Checks the next entry.
    pub fn push(&mut self, signed: &SignedEntry) -> Result<()> {
        let seq = self.next_seq;
        let public = &signed.public;
        let broken = Error::ChainBroken { seq };
        let event = signed.open_content().map(|c| &c.event);
        let is_continue = matches!(event, Some(Event::Continue { .. }));
        let first_of_continued = std::mem::take(&mut self.at_continue);
        if first_of_continued && !is_continue {
            return Err(broken);
        }
        let key = match self.successor {
            // The entry after a hand-over is the successor's first, naming this node.
            Some(next) => match event {
                Some(Event::Continue { predecessor, .. }) if *predecessor == self.node => next,
                _ => return Err(broken),
            },
            None if is_continue && !first_of_continued => return Err(broken),
            None => self.node,
        };
        if public.seq != seq || public.prev != self.prev || public.time_ms < self.last_time {
            return Err(broken);
        }
        signed
            .verify(&key)
            .map_err(|_| Error::EntrySignature { seq })?;
        self.node = key;
        self.successor = match event {
            Some(Event::HandOver { successor, .. }) => {
                self.hand_overs = self.hand_overs.saturating_add(1);
                Some(successor.log_key)
            }
            _ => None,
        };
        if signed.is_erased() {
            self.erased = self.erased.saturating_add(1);
        }
        self.prev = signed.hash()?;
        self.last_time = public.time_ms;
        self.next_seq = seq.checked_add(1).ok_or(Error::ChainBroken { seq })?;
        Ok(())
    }

    /// Number of entries checked.
    pub fn len(&self) -> u64 {
        self.next_seq
    }

    /// True before the first entry.
    pub fn is_empty(&self) -> bool {
        self.next_seq == 0
    }

    /// Hash of the last entry checked.
    pub fn head(&self) -> [u8; 32] {
        self.prev
    }

    /// The log key of the node whose entries come now: the first node's, or the last
    /// successor's after a hand-over and its first entry.
    pub fn node(&self) -> NodePublicKey {
        self.node
    }

    /// Hand-overs checked so far.
    pub fn hand_overs(&self) -> u64 {
        self.hand_overs
    }

    /// Entries checked whose body was deleted.
    pub fn erased(&self) -> u64 {
        self.erased
    }

    /// True right after a hand-over entry: the chain of that node ended, and the next entry
    /// must be its successor's first.
    pub fn awaits_successor(&self) -> bool {
        self.successor.is_some()
    }

    /// Checks that the chain so far ends at a signed head of the same node.
    pub fn matches(&self, head: &SignedHead) -> Result<()> {
        head.verify(&self.node)?;
        if head.len == self.next_seq && head.head == self.prev {
            Ok(())
        } else {
            Err(Error::ChainBroken {
                seq: self.next_seq.min(head.len),
            })
        }
    }
}

/// Verifies the entries of one owner as the node handed them over ([`Log::owner_entries`]),
/// in order, without the entries of others, and returns the hash of its last entry. Every
/// entry must carry the signature of the node, open with its key, name `owner`, and chain to
/// the one before it through `owner_prev`.
pub fn verify_owner_chain(
    entries: &[OwnerEntry],
    owner: &str,
    node: &NodePublicKey,
) -> Result<[u8; 32]> {
    let mut prev = [0u8; 32];
    let mut last: Option<(u64, u64)> = None;
    for owned in entries {
        let signed = &owned.entry;
        let seq = signed.public.seq;
        signed
            .verify(node)
            .map_err(|_| Error::EntrySignature { seq })?;
        let entry = owned.open().map_err(|_| Error::ChainBroken { seq })?;
        let ordered = last.is_none_or(|(s, t)| seq > s && entry.time_ms >= t);
        if entry.owner != owner || entry.owner_prev != prev || !ordered {
            return Err(Error::ChainBroken { seq });
        }
        prev = signed.hash()?;
        last = Some((seq, entry.time_ms));
    }
    Ok(prev)
}

/// A sink in memory, for tests and development. It can be told to fail.
#[derive(Default)]
pub struct MemorySink {
    entries: Vec<SignedEntry>,
    keys: Vec<KeyRecord>,
    copies: Vec<OwnerCopy>,
    failing: bool,
    store_then_fail: bool,
}

impl MemorySink {
    /// An empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// A sink that holds `entries` and `keys`, as after a restart.
    pub fn holding(entries: Vec<SignedEntry>, keys: Vec<KeyRecord>) -> Self {
        Self {
            entries,
            keys,
            ..Self::default()
        }
    }

    /// The stored entries.
    pub fn entries(&self) -> &[SignedEntry] {
        &self.entries
    }

    /// The stored key records.
    pub fn keys(&self) -> &[KeyRecord] {
        &self.keys
    }

    /// The stored copies of the owners' log keys.
    pub fn owner_copies(&self) -> &[OwnerCopy] {
        &self.copies
    }

    /// Deletes the key record of `kid`: erases the entries of its owner.
    pub fn delete_key(&mut self, kid: &[u8; 12]) {
        self.keys.retain(|record| record.kid != *kid);
    }

    /// Makes every later append fail (or succeed again).
    pub fn set_failing(&mut self, failing: bool) {
        self.failing = failing;
    }

    /// Makes the next appends store the entry and then report failure (a lost acknowledgement).
    pub fn set_store_then_fail(&mut self, on: bool) {
        self.store_then_fail = on;
    }
}

impl AsRef<[SignedEntry]> for MemorySink {
    fn as_ref(&self) -> &[SignedEntry] {
        &self.entries
    }
}

impl LogSink for MemorySink {
    fn append(&mut self, entry: &SignedEntry) -> Result<()> {
        if self.failing {
            return Err(Error::LogUnconfirmed);
        }
        self.entries.push(entry.clone());
        if self.store_then_fail {
            return Err(Error::LogUnconfirmed);
        }
        Ok(())
    }

    fn put_key(&mut self, key: &KeyRecord) -> Result<()> {
        if self.failing {
            return Err(Error::LogUnconfirmed);
        }
        self.keys.push(key.clone());
        Ok(())
    }

    fn put_owner_copy(&mut self, copy: &OwnerCopy) -> Result<()> {
        if self.failing {
            return Err(Error::LogUnconfirmed);
        }
        self.copies.push(copy.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn commit_pins(owners: &[&str]) -> (Log, MemorySink, NodePublicKey) {
        let key = NodeKey::generate();
        let node = key.public();
        let mut log = Log::new(key);
        let mut sink = MemorySink::new();
        for (time, owner) in (1u64..).zip(owners) {
            log.commit(
                &mut sink,
                time,
                (owner, "rec", ""),
                Event::Pin { generation: 1 },
            )
            .unwrap();
        }
        (log, sink, node)
    }

    #[test]
    fn owner_entries_form_the_chain_of_one_owner() {
        let (log, sink, node) = commit_pins(&["alice", "bob", "alice", "bob", "alice"]);
        let all = sink.entries();
        let alice = log.owner_entries(all, "alice").unwrap();
        assert_eq!(
            alice.iter().map(|s| s.entry.seq()).collect::<Vec<_>>(),
            [0, 2, 4]
        );
        let last = all.last().unwrap().hash().unwrap();
        assert_eq!(verify_owner_chain(&alice, "alice", &node).unwrap(), last);
        let bob = log.owner_entries(all, "bob").unwrap();
        assert_eq!(bob.len(), 2);
        verify_owner_chain(&bob, "bob", &node).unwrap();
        assert!(log.owner_entries(all, "carol").unwrap().is_empty());
        // The key of one entry opens that entry only.
        let mut swapped = alice.clone();
        swapped[1].key = alice[0].key;
        assert_eq!(
            verify_owner_chain(&swapped, "alice", &node),
            Err(Error::ChainBroken { seq: 2 })
        );
    }

    #[test]
    fn the_public_part_names_no_owner_and_tags_do_not_repeat() {
        let (_, sink, _) = commit_pins(&["alice", "alice", "alice"]);
        let text = serde_json::to_string(sink.entries()).unwrap();
        // Quoted: base64 has no quotes, so a match is a JSON string, not a chance run of
        // base64 characters.
        assert!(
            !text.contains("\"alice\"") && !text.contains("\"rec\""),
            "{text}"
        );
        let tags: std::collections::HashSet<_> = sink
            .entries()
            .iter()
            .map(|s| s.public.tag.clone())
            .collect();
        assert_eq!(tags.len(), 3);
        // One key record per owner, and it names no owner either.
        assert_eq!(sink.keys().len(), 1);
        assert!(
            !serde_json::to_string(sink.keys())
                .unwrap()
                .contains("\"alice\"")
        );
    }

    #[test]
    fn erasing_keeps_the_chain_and_loses_the_content() {
        let key = NodeKey::generate();
        let node = key.public();
        let bytes = key.to_bytes();
        let mut log = Log::new(key);
        let mut sink = MemorySink::new();
        for owner in ["alice", "bob", "alice"] {
            log.commit(
                &mut sink,
                1,
                (owner, "rec", ""),
                Event::Pin { generation: 1 },
            )
            .unwrap();
        }
        let head = verify_chain(sink.entries(), &node).unwrap();
        let alice = log.owner_entries(sink.entries(), "alice").unwrap();
        assert_eq!(alice.len(), 2);
        let resumed = Log::resume(
            NodeKey::from_bytes(&mut bytes.clone()),
            sink.entries(),
            sink.keys(),
        )
        .unwrap();
        assert_eq!(resumed.owner_head("alice"), log.owner_head("alice"));
        // The operator deletes alice's key: the chain still verifies, her entries no longer
        // open, bob's still do.
        sink.delete_key(&log.key_id("alice").unwrap());
        assert_eq!(verify_chain(sink.entries(), &node).unwrap(), head);
        let mut reader = Log::new(NodeKey::from_bytes(&mut bytes.clone()));
        reader.keys.load(sink.keys()).unwrap();
        let opened: Vec<_> = reader
            .open_all(sink.entries())
            .unwrap()
            .into_iter()
            .map(|e| e.map(|e| e.owner))
            .collect();
        assert_eq!(opened, [None, Some("bob".to_string()), None]);
        assert!(
            reader
                .owner_entries(sink.entries(), "alice")
                .unwrap()
                .is_empty()
        );
        // A restart with alice's key gone is refused: no logged erasure covers her entries,
        // and a node that skipped them would forget her floors.
        assert_eq!(
            Log::resume(
                NodeKey::from_bytes(&mut bytes.clone()),
                sink.entries(),
                sink.keys(),
            )
            .err(),
            Some(Error::LogUnreadable { seq: 0 })
        );
        // Deleting every body keeps the chain.
        let cut: Vec<_> = sink.entries().iter().map(SignedEntry::erased).collect();
        let mut verifier = ChainVerifier::new(node);
        for signed in &cut {
            verifier.push(signed).unwrap();
        }
        assert_eq!(verifier.head(), head);
        assert_eq!(verifier.erased(), 3);
    }

    #[test]
    fn a_restart_refuses_an_entry_whose_body_is_gone() {
        let key = NodeKey::generate();
        let bytes = key.to_bytes();
        let mut log = Log::new(key);
        let mut sink = MemorySink::new();
        for owner in ["alice", "bob"] {
            log.commit(
                &mut sink,
                1,
                (owner, "rec", ""),
                Event::Pin { generation: 7 },
            )
            .unwrap();
        }
        let mut entries = sink.entries().to_vec();
        entries[1] = entries[1].erased();
        assert_eq!(
            Log::resume(
                NodeKey::from_bytes(&mut bytes.clone()),
                &entries,
                sink.keys()
            )
            .err(),
            Some(Error::LogUnreadable { seq: 1 })
        );
    }

    #[test]
    fn tags_count_each_owner_and_go_on_after_a_restart() {
        let key = NodeKey::generate();
        let bytes = key.to_bytes();
        let mut log = Log::new(key);
        let mut sink = MemorySink::new();
        for owner in ["alice", "bob", "alice"] {
            log.commit(
                &mut sink,
                1,
                (owner, "rec", ""),
                Event::Pin { generation: 1 },
            )
            .unwrap();
        }
        let mut resumed = Log::resume(
            NodeKey::from_bytes(&mut bytes.clone()),
            sink.entries(),
            sink.keys(),
        )
        .unwrap();
        // alice's third entry after the restart carries the tag of n = 2.
        resumed
            .commit(
                &mut sink,
                2,
                ("alice", "rec", ""),
                Event::Pin { generation: 2 },
            )
            .unwrap();
        let alice = &resumed.keys.by_owner["alice"];
        let tags: Vec<_> = sink
            .entries()
            .iter()
            .map(|s| s.public.tag.clone())
            .collect();
        assert_eq!(tags[0], alice.tag(0).unwrap().to_vec());
        assert_eq!(tags[2], alice.tag(1).unwrap().to_vec());
        assert_eq!(tags[3], alice.tag(2).unwrap().to_vec());
        // Every entry opens, in order.
        let owners: Vec<_> = resumed
            .open_all(sink.entries())
            .unwrap()
            .into_iter()
            .map(|e| e.unwrap().owner)
            .collect();
        assert_eq!(owners, ["alice", "bob", "alice", "alice"]);
        let mine = resumed.owner_entries(sink.entries(), "alice").unwrap();
        verify_owner_chain(&mine, "alice", &resumed.public_key()).unwrap();
    }

    #[test]
    fn a_body_that_is_not_the_signed_one_is_refused() {
        let (_, sink, node) = commit_pins(&["alice", "bob"]);
        let mut entries = sink.entries().to_vec();
        let other = entries[1].body.clone();
        entries[0].body = other;
        assert_eq!(
            verify_chain(&entries, &node),
            Err(Error::EntrySignature { seq: 0 })
        );
    }
}
