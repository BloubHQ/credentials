//! A call as one value: what a caller signs and sends, and what a node runs.
//!
//! The record, operation and payload a caller signs are the ones the node checks, so they
//! travel together and cannot disagree. A [`SignedCall`] is plain data (JSON with base64url
//! bytes): an application builds it with [`CallerKey::sign_call`], sends it to the node by any
//! means, and the node runs it with [`crate::node::Node::run`].

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::caller::{Authorization, CallTerms, CallerCommand, CallerExchange, CallerMail, Payload};
use crate::item::Description;
use crate::keys::{CallerKey, NodePublicKey};
use crate::node::{Clock, Response, SessionOutput, StreamOutput, SystemClock};
use crate::policy::Destination;
use crate::record::Record;
use crate::request::Request;
use crate::session::Pending;

/// What a call asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    /// An HTTP operation, with the request of the caller when a step sends one.
    Http {
        /// The request of the caller.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
    },
    /// A stream operation.
    Stream {
        /// Where to connect (one of the destinations of the operation).
        destination: Destination,
        /// The exchanges after the script.
        exchanges: Vec<CallerExchange>,
    },
    /// A derivation.
    Derive {
        /// The input, `$input` to the template.
        #[serde(with = "crate::encoding::b64_vec")]
        input: Vec<u8>,
    },
    /// The description of a typed item; the operation is [`crate::caller::DESCRIBE`].
    Describe {},
    /// Goes on with an operation that waits ([`crate::session::Pending`]): the same caller,
    /// record and operation, and the id the node handed back.
    Resume {
        /// The id of the waiting operation.
        #[serde(with = "crate::encoding::b64_array")]
        id: [u8; 16],
    },
    /// A WebSocket operation, run on a streaming call ([`crate::node::Node::relay`]), with
    /// the caller's handshake request when its first send takes one.
    Socket {
        /// The handshake request of the caller.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
    },
    /// An operation on a protocol connection (SSH, PostgreSQL, SMTP, IMAP, Redis): the
    /// commands it runs after its steps, or the messages it sends. An SSH shell runs on a
    /// streaming call with no commands.
    Session {
        /// Where to connect (one of the destinations of the operation).
        destination: Destination,
        /// The caller's commands, each naming a command rule of the policy.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        commands: Vec<CallerCommand>,
        /// The caller's messages (SMTP).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mail: Vec<CallerMail>,
    },
}

impl Body {
    /// An HTTP call with the caller's request.
    pub fn http(request: Request) -> Self {
        Body::Http {
            request: Some(request),
        }
    }

    /// An HTTP call whose steps all send requests the policy fixes.
    pub fn http_fixed() -> Self {
        Body::Http { request: None }
    }

    /// The description of a typed item: sign it for the operation [`crate::caller::DESCRIBE`].
    pub fn describe() -> Self {
        Body::Describe {}
    }

    /// A derivation of `input`.
    pub fn derive(input: &[u8]) -> Self {
        Body::Derive {
            input: input.to_vec(),
        }
    }

    pub(crate) fn payload(&self) -> Payload<'_> {
        match self {
            Body::Http { request } => Payload::Http(request.as_ref()),
            Body::Stream {
                destination,
                exchanges,
            } => Payload::Stream {
                destination,
                exchanges,
            },
            Body::Derive { input } => Payload::Derive(input),
            Body::Describe {} => Payload::Describe,
            Body::Resume { id } => Payload::Resume(id),
            Body::Socket { request } => Payload::Socket(request.as_ref()),
            Body::Session {
                destination,
                commands,
                mail,
            } => Payload::Session {
                destination,
                commands,
                mail,
            },
        }
    }

    /// Goes on with the waiting operation `id`.
    pub fn resume(id: [u8; 16]) -> Self {
        Body::Resume { id }
    }
}

/// One signed call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCall {
    /// The record to use.
    pub record: Record,
    /// The operation of its policy.
    pub operation: String,
    /// What the call asks for.
    pub body: Body,
    /// The caller's signature over all of the above, the node, the time and a nonce.
    pub auth: Authorization,
}

/// What an operation handed back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// The last response of an HTTP operation.
    Http(Response),
    /// The reads of a stream operation.
    Stream(StreamOutput),
    /// The results of the commands of a protocol connection.
    Session(SessionOutput),
    /// The output of a derivation.
    Derive(Vec<u8>),
    /// The description of a typed item.
    Describe(Description),
    /// The operation waits for a challenge or the owner's approval; resume it with the id.
    Pending(Pending),
    /// A connection that stayed open ended (its parts went to the caller as they came).
    Closed(crate::node::Closed),
    /// A browser fill ended: its outcome and the page's final origin, nothing of the page.
    Fill(crate::node::Filled),
}

impl CallerKey {
    /// Signs a call of the caller named `caller` (its name in the policy) to `node`, now.
    ///
    /// The signed call is the body of `POST /call` on a node server. A node runs it once,
    /// within five minutes of its time.
    ///
    /// ```
    /// use engine::call::{Body, SignedCall};
    /// use engine::fields::Fields;
    /// use engine::keys::{CallerKey, DeviceKey, NodeKey, UserKey};
    /// use engine::policy::{Caller, FieldSpec, Input, Operation, Policy, RawInput};
    /// use engine::record::Record;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let app = CallerKey::generate();
    /// let device = DeviceKey::generate();
    /// let policy = Policy::new()
    ///     .with_field(FieldSpec::secret("key"))
    ///     .with_operation(
    ///         Operation::derive("mac", "{{ hex(hmac_sha256(key, $input)) }}")
    ///             .input(Input::Raw(RawInput { max_len: Some(256), pattern: None })),
    ///     )
    ///     .with_caller(Caller::new("app", app.public(), ["mac"]));
    /// let mut values = Fields::new();
    /// values.insert("key", b"0123456789abcdef0123456789abcdef".to_vec())?;
    /// let record =
    ///     Record::seal(&UserKey::generate(), "mac", "alice", device.sign_policy(policy)?, &values)?;
    ///
    /// let node = NodeKey::generate().public();
    /// let call = app.sign_call("app", &node, record, "mac", Body::derive(b"hello"))?;
    ///
    /// // JSON on the wire, and back.
    /// let body = serde_json::to_vec(&call)?;
    /// let _: SignedCall = serde_json::from_slice(&body)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn sign_call(
        &self,
        caller: &str,
        node: &NodePublicKey,
        record: Record,
        operation: &str,
        body: Body,
    ) -> Result<SignedCall> {
        self.sign_call_at(caller, node, record, operation, body, SystemClock.now_ms())
    }

    /// [`CallerKey::sign_call`] at `time_ms` (Unix milliseconds).
    pub fn sign_call_at(
        &self,
        caller: &str,
        node: &NodePublicKey,
        record: Record,
        operation: &str,
        body: Body,
        time_ms: u64,
    ) -> Result<SignedCall> {
        self.sign_delegated_call_at(caller, node, record, operation, body, time_ms, None)
    }

    /// Signs a call of the caller named `caller` in the policy of the delegation `delegation`
    /// of `record`'s owner ([`crate::delegation`]), now. The node runs it under the
    /// delegated policy.
    pub fn sign_delegated_call(
        &self,
        caller: &str,
        node: &NodePublicKey,
        record: Record,
        operation: &str,
        body: Body,
        delegation: [u8; 16],
    ) -> Result<SignedCall> {
        self.sign_delegated_call_at(
            caller,
            node,
            record,
            operation,
            body,
            SystemClock.now_ms(),
            Some(delegation),
        )
    }

    /// [`CallerKey::sign_delegated_call`] at `time_ms`; with no delegation, the same as
    /// [`CallerKey::sign_call_at`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_delegated_call_at(
        &self,
        caller: &str,
        node: &NodePublicKey,
        record: Record,
        operation: &str,
        body: Body,
        time_ms: u64,
        delegation: Option<[u8; 16]>,
    ) -> Result<SignedCall> {
        let terms = CallTerms {
            delegation,
            ..CallTerms::default()
        };
        self.sign_call_with(caller, node, record, operation, body, time_ms, terms)
    }

    /// [`CallerKey::sign_call_at`] with `terms`: a delegation, an idempotency key.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_call_with(
        &self,
        caller: &str,
        node: &NodePublicKey,
        record: Record,
        operation: &str,
        body: Body,
        time_ms: u64,
        terms: CallTerms<'_>,
    ) -> Result<SignedCall> {
        let auth = self.authorize_with(
            caller,
            node,
            &record,
            operation,
            &body.payload(),
            time_ms,
            terms,
        )?;
        Ok(SignedCall {
            record,
            operation: operation.to_string(),
            body,
            auth,
        })
    }
}
