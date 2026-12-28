//! `credentials`: the command-line tool of the credentials engine.
//!
//! - The owner's device: `keygen`, `policy check|sign`, `seal`, `pin`, `grant`, `revoke`,
//!   `device endorse|retire`, and `attest` to check a node's Nitro attestation first.
//! - A caller: `call http|derive|describe|resume` signs a call and can send it to a node.
//! - The owner's device again, when an operation waits: `answer` a challenge, `approve` a
//!   summary.
//! - A node: `serve` runs a node behind a small HTTP server, its log in a JSONL file;
//!   `node identity` prints what owners grant to; `host` runs on the parent instance of a
//!   Nitro Enclave that runs the `enclave` node (HTTP forwarding, egress relay, log writer).
//! - Anyone: `verify` checks a node log offline (the `verify` crate).
//!
//! Keys are files holding base64url text; documents are JSON. Secret values are read from
//! files or environment variables, never from the command line.

mod attestation;
mod client;
mod files;
mod release;
mod serve;
mod stop;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use engine::call::Body;
use engine::caller::CallTerms;
use engine::fields::Fields;
use engine::grant::{GrantTerms, LogBucket, NodeIdentity};
use engine::keys::{CallerKey, DeviceKey, DevicePublicKey, NodeKey, UserKey};
use engine::node::{Node, Shares, SystemClock, now_ms};
use engine::policy::ChallengeKind;
use engine::policy::{Destination, Method, Policy, SignedPolicy};
use engine::record::Record;
use engine::request::Request;
use engine::session::Pending;
use serde::Serialize;
use serde_json::Value;

use crate::attestation::Accepted;
use crate::files::{Failure, Res};

/// Every freed heap block is erased, including the buffers of dependencies (TLS records,
/// parsed keys) the engine cannot reach.
#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroAlloc<std::alloc::System> =
    zeroizing_alloc::ZeroAlloc(std::alloc::System);

const EXIT_CODES: &str = "\
Exit codes:
  0  success
  1  any other failure (an invalid document, a value the engine refuses)
  2  usage error
  3  refused by the node (HTTP 400, 403, 404, 409), or its attestation document refused
  4  rate limited by the node (HTTP 429)
  5  connection, transport, log or file I/O failure (HTTP 502, 503 from the node)
  6  the operation waits for the owner (a challenge or an approval); the reply is printed:
     `credentials answer` or `credentials approve`, then `credentials call resume`
`credentials verify` keeps its own codes: 0 valid, 1 invalid, 2 usage or I/O.";

const KEYGEN_HELP: &str = "\
On Unix the key file is created with mode 0600. On Windows it inherits the access list of
its directory: keep key files in a directory only you can read (your user profile is, by
default), or restrict the file yourself:
  icacls <file> /inheritance:r /grant:r \"%USERNAME%:F\"";

#[derive(Parser)]
#[command(
    name = "credentials",
    version,
    about = "Owner, caller and node tool of the credentials vault engine",
    after_help = EXIT_CODES
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Creates a key in a new file (never overwritten) and prints its public key.
    #[command(after_help = KEYGEN_HELP)]
    Keygen {
        /// The kind of key.
        kind: KeyKind,
        /// The new key file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Prints the public key of a key file.
    Pubkey {
        /// The kind of key.
        kind: PublicKind,
        /// The key file.
        #[arg(long)]
        key: PathBuf,
    },
    /// Checks or signs a policy.
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Seals secret values into a record, or rewraps a record under a new policy.
    Seal(SealArgs),
    /// Pins a record on a node: the node then refuses older generations of it.
    Pin(PinArgs),
    /// Grants a node the user key for a while, sealed so only that node can open it.
    Grant(GrantArgs),
    /// Verifies an AWS Nitro Enclaves attestation document of a node: the chain to the pinned
    /// AWS root, the signature, the nonce, and that the PCRs are those of an accepted release.
    Attest(AttestArgs),
    /// Takes the user key back from a node.
    Revoke(RevokeArgs),
    /// Endorses or retires another device of the owner on a node.
    #[command(subcommand)]
    Device(DeviceCommand),
    /// Signs a call of a caller, and optionally sends it to a node server.
    #[command(subcommand)]
    Call(CallCommand),
    /// Answers the challenge of a waiting operation with a code, from a device of the owner.
    Answer(AnswerArgs),
    /// Approves the summary of a waiting operation, from a device of the owner.
    Approve(ApproveArgs),
    /// Runs a node server.
    Serve(ServeArgs),
    /// Runs the host side of a node in an AWS Nitro Enclave (Linux parent instance only).
    Host(HostArgs),
    /// Hands the state of a running enclave over to another enclave, on this instance or
    /// another (Linux parent instance only): of a newer release with its signed successor
    /// statement, of the same image without one. Both enclaves check each other's attestation;
    /// this program only carries the messages.
    HandOver(HandOverArgs),
    /// Approves a release of this repository, for whoever keeps a release key.
    #[command(subcommand)]
    Release(ReleaseCommand),
    /// Has the node in an enclave start nothing new, and waits until no operation waits there
    /// for a code or an approval: before its enclave ends or it hands over.
    Drain(DrainArgs),
    /// A second enclave of the same image, on another instance, that follows a node and takes
    /// its place when it dies (docs/operations.md, "A standby").
    #[command(subcommand)]
    Standby(StandbyCommand),
    /// Node information.
    #[command(subcommand)]
    Node(NodeCommand),
    /// Checks the signed log of a node, offline (see `credentials verify --help`).
    #[command(disable_help_flag = true)]
    Verify {
        /// The arguments of the verifier: `<log.jsonl> <node-public-key> [--head <file>]
        /// [--owner <name>] [--user-key <file>] [--next <log.jsonl>]... [--json]`; `--next`
        /// follows the chain into the log of the node this one handed over to.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyKind {
    /// Signs policies, grants, pins and device changes; stays on the owner's device.
    Device,
    /// Signs the calls of an application or agent.
    Caller,
    /// Signs the log of a node; grants are sealed to a key derived from it.
    Node,
    /// The user key: records are encrypted under keys derived from it.
    User,
}

#[derive(Clone, Copy, ValueEnum)]
enum PublicKind {
    /// A device key.
    Device,
    /// A caller key.
    Caller,
    /// A node key (prints the log key).
    Node,
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Parses and validates a policy (signed or not) and prints its summary; exits 1 when it
    /// is invalid. With --device, also checks the signature of a signed policy.
    Check {
        /// The policy JSON, or a signed policy.
        policy: PathBuf,
        /// The public key of the device that should have signed it (base64url, or @file
        /// holding it). A signed policy does not carry its signer, so without it the
        /// signature is not checked.
        // Keys are base64url and may start with `-`.
        #[arg(long, value_name = "KEY", allow_hyphen_values = true)]
        device: Option<String>,
        /// The device key file that should have signed it (the file `policy sign --device`
        /// takes): its public key is checked as with --device.
        #[arg(long, value_name = "FILE", conflicts_with = "device")]
        device_key: Option<PathBuf>,
    },
    /// Validates a policy, prints its summary to stderr and writes it signed.
    Sign {
        /// The policy JSON.
        policy: PathBuf,
        /// The device key file.
        #[arg(long)]
        device: PathBuf,
        /// The signed policy to write.
        #[arg(long)]
        out: PathBuf,
    },
    /// Converts a policy of the format before the step language (operations of kind `http`,
    /// `stream` and `derive`, signed or not) and writes it unsigned. The notes printed to
    /// stderr say what the conversion narrowed; the result must be read and signed again.
    Upgrade {
        /// The old policy JSON, or an old signed policy.
        policy: PathBuf,
        /// The converted policy to write.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Args)]
struct SealArgs {
    /// The user key file.
    #[arg(long)]
    user_key: PathBuf,
    /// The signed policy.
    #[arg(long)]
    policy: PathBuf,
    /// The record id (not with --from).
    #[arg(long, required_unless_present = "from")]
    id: Option<String>,
    /// The owner (not with --from).
    #[arg(long, required_unless_present = "from")]
    owner: Option<String>,
    /// A value: NAME=@PATH (the bytes of the file as they are) or NAME=env:VAR. Repeat it.
    #[arg(long = "field", value_name = "NAME=@PATH|NAME=env:VAR")]
    fields: Vec<String>,
    /// Rewraps this record under the new policy, keeping its values, one generation later.
    #[arg(long, conflicts_with_all = ["id", "owner", "fields"])]
    from: Option<PathBuf>,
    /// The record to write.
    #[arg(long)]
    out: PathBuf,
}

/// Where a signed document goes: a file, a node server, or stdout when neither is given.
#[derive(Args)]
struct Deliver {
    /// Writes the JSON to this file.
    #[arg(long)]
    out: Option<PathBuf>,
    /// POSTs it to a node server, such as http://127.0.0.1:8700, and prints the reply.
    #[arg(long, value_name = "URL")]
    send: Option<String>,
}

#[derive(Args)]
struct PinArgs {
    /// The device key file.
    #[arg(long)]
    device: PathBuf,
    /// The record to pin at its generation.
    #[arg(long)]
    record: PathBuf,
    #[command(flatten)]
    deliver: Deliver,
}

#[derive(Args)]
struct GrantArgs {
    /// The device key file.
    #[arg(long)]
    device: PathBuf,
    /// The user key file.
    #[arg(long)]
    user_key: PathBuf,
    /// The node identity JSON (from `credentials node identity`).
    #[arg(long)]
    node: PathBuf,
    /// The owner.
    #[arg(long)]
    owner: String,
    /// How long the grant lasts: a number of minutes, or a number with a unit, `s`, `m`,
    /// `h` or `d` (`90s`, `12h`, `7d`); a node shortens it to 30 days.
    #[arg(long, value_name = "DURATION", value_parser = parse_valid)]
    valid: Duration,
    /// Records to pin at their generations. Repeat it, or list several.
    #[arg(long = "pin", value_name = "RECORD", num_args = 1..)]
    pins: Vec<PathBuf>,
    /// An attestation document of the node (CBOR, `-` for stdin): the grant is sealed only if
    /// it verifies and vouches for the node identity of --node. Needs --nonce and
    /// --measurements.
    #[arg(long, value_name = "FILE", requires_all = ["nonce", "measurements"])]
    attestation: Option<PathBuf>,
    /// The nonce the attestation document was asked for (base64url).
    // Base64url may start with `-`.
    #[arg(long, requires = "attestation", allow_hyphen_values = true)]
    nonce: Option<String>,
    /// The measurements.json of the releases to accept (one object or an array).
    #[arg(long, value_name = "FILE", requires = "attestation")]
    measurements: Option<PathBuf>,
    /// The Sigstore bundle of the measurements (`measurements.sigstore.json` of the release):
    /// they count only if the release workflow signed them. Needs --minimum-release.
    #[arg(long, value_name = "FILE", requires_all = ["measurements", "minimum_release"])]
    measurements_bundle: Option<PathBuf>,
    /// The oldest release to accept, such as v1.2.0.
    #[arg(long, value_name = "RELEASE", requires = "measurements_bundle")]
    minimum_release: Option<String>,
    /// The approval of the release (`measurements.approval`), a second signature by a key kept
    /// away from GitHub: asked for once a release key is compiled in.
    #[arg(long, value_name = "FILE", requires = "measurements_bundle")]
    approval: Option<PathBuf>,
    /// Grant only if the attested node stores its log in this Amazon S3 bucket under Object
    /// Lock, given as region/account/bucket.
    #[arg(long, value_name = "REGION/ACCOUNT/BUCKET", requires = "attestation")]
    log_bucket: Option<LogBucket>,
    /// Keep this grant from moving to a successor node: by default a node hands it over to a
    /// node of a newer release signed by the release workflow (docs/design.md, section 10).
    #[arg(long)]
    no_successor: bool,
    /// The number of nodes the owner grants to, this one included (1 to 64). Each enforces its
    /// part of the limits of callers and of the spending per day and 30 days, rounded down.
    #[arg(long, value_name = "N", default_value_t = 1,
          value_parser = clap::value_parser!(u32).range(1..=i64::from(engine::grant::MAX_NODES)))]
    nodes: u32,
    #[command(flatten)]
    deliver: Deliver,
}

#[derive(Args)]
struct HandOverArgs {
    /// The vsock CID of the running enclave, which hands over.
    #[arg(long, required_unless_present = "listen", conflicts_with = "listen")]
    from_cid: Option<u32>,
    /// The vsock CID of the enclave that takes over, on this instance.
    #[arg(long, required_unless_present = "to", conflicts_with = "to")]
    to_cid: Option<u32>,
    /// The other instance, where `credentials hand-over --listen` runs, as host:port.
    #[arg(long, value_name = "HOST:PORT")]
    to: Option<String>,
    /// On the instance that takes over: wait on this address for the one connection of the
    /// instance that hands over (its --to), and carry it to --to-cid. Let only that instance
    /// reach it, for example through an SSH tunnel to 127.0.0.1.
    #[arg(long, value_name = "HOST:PORT", requires = "to_cid", conflicts_with_all = ["statement", "to"])]
    listen: Option<String>,
    /// The successor statement of the newer release (`successor.json` of its release).
    /// Without it, the enclave that takes over must run the same image.
    #[arg(long, value_name = "FILE", requires = "bundle")]
    statement: Option<PathBuf>,
    /// Its Sigstore bundle (`successor.sigstore.json`).
    #[arg(long, value_name = "FILE", requires = "statement")]
    bundle: Option<PathBuf>,
    /// The approval of the newer release (`measurements.approval` of its release).
    #[arg(long, value_name = "FILE", requires = "statement")]
    approval: Option<PathBuf>,
}

#[derive(Args)]
struct DrainArgs {
    /// The vsock CID of the enclave.
    #[arg(long)]
    cid: u32,
    /// How long to wait at most.
    #[arg(long, value_name = "SECONDS", default_value_t = 660)]
    timeout: u64,
    /// Has the node start new calls again, and does not wait.
    #[arg(long, conflicts_with = "timeout")]
    undo: bool,
}

#[derive(Subcommand)]
enum ReleaseCommand {
    /// Checks that the release workflow signed the measurements at the commit you name, shows
    /// them, and signs them with `ssh-keygen`, which asks for the passphrase of the key. Attach
    /// the file to the release as `measurements.approval`.
    Approve(release::ApproveArgs),
}

#[derive(Subcommand)]
enum StandbyCommand {
    /// On the instance of the node: has it admit an enclave that `credentials host
    /// --standby-of` started. Both check that the other runs their own image. The node goes on.
    Admit {
        /// The vsock CID of the enclave of the node.
        #[arg(long)]
        cid: u32,
        /// The instance of the standby, where `credentials hand-over --listen` runs, as
        /// host:port.
        #[arg(long, value_name = "HOST:PORT", required_unless_present = "to_cid")]
        to: Option<String>,
        /// The vsock CID of a standby on this instance.
        #[arg(long, conflicts_with = "to")]
        to_cid: Option<u32>,
    },
    /// On the instance of the standby: has it take the place of its node now, without waiting
    /// for `credentials host` to find the node gone. The node takes no act from then on.
    TakePlace {
        /// The vsock CID of the enclave of the standby.
        #[arg(long)]
        cid: u32,
    },
}

#[derive(Args)]
struct AttestArgs {
    /// The attestation document (CBOR, as the node returns it), or `-` for stdin.
    #[arg(long, value_name = "FILE", allow_hyphen_values = true)]
    document: PathBuf,
    /// The nonce the document was asked for (base64url, at least 16 bytes).
    // Base64url may start with `-`.
    #[arg(long, allow_hyphen_values = true)]
    nonce: String,
    /// The measurements.json of the releases to accept (one object or an array).
    #[arg(long, value_name = "FILE")]
    measurements: PathBuf,
    /// The Sigstore bundle of the measurements (`measurements.sigstore.json` of the release):
    /// they count only if the release workflow signed them. Needs --minimum-release.
    #[arg(long, value_name = "FILE", requires_all = ["measurements", "minimum_release"])]
    measurements_bundle: Option<PathBuf>,
    /// The oldest release to accept, such as v1.2.0.
    #[arg(long, value_name = "RELEASE", requires = "measurements_bundle")]
    minimum_release: Option<String>,
    /// The approval of the release (`measurements.approval`), a second signature by a key kept
    /// away from GitHub: asked for once a release key is compiled in.
    #[arg(long, value_name = "FILE", requires = "measurements_bundle")]
    approval: Option<PathBuf>,
    /// The node identity JSON: also checks that the user data of the document is its report
    /// data, so the keys in it belong to the attested enclave.
    #[arg(long, value_name = "FILE")]
    identity: Option<PathBuf>,
    /// Also checks that the node stores its log in this Amazon S3 bucket under Object Lock,
    /// given as region/account/bucket.
    #[arg(long, value_name = "REGION/ACCOUNT/BUCKET", requires = "identity")]
    log_bucket: Option<LogBucket>,
}

#[derive(Args)]
struct RevokeArgs {
    /// The device key file.
    #[arg(long)]
    device: PathBuf,
    /// The owner.
    #[arg(long)]
    owner: String,
    /// The node identity JSON.
    #[arg(long)]
    node: PathBuf,
    #[command(flatten)]
    deliver: Deliver,
}

#[derive(Args)]
struct DeviceArgs {
    /// The key file of a device the node already knows for the owner.
    #[arg(long)]
    device: PathBuf,
    /// The owner.
    #[arg(long)]
    owner: String,
    /// The node identity JSON.
    #[arg(long)]
    node: PathBuf,
    /// The public key of the other device (base64url, or @file holding it).
    #[arg(long, allow_hyphen_values = true)]
    target: String,
    #[command(flatten)]
    deliver: Deliver,
}

#[derive(Subcommand)]
enum DeviceCommand {
    /// Vouches for another device of the owner on the node.
    Endorse(DeviceArgs),
    /// Withdraws another device of the owner (lost, sold, replaced) on the node.
    Retire(DeviceArgs),
}

#[derive(Args)]
struct CallCommon {
    /// The caller key file.
    #[arg(long)]
    caller_key: PathBuf,
    /// The name of the caller in the policy.
    #[arg(long)]
    caller: String,
    /// The node identity JSON.
    #[arg(long)]
    node: PathBuf,
    /// The record to use. With --send, a new record the node hands back replaces this file.
    #[arg(long)]
    record: PathBuf,
    /// Names this call (1 to 128 visible characters): sent again under the same key, it is
    /// answered as the first time and does not run again.
    #[arg(long)]
    idempotency_key: Option<String>,
    #[command(flatten)]
    deliver: Deliver,
}

#[derive(Args)]
struct HttpCallArgs {
    #[command(flatten)]
    common: CallCommon,
    /// The operation of the policy.
    #[arg(long)]
    operation: String,
    /// The method of the caller's request; leave it out when every step sends a fixed request.
    #[arg(long)]
    method: Option<String>,
    /// The host of the request.
    #[arg(long, requires = "method")]
    host: Option<String>,
    /// The port of the request.
    #[arg(long, default_value_t = 443, requires = "method")]
    port: u16,
    /// The path and query of the request.
    #[arg(long, requires = "method")]
    path: Option<String>,
    /// A header 'Name: value'. Repeat it.
    #[arg(long = "header", value_name = "NAME: VALUE", requires = "method")]
    headers: Vec<String>,
    /// The body: @path, env:VAR or literal text.
    #[arg(long, requires = "method")]
    body: Option<String>,
}

#[derive(Args)]
struct DeriveCallArgs {
    #[command(flatten)]
    common: CallCommon,
    /// The operation of the policy.
    #[arg(long)]
    operation: String,
    /// The input ($input of the template): @path, env:VAR or literal text.
    #[arg(long)]
    input: String,
}

#[derive(Args)]
struct ResumeCallArgs {
    #[command(flatten)]
    common: CallCommon,
    /// The operation of the call that waits.
    #[arg(long)]
    operation: String,
    /// The waiting operation: the reply `call --send` printed (or its `ok` member).
    #[arg(long, value_name = "FILE")]
    pending: PathBuf,
}

#[derive(Subcommand)]
enum CallCommand {
    /// An HTTP operation.
    Http(HttpCallArgs),
    /// A derive operation.
    Derive(DeriveCallArgs),
    /// The description of a typed record: its public fields and masks, never a secret field.
    Describe(CallCommon),
    /// Goes on with an operation that waited, once the owner answered or approved: the same
    /// caller, record (the one the node handed back last) and operation.
    Resume(ResumeCallArgs),
}

#[derive(Args)]
struct AnswerArgs {
    /// The key file of a device of the owner.
    #[arg(long)]
    device: PathBuf,
    /// The owner.
    #[arg(long)]
    owner: String,
    /// The node identity JSON.
    #[arg(long)]
    node: PathBuf,
    /// The waiting operation: the reply `call --send` printed (or its `ok` member).
    #[arg(long, value_name = "FILE")]
    pending: PathBuf,
    /// The code: @path or env:VAR, never on the command line.
    #[arg(long, value_name = "@PATH|env:VAR")]
    code: String,
    #[command(flatten)]
    deliver: Deliver,
}

#[derive(Args)]
struct ApproveArgs {
    /// The key file of a device of the owner.
    #[arg(long)]
    device: PathBuf,
    /// The node identity JSON.
    #[arg(long)]
    node: PathBuf,
    /// The waiting operation: the reply `call --send` printed (or its `ok` member). Without
    /// --hash, its summary is printed with its hash and nothing is signed.
    #[arg(long, value_name = "FILE")]
    pending: PathBuf,
    /// The hash a run without --hash printed: the summary is approved only if it is still the
    /// one that was read.
    #[arg(long, value_name = "HASH", allow_hyphen_values = true)]
    hash: Option<String>,
    #[command(flatten)]
    deliver: Deliver,
}

#[derive(Args)]
struct ServeArgs {
    /// The node key file.
    #[arg(long)]
    key: PathBuf,
    /// The log: one signed entry per line; created when missing. The latest checkpoint is
    /// written next to it as LOG.head.json.
    #[arg(long)]
    log: PathBuf,
    /// The address to listen on. Anything but loopback prints a warning.
    #[arg(long, default_value = "127.0.0.1:8700")]
    listen: String,
    /// A checkpoint the log must reach, such as a copy of LOG.head.json kept where the
    /// operator cannot roll it back.
    #[arg(long)]
    anchor: Option<PathBuf>,
    /// Store the log in this Amazon S3 bucket before each act, as region/account/bucket; LOG
    /// is a copy then. At start the node adds the entries LOG lacks, so an older copy of LOG
    /// does not bring back what was revoked, and does not start while the bucket cannot be
    /// read. The bucket needs versioning and Object Lock: every entry is kept for 365 days and
    /// nobody can delete it.
    #[arg(long, value_name = "REGION/ACCOUNT/BUCKET")]
    log_bucket: Option<LogBucket>,
    /// A shell command that prints the AWS credentials for --log-bucket in the form of
    /// `credential_process`. Without it, the role of the EC2 instance is used.
    #[arg(long, value_name = "COMMAND", requires = "log_bucket")]
    log_credentials: Option<String>,
    /// Calls that run at once, besides browser fills and streaming calls; what owners' devices
    /// sign (grant, revoke, pin...) does not wait for them.
    #[arg(long, default_value_t = server::DEFAULT_THREADS)]
    threads: usize,
    /// Calls one owner may run at once; half of --threads by default. A further one is
    /// answered 429.
    #[arg(long, value_name = "N")]
    owner_threads: Option<usize>,
    /// Streaming calls at once; beyond it the server answers 503.
    #[arg(long, default_value_t = server::DEFAULT_STREAMS)]
    streams: usize,
    /// Connections one owner may keep open at once (at most 16); half of --streams by default.
    #[arg(long, value_name = "N")]
    owner_streams: Option<usize>,
    /// Calls and log entries of one owner per second in the long run, five minutes of it at
    /// once. A call of one request writes two entries, so it counts three.
    #[arg(long, value_name = "N", default_value_t = server::DEFAULT_OWNER_ENTRIES,
          value_parser = clap::value_parser!(u32).range(1..))]
    owner_entries: u32,
    /// Most connections open at once; beyond it the server answers 503. Each client has
    /// 2 seconds to send the head of its request and 10 for all of it.
    #[arg(long, default_value_t = serve::DEFAULT_MAX_CONNECTIONS)]
    max_connections: usize,
    /// Largest request body, in bytes; a larger one is refused (413) before it is read.
    #[arg(long, value_name = "BYTES", default_value_t = serve::DEFAULT_MAX_BODY)]
    max_body: usize,
    /// Bytes of request bodies held at once, across connections; past it a request is
    /// answered 503 before its body is read. Memory for bodies is about three times this
    /// (the bytes, the JSON read from them, the values decoded from that).
    #[arg(long, value_name = "BYTES", default_value_t = serve::DEFAULT_MAX_BUFFERED)]
    max_buffered: usize,
    /// On SIGTERM or SIGINT the server takes no new request, answers those that run and
    /// exits; it cuts what still runs after this many seconds. The default lets a call end.
    #[arg(long, value_name = "SECONDS", default_value_t = serve::DEFAULT_DRAIN_SECS)]
    drain_timeout: u64,
}

#[derive(Args)]
struct HostArgs {
    /// The vsock CID of the enclave (`nitro-cli describe-enclaves`).
    #[arg(long)]
    enclave_cid: u32,
    /// The directory of the logs: one JSONL file per node key (a restarted enclave is a new
    /// node), each with its latest checkpoint next to it.
    #[arg(long)]
    log_dir: PathBuf,
    /// The Amazon S3 bucket the node stores its log in before it acts, as
    /// region/account/bucket; the files in --log-dir are a copy then. The bucket needs
    /// versioning and Object Lock: every entry is kept for 365 days and nobody can delete it.
    #[arg(long, value_name = "REGION/ACCOUNT/BUCKET")]
    log_bucket: Option<LogBucket>,
    /// A shell command that prints the AWS credentials for --log-bucket in the form of
    /// `credential_process` (such as `aws configure export-credentials --format process`).
    /// Without it, the role of the EC2 instance is used.
    #[arg(long, value_name = "COMMAND", requires = "log_bucket")]
    log_credentials: Option<String>,
    /// The TCP address clients connect to; each connection is forwarded to the enclave.
    #[arg(long, default_value = "127.0.0.1:8700")]
    listen: String,
    /// A destination the egress relay may connect to, as host:port, or relay datagrams to, as
    /// udp/host:port (repeat it). Without any, the relay connects wherever the node asks (the
    /// node checks the signed policies).
    #[arg(long, value_name = "HOST:PORT", value_parser = host::parse_allow)]
    allow: Vec<String>,
    /// The vsock port of the node server in the enclave.
    #[arg(long, default_value_t = relay::HTTP_PORT)]
    http_port: u32,
    /// The vsock port of the egress relay on this host.
    #[arg(long, default_value_t = relay::EGRESS_PORT)]
    egress_port: u32,
    /// The vsock port of the log writer on this host.
    #[arg(long, default_value_t = relay::LOG_PORT)]
    log_port: u32,
    /// Most client connections open at once; beyond it the host answers 503.
    #[arg(long, default_value_t = serve::DEFAULT_MAX_CONNECTIONS)]
    max_connections: usize,
    /// Most of them from one client address (an IPv6 /64 counts as one); beyond it the host
    /// answers 429. Without it one client may take them all. Behind a load balancer, use it
    /// with --proxy-protocol, or every client has the address of the balancer.
    #[arg(long, value_name = "N")]
    max_per_client: Option<usize>,
    /// Expect a PROXY protocol header (version 1 or 2) at the start of each connection, as a
    /// load balancer sends it, and refuse a connection without one. Only when nothing but the
    /// balancer can reach --listen: the header is believed.
    #[arg(long)]
    proxy_protocol: bool,
    /// Start the enclave as a standby of the node behind this address (host:port of its
    /// `credentials host`, not of a load balancer). Once the node admitted it (`credentials
    /// standby admit`) it follows its log, and takes its place when the node is silent.
    #[arg(long, value_name = "HOST:PORT", requires = "log_bucket")]
    standby_of: Option<String>,
    /// How long the node must be silent.
    #[arg(long, value_name = "SECONDS", default_value_t = 15, requires = "standby_of",
          value_parser = clap::value_parser!(u64).range(5..=3600))]
    standby_after: u64,
    /// On SIGTERM or SIGINT the host takes no new connection, waits for those the node still
    /// serves and exits; it cuts what is still open after this many seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = serve::DEFAULT_DRAIN_SECS)]
    drain_timeout: u64,
}

#[derive(Subcommand)]
enum NodeCommand {
    /// Prints the identity of a node (its log key and seal key) as JSON.
    Identity {
        /// From the node key file.
        #[arg(long, required_unless_present = "url", conflicts_with = "url")]
        key: Option<PathBuf>,
        /// From a running node server, such as http://127.0.0.1:8700.
        #[arg(long)]
        url: Option<String>,
        /// Writes it to this file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn device_key(path: &Path) -> Res<DeviceKey> {
    let mut bytes = files::read_key32(path)?;
    Ok(DeviceKey::from_bytes(&mut bytes))
}

fn caller_key(path: &Path) -> Res<CallerKey> {
    let mut bytes = files::read_key32(path)?;
    Ok(CallerKey::from_bytes(&mut bytes))
}

fn user_key(path: &Path) -> Res<UserKey> {
    let mut bytes = files::read_key32(path)?;
    Ok(UserKey::from_bytes(&mut bytes))
}

fn engine(context: &str) -> impl FnOnce(engine::Error) -> String + '_ {
    move |e| format!("{context}: {e}")
}

fn keygen(kind: KeyKind, out: &Path) -> Res<()> {
    let public = match kind {
        KeyKind::Device => {
            let key = DeviceKey::generate();
            files::write_secret_file(out, files::key_text(&key.to_bytes()).as_bytes())?;
            Some(key.public().to_b64())
        }
        KeyKind::Caller => {
            let key = CallerKey::generate();
            files::write_secret_file(out, files::key_text(&key.to_bytes()).as_bytes())?;
            Some(key.public().to_b64())
        }
        KeyKind::Node => {
            let key = NodeKey::generate();
            files::write_secret_file(out, files::key_text(&key.to_bytes()).as_bytes())?;
            Some(key.public().to_b64())
        }
        KeyKind::User => {
            let key = UserKey::generate();
            let mut text = key.to_b64();
            text.push('\n');
            files::write_secret_file(out, text.as_bytes())?;
            None
        }
    };
    match public {
        Some(public) => println!("{public}"),
        None => eprintln!("wrote the user key to {}", out.display()),
    }
    Ok(())
}

fn pubkey(kind: PublicKind, key: &Path) -> Res<()> {
    let public = match kind {
        PublicKind::Device => device_key(key)?.public().to_b64(),
        PublicKind::Caller => caller_key(key)?.public().to_b64(),
        PublicKind::Node => serve::node_key(key)?.public().to_b64(),
    };
    println!("{public}");
    Ok(())
}

/// What a policy file holds.
enum PolicyFile {
    /// A policy as written by hand.
    Unsigned(Policy),
    /// A policy signed by `credentials policy sign`.
    Signed(SignedPolicy),
}

/// Reads a policy file, signed or not, and tells which one it is from its keys, so a mix-up
/// gets a clear message instead of a serde error about an unknown field.
fn read_policy_file(path: &Path) -> Res<PolicyFile> {
    let value = files::read_json_value(path)?;
    let signed = value
        .as_object()
        .is_some_and(|o| o.contains_key("policy") && o.contains_key("signature"));
    if signed {
        files::from_json_value_refined(path, value, inside_step).map(PolicyFile::Signed)
    } else {
        files::from_json_value_refined(path, value, inside_step).map(PolicyFile::Unsigned)
    }
}

/// The error of the step at `at`, read again as its kind: serde stops at a step (an
/// internally tagged enum), so `operations[0].steps[0]: missing field `port`` becomes
/// `operations[0].steps[0].destinations[0]: missing field `port``. Loops and branches are
/// followed down to the step inside them.
fn inside_step(document: &Value, at: &str) -> Option<(String, String)> {
    use engine::policy::{Await, Branch, Compute, Open, Receive, Repeat, Return, RunModule, Send};
    fn check<T: serde::de::DeserializeOwned>(step: &Value) -> Option<(String, String)> {
        serde_path_to_error::deserialize::<_, T>(step)
            .err()
            .map(|e| (e.path().to_string(), e.into_inner().to_string()))
    }
    let mut step = files::at_path(document, at)?.as_object()?.clone();
    let kind = step.remove("do")?;
    let step = Value::Object(step);
    let (inner, message) = match kind.as_str()? {
        "open" => check::<Open>(&step),
        "send" => check::<Send>(&step),
        "receive" => check::<Receive>(&step),
        "compute" => check::<Compute>(&step),
        "run" => check::<RunModule>(&step),
        "return" => check::<Return>(&step),
        "repeat" => check::<Repeat>(&step),
        "if" => check::<Branch>(&step),
        "await" => check::<Await>(&step),
        _ => None,
    }?;
    let (inner, message) = inside_step(&step, &inner).unwrap_or((inner, message));
    let at = if inner == "." {
        at.to_string()
    } else {
        format!("{at}.{inner}")
    };
    Some((at, message))
}

/// An unsigned policy, validated; a signed one is refused with what to do instead.
fn read_policy(path: &Path) -> Res<Policy> {
    let policy = match read_policy_file(path)? {
        PolicyFile::Unsigned(policy) => policy,
        PolicyFile::Signed(_) => {
            return Err(format!(
                "{}: this policy is already signed; sign the unsigned policy JSON instead",
                path.display()
            )
            .into());
        }
    };
    policy
        .validate()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(policy)
}

/// A signed policy; an unsigned one is refused with what to do instead.
fn read_signed_policy(path: &Path) -> Res<SignedPolicy> {
    match read_policy_file(path)? {
        PolicyFile::Signed(policy) => Ok(policy),
        PolicyFile::Unsigned(_) => Err(format!(
            "{}: this policy is not signed; run `credentials policy sign {} --device <device key> --out <signed policy>` first",
            path.display(),
            path.display()
        )
        .into()),
    }
}

/// A device public key given as base64url or `@file`.
fn device_public_key(spec: &str) -> Res<DevicePublicKey> {
    let text = match spec.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|e| Failure::io(format!("cannot read {path}: {e}")))?,
        None => spec.to_string(),
    };
    DevicePublicKey::from_b64(text.trim()).map_err(|_| {
        Failure::usage(format!(
            "{spec}: not a device public key (base64url, or @file holding one); the public key of a key file is `credentials pubkey device --key <file>`"
        ))
    })
}

/// `--valid`: minutes, or a number with a unit.
fn parse_valid(text: &str) -> Result<Duration, String> {
    let (number, unit) = match text.char_indices().last() {
        Some((at, c)) if c.is_ascii_alphabetic() => (text.get(..at).unwrap_or(""), c),
        _ => (text, 'm'),
    };
    let seconds_per = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return Err(format!("{text:?}: the unit is s, m, h or d")),
    };
    let count: u64 = number
        .parse()
        .map_err(|_| format!("{text:?}: expected minutes, or a number with s, m, h or d"))?;
    if count == 0 {
        return Err(format!("{text:?}: a grant lasts more than zero"));
    }
    Ok(Duration::from_secs(count.saturating_mul(seconds_per)))
}

fn policy_check(path: &Path, device: Option<&str>, device_key_file: Option<&Path>) -> Res<()> {
    let policy = match read_policy_file(path)? {
        PolicyFile::Unsigned(policy) => {
            if device.is_some() || device_key_file.is_some() {
                return Err(Failure::usage(format!(
                    "{}: this policy is not signed, so --device has nothing to check",
                    path.display()
                )));
            }
            policy
                .validate()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            println!("unsigned policy");
            policy
        }
        PolicyFile::Signed(signed) => {
            let key = match (device, device_key_file) {
                (Some(spec), _) => Some(device_public_key(spec)?),
                (None, Some(file)) => Some(device_key(file)?.public()),
                (None, None) => None,
            };
            match key {
                Some(key) => {
                    signed
                        .verify(&key)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    println!(
                        "signed policy: the signature of device {} verifies",
                        key.to_b64()
                    );
                }
                None => {
                    signed
                        .policy
                        .validate()
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    println!(
                        "signed policy: signature not checked (a signed policy does not name its signer; give --device <public key> to check it)"
                    );
                }
            }
            signed.policy
        }
    };
    for line in policy.summary() {
        println!("{line}");
    }
    Ok(())
}

/// Checks the values of `seal` against the rules of the engine first, so the message names
/// the field and the rule. `before` is the size of the values already in `fields`.
fn check_field(fields: &Fields, before: usize, name: &str, value: &[u8], spec: &str) -> Res<()> {
    let token = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !token {
        return Err(Failure::usage(format!(
            "--field {spec:?}: the name must be 1 to 64 letters, digits, '-' or '_'"
        )));
    }
    if fields.names().contains(&name) {
        return Err(Failure::usage(format!("field `{name}` is given twice")));
    }
    if value.is_empty() {
        return Err(format!(
            "field `{name}` is empty (from {spec:?}); a value needs at least one byte"
        )
        .into());
    }
    if fields.names().len() >= engine::fields::MAX_FIELDS {
        return Err(format!(
            "field `{name}`: a record holds at most {} fields",
            engine::fields::MAX_FIELDS
        )
        .into());
    }
    let total = before.saturating_add(value.len());
    if total > engine::fields::MAX_TOTAL {
        return Err(format!(
            "field `{name}` is too large: the values of a record hold at most {} bytes in all ({total} given)",
            engine::fields::MAX_TOTAL
        )
        .into());
    }
    Ok(())
}

fn seal(args: &SealArgs) -> Res<()> {
    let key = user_key(&args.user_key)?;
    let policy = read_signed_policy(&args.policy)?;
    let record = if let Some(from) = &args.from {
        let old: Record = files::read_json(from)?;
        old.rewrap(&key, policy)
            .map_err(engine("cannot rewrap the record"))?
    } else {
        let (Some(id), Some(owner)) = (&args.id, &args.owner) else {
            return Err(Failure::usage(
                "--id and --owner are required without --from",
            ));
        };
        let mut fields = Fields::new();
        let mut total = 0usize;
        for spec in &args.fields {
            let (name, source) = spec.split_once('=').ok_or_else(|| {
                Failure::usage(format!(
                    "--field {spec:?}: expected NAME=@PATH or NAME=env:VAR"
                ))
            })?;
            let mut value = files::secret_value(source)?;
            check_field(&fields, total, name, &value, spec)?;
            total = total.saturating_add(value.len());
            fields
                .insert(name, std::mem::take(&mut *value))
                .map_err(engine(&format!("field `{name}`")))?;
        }
        Record::seal(&key, id, owner, policy, &fields).map_err(engine("cannot seal"))?
    };
    files::write_json(&args.out, &record)?;
    eprintln!(
        "wrote record {} of {} at generation {} to {}",
        record.id,
        record.owner,
        record.generation,
        args.out.display()
    );
    Ok(())
}

/// Writes, sends or prints a document. Fails with the exit code of the status when the node
/// refused it.
fn deliver<T: Serialize>(value: &T, deliver: &Deliver, endpoint: &str) -> Res<()> {
    if let Some(out) = &deliver.out {
        files::write_json(out, value)?;
        eprintln!("wrote {}", out.display());
    }
    if let Some(url) = &deliver.send {
        let body = serde_json::to_vec(value).map_err(|e| format!("cannot encode JSON: {e}"))?;
        let reply = client::request(url, "POST", endpoint, Some(&body))?;
        println!("{}", String::from_utf8_lossy(&reply.body));
        return reply.check(url);
    }
    if deliver.out.is_none() {
        print!("{}", files::to_json(value)?);
    }
    Ok(())
}

fn pin(args: &PinArgs) -> Res<()> {
    let device = device_key(&args.device)?;
    let record: Record = files::read_json(&args.record)?;
    let pin = device.pin(&record).map_err(engine("cannot pin"))?;
    deliver(&pin, &args.deliver, "/pin")
}

fn grant(args: &GrantArgs) -> Res<()> {
    let device = device_key(&args.device)?;
    let key = user_key(&args.user_key)?;
    let node: NodeIdentity = files::read_json(&args.node)?;
    match (&args.attestation, &args.nonce, &args.measurements) {
        (Some(document), Some(nonce), Some(measurements)) => {
            let accepted = Accepted {
                measurements,
                signed: args
                    .measurements_bundle
                    .as_deref()
                    .zip(args.minimum_release.as_deref()),
                approval: args.approval.as_deref(),
            };
            if accepted.signed.is_none() {
                eprintln!(
                    "warning: no --measurements-bundle given: only {} says that these are the \
                     measurements of a release",
                    measurements.display()
                );
            }
            let verified = attestation::check(document, nonce, &accepted, Some(&node))?;
            eprintln!(
                "attestation verified: release {}, module {}, at {}; it vouches for the node identity",
                verified.release,
                verified.module_id,
                verify::rfc3339(verified.timestamp_ms)
            );
        }
        (None, None, None) => eprintln!(
            "warning: no --attestation given: nothing shows that the node runs an accepted release \
             (see `credentials attest --help`)"
        ),
        _ => {
            return Err(Failure::usage(
                "--attestation, --nonce and --measurements go together",
            ));
        }
    }
    if let Some(bucket) = &args.log_bucket {
        attestation::check_log_bucket(&node, bucket)?;
    }
    let mut terms = GrantTerms::new(&args.owner, args.valid).one_of(args.nodes);
    if args.no_successor {
        terms = terms.without_successor();
    }
    if args.pins.is_empty() {
        eprintln!(
            "warning: no --pin given: the node refuses every call on a record of {} until the \
             record is pinned (here with --pin <record>, or later with `credentials pin`)",
            args.owner
        );
    }
    for path in &args.pins {
        let record: Record = files::read_json(path)?;
        if record.owner != args.owner {
            return Err(Failure::usage(format!(
                "{}: the record belongs to {}, not {}",
                path.display(),
                record.owner,
                args.owner
            )));
        }
        terms = terms.pin(&record);
    }
    let sealed = device
        .grant(&key, &node, terms)
        .map_err(engine("cannot grant"))?;
    deliver(&sealed, &args.deliver, "/grant")
}

fn log_bucket(
    bucket: Option<LogBucket>,
    command: Option<String>,
) -> Option<(LogBucket, host::credentials::Source)> {
    use host::credentials::Source;
    let source = command.map_or(Source::InstanceRole, Source::Command);
    bucket.map(|bucket| (bucket, source))
}

fn hand_over(args: &HandOverArgs) -> Res<()> {
    if let (Some(listen), Some(to_cid)) = (&args.listen, args.to_cid) {
        return host::receive_hand_over(listen, to_cid).map_err(|e| match e {
            host::Error::Unsupported => Failure::usage(e.to_string()),
            host::Error::Io { .. } => Failure::io(e.to_string()),
        });
    }
    let to = match (&args.to, args.to_cid) {
        (Some(address), _) => host::To::Address(address.clone()),
        (None, Some(cid)) => host::To::Cid(cid),
        (None, None) => return Err(Failure::usage("give --to-cid or --to".to_string())),
    };
    let Some(from_cid) = args.from_cid else {
        return Err(Failure::usage("give --from-cid".to_string()));
    };
    let read = |path: &Path| {
        std::fs::read(path).map_err(|e| Failure::io(format!("{}: {e}", path.display())))
    };
    let statement = match (&args.statement, &args.bundle) {
        (Some(statement), Some(bundle)) => {
            let approval = args.approval.as_deref().map(release::read_approval);
            let (statement, signed) = (read(statement)?, read(bundle)?);
            Some(
                continuity::SignedStatement::from_files(&statement, &signed, approval.transpose()?)
                    .map_err(|e| Failure::usage(format!("{}: {e}", bundle.display())))?,
            )
        }
        _ => None,
    };
    match host::hand_over(from_cid, &to, statement.as_ref()) {
        Ok(taken) => {
            eprintln!(
                "handed over: {} owners, {} grants; the old node refuses every act from now on",
                taken.owners, taken.grants
            );
            Ok(())
        }
        Err(host::HandOverError::Host(e @ host::Error::Unsupported)) => {
            Err(Failure::usage(e.to_string()))
        }
        Err(e) => Err(Failure::new(1, e.to_string())),
    }
}

fn drain(args: &DrainArgs) -> Res<()> {
    let start = Instant::now();
    loop {
        let waiting = host::close(args.cid, !args.undo).map_err(|e| match e {
            host::HandOverError::Host(e @ host::Error::Unsupported) => {
                Failure::usage(e.to_string())
            }
            e => Failure::new(1, e.to_string()),
        })?;
        if args.undo {
            eprintln!("the node starts new calls again");
            return Ok(());
        }
        if waiting == 0 {
            eprintln!("nothing waits: the node can hand over, or its host and enclave can stop");
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(args.timeout) {
            return Err(Failure::io(format!(
                "{waiting} operations still wait for a code or an approval"
            )));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn standby(command: &StandbyCommand) -> Res<()> {
    let (result, done) = match command {
        StandbyCommand::Admit { cid, to, to_cid } => {
            let to = match (to, to_cid) {
                (Some(address), _) => host::To::Address(address.clone()),
                (None, Some(cid)) => host::To::Cid(*cid),
                (None, None) => return Err(Failure::usage("give --to or --to-cid")),
            };
            (
                host::admit_standby(*cid, &to),
                "admitted: the standby reads the log of the node now",
            )
        }
        StandbyCommand::TakePlace { cid } => (
            host::take_place(*cid),
            "the standby takes the place of its node: it answers in about 20 seconds",
        ),
    };
    match result {
        Ok(()) => {
            eprintln!("{done}");
            Ok(())
        }
        Err(host::HandOverError::Host(e @ host::Error::Unsupported)) => {
            Err(Failure::usage(e.to_string()))
        }
        Err(e) => Err(Failure::new(1, e.to_string())),
    }
}

fn revoke(args: &RevokeArgs) -> Res<()> {
    let device = device_key(&args.device)?;
    let node: NodeIdentity = files::read_json(&args.node)?;
    let revocation = device
        .revoke(&args.owner, &node.log_key, now_ms())
        .map_err(engine("cannot revoke"))?;
    deliver(&revocation, &args.deliver, "/revoke")
}

fn device_change(command: &DeviceCommand) -> Res<()> {
    let (DeviceCommand::Endorse(args) | DeviceCommand::Retire(args)) = command;
    let device = device_key(&args.device)?;
    let node: NodeIdentity = files::read_json(&args.node)?;
    let target = device_public_key(&args.target)?;
    match command {
        DeviceCommand::Endorse(_) => {
            let endorsement = device
                .endorse(&args.owner, &node.log_key, &target, now_ms())
                .map_err(engine("cannot endorse"))?;
            deliver(&endorsement, &args.deliver, "/device/add")
        }
        DeviceCommand::Retire(_) => {
            let retirement = device
                .retire(&args.owner, &node.log_key, &target, now_ms())
                .map_err(engine("cannot retire"))?;
            deliver(&retirement, &args.deliver, "/device/retire")
        }
    }
}

fn parse_method(text: &str) -> Res<Method> {
    serde_json::from_value(Value::String(text.to_ascii_uppercase()))
        .map_err(|_| Failure::usage(format!("{text}: not a method the engine knows")))
}

fn http_body(args: &HttpCallArgs) -> Res<Body> {
    let Some(method) = &args.method else {
        return Ok(Body::http_fixed());
    };
    let (Some(host), Some(path)) = (&args.host, &args.path) else {
        return Err(Failure::usage("--method needs --host and --path"));
    };
    let mut request = Request::new(
        parse_method(method)?,
        Destination::new(host, args.port),
        path,
    );
    for header in &args.headers {
        let (name, value) = header
            .split_once(':')
            .ok_or_else(|| format!("--header {header:?}: expected 'Name: value'"))?;
        request
            .headers
            .push((name.trim().to_string(), value.trim().to_string()));
    }
    if let Some(body) = &args.body {
        request.body = files::data_value(body)?;
    }
    Ok(Body::http(request))
}

/// Reads a waiting operation: the reply of `call --send` as it was printed, or its `ok`.
fn read_pending(path: &Path) -> Res<Pending> {
    let value = files::read_json_value(path)?;
    let value = match value.get("ok") {
        Some(ok) => ok.clone(),
        None => value,
    };
    let pending: Pending = files::from_json_value(path, value)?;
    if let Pending::ApprovalRequired { id, summary } = &pending {
        // What `call resume` names must be what the device signs.
        if *id != summary.id {
            return Err(Failure::usage(format!(
                "{}: the id of the operation is not the id of its summary",
                path.display()
            )));
        }
        summary.validate().map_err(|e| {
            Failure::usage(format!(
                "{}: the approval summary is malformed: {e}",
                path.display()
            ))
        })?;
    }
    Ok(pending)
}

/// The kind and id of the operation a `/call` reply says waits, if it does.
fn waiting(answer: &Value) -> Option<(String, String)> {
    let ok = answer.get("ok")?;
    let kind = ok.get("kind")?.as_str()?;
    if kind != "challenge" && kind != "approval_required" {
        return None;
    }
    let id = ok.get("id").and_then(Value::as_str).unwrap_or("");
    Some((kind.to_string(), id.to_string()))
}

fn call(common: &CallCommon, operation: &str, body: Body) -> Res<()> {
    let key = caller_key(&common.caller_key)?;
    let node: NodeIdentity = files::read_json(&common.node)?;
    let record: Record = files::read_json(&common.record)?;
    let call = key
        .sign_call_with(
            &common.caller,
            &node.log_key,
            record,
            operation,
            body,
            now_ms(),
            CallTerms {
                idempotency_key: common.idempotency_key.as_deref(),
                ..CallTerms::default()
            },
        )
        .map_err(engine("cannot sign the call"))?;
    if let Some(out) = &common.deliver.out {
        files::write_json(out, &call)?;
        eprintln!("wrote {}", out.display());
    }
    let Some(url) = &common.deliver.send else {
        if common.deliver.out.is_none() {
            print!("{}", files::to_json(&call)?);
        }
        return Ok(());
    };
    let json = serde_json::to_vec(&call).map_err(|e| format!("cannot encode JSON: {e}"))?;
    let reply = client::request(url, "POST", "/call", Some(&json))?;
    println!("{}", String::from_utf8_lossy(&reply.body));
    let answer = serde_json::from_slice::<Value>(&reply.body).ok();
    if let Some(record) = answer
        .as_ref()
        .and_then(|a| a.get("record"))
        .filter(|r| !r.is_null())
    {
        let record: Record = serde_json::from_value(record.clone())
            .map_err(|e| format!("the node handed back a malformed record: {e}"))?;
        files::write_json(&common.record, &record)?;
        eprintln!(
            "the node sealed the record again: generation {} written to {}",
            record.generation,
            common.record.display()
        );
    }
    reply.check(url)?;
    if let Some((kind, id)) = answer.as_ref().and_then(waiting) {
        let next = if kind == "challenge" {
            "credentials answer"
        } else {
            "credentials approve"
        };
        return Err(Failure::new(
            files::exit::PENDING,
            format!(
                "the operation waits for the owner ({kind}, id {id}): save the reply, have a device of the owner run `{next} --pending <reply>`, then `credentials call resume --pending <reply>`"
            ),
        ));
    }
    Ok(())
}

fn answer(args: &AnswerArgs) -> Res<()> {
    let device = device_key(&args.device)?;
    let node: NodeIdentity = files::read_json(&args.node)?;
    let Pending::Challenge { id, challenge, .. } = read_pending(&args.pending)? else {
        return Err(Failure::usage(format!(
            "{}: the operation waits for an approval, not a code: use `credentials approve`",
            args.pending.display()
        )));
    };
    if challenge == ChallengeKind::External {
        return Err(Failure::usage(format!(
            "{}: an external challenge is answered in the other app, not with a code; resume the call",
            args.pending.display()
        )));
    }
    let code = files::secret_value(&args.code)?;
    let answer = device
        .answer_challenge(&node, &args.owner, id, &code, now_ms())
        .map_err(engine("cannot answer the challenge"))?;
    deliver(&answer, &args.deliver, "/answer")
}

fn approve(args: &ApproveArgs) -> Res<()> {
    let device = device_key(&args.device)?;
    let node: NodeIdentity = files::read_json(&args.node)?;
    let Pending::ApprovalRequired { summary, .. } = read_pending(&args.pending)? else {
        return Err(Failure::usage(format!(
            "{}: the operation waits for a code, not an approval: use `credentials answer`",
            args.pending.display()
        )));
    };
    if summary.node != node.log_key {
        return Err(Failure::usage(format!(
            "{}: the summary is for another node than {}",
            args.pending.display(),
            args.node.display()
        )));
    }
    let hash = engine::encoding::to_b64(
        &summary
            .sha256()
            .map_err(engine("cannot hash the summary"))?,
    );
    for line in summary.lines() {
        eprintln!("  {line}");
    }
    let now = now_ms();
    if now < summary.created_ms || now >= summary.expires_ms {
        return Err("the summary is not open now: it lapsed, or the clocks disagree".into());
    }
    // Two steps, so what is signed is what was read: the first prints, the second signs.
    match &args.hash {
        None => {
            println!("{hash}");
            return Err(Failure::new(
                files::exit::PENDING,
                format!(
                    "nothing signed. Read the lines above; to approve them run `credentials approve` again with the same arguments and `--hash {hash}`"
                ),
            ));
        }
        Some(given) if *given != hash => {
            return Err(Failure::usage(format!(
                "{}: the summary is not the one read (hash {hash}, not {given}): nothing signed",
                args.pending.display()
            )));
        }
        Some(_) => eprintln!("approving the summary above (hash {hash})"),
    }
    let approval = device
        .approve(&summary, now)
        .map_err(engine("cannot approve"))?;
    deliver(&approval, &args.deliver, "/approve")
}

fn node_identity(key: Option<&Path>, url: Option<&str>, out: Option<&Path>) -> Res<()> {
    let identity: NodeIdentity = match (key, url) {
        (Some(key), _) => {
            let key = serve::node_key(key)?;
            Node::new(key, serve::NoSink, SystemClock).identity()
        }
        (None, Some(url)) => {
            let reply = client::request(url, "GET", "/identity", None)?;
            reply.check(url)?;
            serde_json::from_slice(&reply.body)
                .map_err(|e| format!("{url}: not a node identity: {e}"))?
        }
        (None, None) => return Err(Failure::usage("give --key or --url")),
    };
    match out {
        Some(out) => files::write_json(out, &identity),
        None => {
            print!("{}", files::to_json(&identity)?);
            Ok(())
        }
    }
}

fn run(command: Command) -> Res<()> {
    match command {
        Command::Keygen { kind, out } => keygen(kind, &out),
        Command::Pubkey { kind, key } => pubkey(kind, &key),
        Command::Policy(PolicyCommand::Check {
            policy,
            device,
            device_key,
        }) => policy_check(&policy, device.as_deref(), device_key.as_deref()),
        Command::Policy(PolicyCommand::Sign {
            policy,
            device,
            out,
        }) => {
            let policy = read_policy(&policy)?;
            for line in policy.summary() {
                eprintln!("{line}");
            }
            let signed = device_key(&device)?
                .sign_policy(policy)
                .map_err(engine("cannot sign"))?;
            files::write_json(&out, &signed)?;
            eprintln!("wrote {}", out.display());
            Ok(())
        }
        Command::Policy(PolicyCommand::Upgrade { policy, out }) => {
            let bytes = std::fs::read(&policy)
                .map_err(|e| format!("cannot read {}: {e}", policy.display()))?;
            let text = std::str::from_utf8(files::json_text(&policy, &bytes)?)
                .map_err(|e| format!("{}: {e}", policy.display()))?;
            let upgraded = engine::policy::legacy::upgrade_json(text)
                .map_err(|e| format!("{}: {e}", policy.display()))?;
            for note in &upgraded.notes {
                eprintln!("note: {note}");
            }
            if let Err(e) = upgraded.policy.validate() {
                eprintln!("note: the converted policy does not validate yet: {e}");
            }
            files::write_json(&out, &upgraded.policy)?;
            eprintln!("wrote {}", out.display());
            Ok(())
        }
        Command::Seal(args) => seal(&args),
        Command::Pin(args) => pin(&args),
        Command::Grant(args) => grant(&args),
        Command::Attest(args) => attestation::attest(
            &args.document,
            &args.nonce,
            &Accepted {
                measurements: &args.measurements,
                signed: args
                    .measurements_bundle
                    .as_deref()
                    .zip(args.minimum_release.as_deref()),
                approval: args.approval.as_deref(),
            },
            args.identity.as_deref(),
            args.log_bucket.as_ref(),
        ),
        Command::Revoke(args) => revoke(&args),
        Command::Device(command) => device_change(&command),
        Command::Call(CallCommand::Http(args)) => {
            let body = http_body(&args)?;
            call(&args.common, &args.operation, body)
        }
        Command::Call(CallCommand::Derive(args)) => {
            let input = files::data_value(&args.input)?;
            call(&args.common, &args.operation, Body::derive(&input))
        }
        Command::Call(CallCommand::Describe(common)) => {
            call(&common, engine::caller::DESCRIBE, Body::describe())
        }
        Command::Call(CallCommand::Resume(args)) => {
            let id = read_pending(&args.pending)?.id();
            call(&args.common, &args.operation, Body::resume(id))
        }
        Command::Answer(args) => answer(&args),
        Command::Approve(args) => approve(&args),
        Command::Serve(args) => {
            let half = server::half(args.threads, args.streams, args.max_buffered);
            serve::serve(&serve::Config {
                key: args.key,
                log: args.log,
                listen: args.listen,
                anchor: args.anchor,
                log_bucket: log_bucket(args.log_bucket, args.log_credentials),
                drain_timeout: Duration::from_secs(args.drain_timeout),
                threads: args.threads,
                streams: args.streams,
                shares: Shares {
                    calls: args.owner_threads.unwrap_or(half.calls),
                    connections: args.owner_streams.unwrap_or(half.connections),
                    // At least one call of the largest size.
                    waiting: half.waiting.max(args.max_body),
                    entries: args.owner_entries,
                },
                max_connections: args.max_connections,
                max_body: args.max_body,
                max_buffered: args.max_buffered,
            })
        }
        // Whatever stops the server from starting or running is a key, log or socket
        // failure.
        .map_err(|e| Failure::io(e.message)),
        Command::Host(args) => {
            let stop = stop::Stop::hold()?;
            let limit = Duration::from_secs(args.drain_timeout);
            let config = host::Config {
                listen: args.listen,
                enclave_cid: args.enclave_cid,
                http_port: args.http_port,
                egress_port: args.egress_port,
                log_port: args.log_port,
                log_dir: args.log_dir,
                log_bucket: log_bucket(args.log_bucket, args.log_credentials),
                allow: args.allow,
                max_connections: args.max_connections,
                max_per_client: args.max_per_client,
                proxy_protocol: args.proxy_protocol,
                standby_of: args
                    .standby_of
                    .map(|node| (node, Duration::from_secs(args.standby_after))),
            };
            host::run(&config, move |drain| {
                stop.drain_and_exit(limit, |limit| drain.drain(limit))
            })
            .map_err(|e| match e {
                host::Error::Unsupported => Failure::usage(e.to_string()),
                host::Error::Io { .. } => Failure::io(e.to_string()),
            })
        }
        Command::HandOver(args) => hand_over(&args),
        Command::Standby(command) => standby(&command),
        Command::Drain(args) => drain(&args),
        Command::Release(ReleaseCommand::Approve(args)) => release::approve(&args),
        Command::Node(NodeCommand::Identity { key, url, out }) => {
            node_identity(key.as_deref(), url.as_deref(), out.as_deref())
        }
        Command::Verify { .. } => Ok(()),
    }
}

fn main() -> ExitCode {
    let command = Cli::parse().command;
    if let Command::Verify { args } = &command {
        return ExitCode::from(verify::run(args));
    }
    match run(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("error: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}
