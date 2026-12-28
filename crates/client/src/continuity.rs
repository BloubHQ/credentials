//! Node continuity on the owner's device (`docs/design.md`, section 10).
//!
//! When a node hands over, the owner has nothing to do: grants that allow a successor move
//! with it. When the old node is gone (it crashed, its instance was stopped), nothing can be
//! handed over, and the owner grants again. This module is that path: it checks a node of a
//! newer release against the signed successor statement of the release the owner had granted
//! to, and re-grants to it according to the owner's [`SuccessorPolicy`].
//!
//! [`verify_successor`] checks, in order:
//! - the successor statement: its Sigstore bundle (certificate chain to the pinned Fulcio
//!   root, signed by the release workflow of this repository at the tag of the newer
//!   release, logged in Rekor with a signed entry timestamp and an inclusion proof), never a
//!   downgrade, and that it starts from the release the owner granted to;
//! - the attestation document of the new node: chain to the pinned AWS root, nonce, not a
//!   debug enclave, the measurements the statement lists for the newer release and nothing
//!   else, and that it vouches for the node identity.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use continuity::sigstore::Bundle;
use continuity::sigstore::WorkflowIdentity;
use continuity::trust::TrustRoot;
use continuity::{SignedStatement, verify_measurements, verify_statement};
use engine::grant::NodeIdentity;
use rustls_pki_types::CertificateDer;

use crate::attestation::{Nonce, VerifiedNode, identity};
use crate::error::{ClientError, Result};
use crate::time::now_ms;

/// What the owner decided about re-granting to a successor when the old node is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub enum SuccessorPolicy {
    /// Re-grant to a verified successor without asking: the app may do it in the background.
    Automatic,
    /// Ask the owner each time: [`regrant`] refuses unless the app says the owner approved.
    AskOwner,
    /// Never re-grant to a successor: the owner grants from scratch.
    Never,
}

impl From<continuity::Error> for ClientError {
    fn from(error: continuity::Error) -> Self {
        let error = match error {
            continuity::Error::Attestation(inner) => return inner.into(),
            other => other,
        };
        let reason = match &error {
            continuity::Error::Downgrade { .. } => "downgrade",
            continuity::Error::StatementNotForThisRelease => "not_for_this_release",
            continuity::Error::StatementInvalid(_) | continuity::Error::ReleaseInvalid(_) => {
                "statement_invalid"
            }
            continuity::Error::TrustRootEmpty => "trust_root_empty",
            continuity::Error::ChainUntrusted(_) => "chain_untrusted",
            continuity::Error::IdentityMismatch(_) => "signer_mismatch",
            continuity::Error::SignatureInvalid(_) => "signature_invalid",
            continuity::Error::LogEntryMismatch(_)
            | continuity::Error::LogUntrusted
            | continuity::Error::LogProofInvalid(_) => "log_proof_invalid",
            continuity::Error::BundleInvalid(_) => "bundle_invalid",
            continuity::Error::MeasurementsInvalid(_) => "measurements_invalid",
            continuity::Error::ReleaseTooOld { .. } => "release_too_old",
            continuity::Error::NotApproved(_) => "not_approved",
            _ => "statement_invalid",
        };
        ClientError::SuccessorRefused {
            reason: reason.into(),
            detail: error.to_string(),
        }
    }
}

/// The checks of [`verify_successor`], with the roots it trusts.
pub(crate) fn check_successor(
    document: &[u8],
    nonce: &Nonce,
    statement: &SignedStatement,
    previous_release: &str,
    node: NodeIdentity,
    trust: &TrustRoot,
    nitro_roots: &[CertificateDer<'static>],
) -> Result<VerifiedNode> {
    let now = now_ms();
    let nonce = nonce.take(now)?;
    let verified = verify_statement(statement, trust, &WorkflowIdentity::release_workflow())?;
    if verified.statement.from.release != previous_release {
        return Err(continuity::Error::StatementNotForThisRelease.into());
    }
    let to = verified.statement.to;
    let document = attest::verify(document, nonce, std::slice::from_ref(&to), nitro_roots)?;
    attest::bind(&node, &document)?;
    VerifiedNode::from_verified(node, document, now, Some(previous_release.to_string()))
}

/// What a release signed about itself, and the oldest release the owner accepts.
pub(crate) struct SignedRelease<'a> {
    pub measurements: &'a [u8],
    pub bundle: &'a Bundle,
    pub approval: Option<&'a str>,
    pub minimum: &'a str,
}

/// The checks of [`verify_release`], with the roots it trusts.
pub(crate) fn check_release(
    document: &[u8],
    nonce: &Nonce,
    release: &SignedRelease<'_>,
    node: NodeIdentity,
    trust: &TrustRoot,
    nitro_roots: &[CertificateDer<'static>],
) -> Result<VerifiedNode> {
    let now = now_ms();
    let nonce = nonce.take(now)?;
    let measurement = verify_measurements(
        release.measurements,
        release.bundle,
        release.approval,
        release.minimum,
        trust,
        &WorkflowIdentity::release_workflow(),
    )
    .map_err(release_refused)?;
    let accepted = std::slice::from_ref(&measurement);
    let document = attest::verify(document, nonce, accepted, nitro_roots)?;
    attest::bind(&node, &document)?;
    VerifiedNode::from_verified(node, document, now, None)
}

/// The same reasons as for a successor, under the code of a release.
fn release_refused(error: impl Into<ClientError>) -> ClientError {
    match error.into() {
        ClientError::SuccessorRefused { reason, detail } => {
            ClientError::ReleaseRefused { reason, detail }
        }
        other => other,
    }
}

/// Verifies a node before a grant, as [`crate::verify_node`] does, without a list of
/// measurements the app must keep and trust: it takes them from the release itself.
///
/// `measurements` and `bundle` are the `measurements.json` and `measurements.sigstore.json` a
/// release publishes, and anyone may hand them over, the operator of the node too: they count
/// only when the release workflow of this repository signed them at the tag they name and
/// Rekor logged it. `approval` is the `measurements.approval` of the release: builds of this
/// library with a release key compiled in refuse a release without it ([`continuity::approval`]).
/// `minimum_release` is the oldest release the owner accepts, such as
/// `v1.2.0`: raise it when a release fixes a flaw. `trusted_root_json` is as for
/// [`verify_successor`]. The nonce is used up, even when the check fails.
#[cfg_attr(not(target_arch = "wasm32"), uniffi::export)]
#[allow(clippy::too_many_arguments)]
pub fn verify_release(
    document: Vec<u8>,
    nonce: Arc<Nonce>,
    measurements: Vec<u8>,
    bundle: Vec<u8>,
    approval: Option<String>,
    minimum_release: String,
    identity_json: String,
    trusted_root_json: Option<String>,
) -> Result<Arc<VerifiedNode>> {
    let parsed = identity(&identity_json).and_then(|node| {
        let bundle = Bundle::from_json(&bundle).map_err(release_refused)?;
        let trust = trust_root(trusted_root_json).map_err(release_refused)?;
        Ok((node, bundle, trust))
    });
    let (node, bundle, trust) = parsed.inspect_err(|_| {
        nonce.used.store(true, Ordering::SeqCst);
    })?;
    let release = SignedRelease {
        measurements: &measurements,
        bundle: &bundle,
        approval: approval.as_deref(),
        minimum: &minimum_release,
    };
    let roots = [attest::aws_root()];
    check_release(&document, &nonce, &release, node, &trust, &roots).map(Arc::new)
}

fn trust_root(trusted_root_json: Option<String>) -> Result<TrustRoot> {
    Ok(match trusted_root_json {
        Some(json) => TrustRoot::updated(json.as_bytes())?,
        None => TrustRoot::production()?,
    })
}

/// Verifies a node of a newer release as the successor of `previous_release` (the release
/// of the node the owner had granted to, [`VerifiedNode::release`]), when that node is gone.
///
/// `statement` and `bundle` are the `successor.json` and `successor.sigstore.json` the newer
/// release publishes, `approval` its `measurements.approval` (as for [`verify_release`]);
/// `document`, `nonce` and `identity_json` are as for
/// [`crate::verify_node`]. `trusted_root_json` replaces the Sigstore trust root compiled in
/// (a `trusted_root.json` the app updated through Sigstore's TUF repository); leave it out
/// to use the compiled one. The nonce is used up, even when the check fails.
#[cfg_attr(not(target_arch = "wasm32"), uniffi::export)]
#[allow(clippy::too_many_arguments)]
pub fn verify_successor(
    document: Vec<u8>,
    nonce: Arc<Nonce>,
    statement: Vec<u8>,
    bundle: Vec<u8>,
    approval: Option<String>,
    previous_release: String,
    identity_json: String,
    trusted_root_json: Option<String>,
) -> Result<Arc<VerifiedNode>> {
    let parsed = identity(&identity_json).and_then(|node| {
        let signed = SignedStatement::from_files(&statement, &bundle, approval)?;
        Ok((node, signed, trust_root(trusted_root_json)?))
    });
    let (node, signed, trust) = parsed.inspect_err(|_| {
        nonce.used.store(true, Ordering::SeqCst);
    })?;
    check_successor(
        &document,
        &nonce,
        &signed,
        &previous_release,
        node,
        &trust,
        &[attest::aws_root()],
    )
    .map(Arc::new)
}

/// Re-grants to a successor `node` (from [`verify_successor`]) after the old node is gone,
/// as [`crate::grant`] does, if `policy` allows: [`SuccessorPolicy::Automatic`] always,
/// [`SuccessorPolicy::AskOwner`] only with `owner_approved`, [`SuccessorPolicy::Never`]
/// never. The grant allows a further successor. `nodes` is the number of nodes the owner
/// grants to (1 for one node, see [`crate::grant_as_one_of`]).
#[cfg_attr(not(target_arch = "wasm32"), uniffi::export)]
#[allow(clippy::too_many_arguments)]
pub fn regrant(
    mut device_key: String,
    mut user_key: String,
    node: Arc<VerifiedNode>,
    owner: String,
    valid_for_secs: u64,
    pins_json: Vec<String>,
    policy: SuccessorPolicy,
    owner_approved: bool,
    nodes: u32,
) -> Result<String> {
    let refused = if node.successor_of.is_none() {
        Some("this node was not verified as a successor (verify_successor): grant to it with grant")
    } else {
        match (policy, owner_approved) {
            (SuccessorPolicy::Never, _) => {
                Some("the owner's policy is never to re-grant to a successor")
            }
            (SuccessorPolicy::AskOwner, false) => {
                Some("the owner's policy is to be asked: ask, then call again")
            }
            _ => None,
        }
    };
    if let Some(detail) = refused {
        zeroize::Zeroize::zeroize(&mut device_key);
        zeroize::Zeroize::zeroize(&mut user_key);
        return Err(ClientError::Refused {
            detail: detail.into(),
        });
    }
    crate::owner::grant_with(
        device_key,
        user_key,
        &node,
        owner,
        valid_for_secs,
        pins_json,
        true,
        nodes,
    )
}
