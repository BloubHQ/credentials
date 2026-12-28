//! `credentials release approve`: the second signature of a release, by a person who keeps a
//! release key ([`continuity::approval`]).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Args;
use continuity::approval::{self, NAMESPACE, ReleaseKeys};
use continuity::sigstore::{Bundle, WorkflowIdentity};
use continuity::trust::TrustRoot;

use crate::files::{Failure, Res, exit};

#[derive(Args)]
pub struct ApproveArgs {
    /// The `measurements.json` of the release.
    #[arg(long, value_name = "FILE")]
    measurements: PathBuf,
    /// Its Sigstore bundle, `measurements.sigstore.json`.
    #[arg(long, value_name = "FILE")]
    bundle: PathBuf,
    /// The commit you mean to release, in full: from a clone of yours that you reviewed, not
    /// from the page of the release.
    #[arg(long, value_name = "SHA")]
    commit: String,
    /// The release key: the private key file `ssh-keygen` made, with its `.pub` beside it.
    #[arg(long, value_name = "FILE")]
    key: PathBuf,
    /// The approval to write.
    #[arg(long, value_name = "FILE", default_value = "measurements.approval")]
    out: PathBuf,
}

fn read(path: &Path) -> Res<Vec<u8>> {
    std::fs::read(path).map_err(|e| Failure::io(format!("cannot read {}: {e}", path.display())))
}

/// An approval as `ssh-keygen` wrote it.
pub fn read_approval(path: &Path) -> Res<String> {
    String::from_utf8(read(path)?)
        .map_err(|_| Failure::usage(format!("{}: not an approval", path.display())))
}

fn beside(path: &Path, extension: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(extension);
    name.into()
}

pub fn approve(args: &ApproveArgs) -> Res<()> {
    let refused = |e: continuity::Error| Failure::new(exit::REFUSED, format!("not approved: {e}"));
    let mut trust = TrustRoot::production().map_err(refused)?;
    // It is this approval that is missing.
    let compiled = std::mem::take(&mut trust.keys);
    let measurements = read(&args.measurements)?;
    let bundle = Bundle::from_json(&read(&args.bundle)?).map_err(refused)?;
    let measurement: attest::Measurement = serde_json::from_slice(&measurements)
        .map_err(|e| Failure::usage(format!("{}: {e}", args.measurements.display())))?;
    let measurement = continuity::verify_measurements(
        &measurements,
        &bundle,
        None,
        &measurement.release,
        &trust,
        &WorkflowIdentity::release_workflow(),
    )
    .map_err(refused)?;
    if measurement.git_commit.as_deref() != Some(args.commit.trim()) {
        return Err(Failure::new(
            exit::REFUSED,
            format!(
                "not approved: release {} was built from commit {}, not {}",
                measurement.release,
                measurement.git_commit.as_deref().unwrap_or("(none)"),
                args.commit
            ),
        ));
    }
    let message = approval::message(&measurement).map_err(refused)?;
    eprint!("{message}");
    let signed = sign(&args.key, &message, &args.out)?;
    let public = beside(&args.key, ".pub");
    let own = ReleaseKeys::from_lines(&read_approval(&public)?).map_err(refused)?;
    own.check(&measurement, Some(&signed)).map_err(refused)?;
    if compiled.is_empty() {
        eprintln!("note: this build has no release key: nobody who runs it asks for the approval");
    } else {
        compiled
            .check(&measurement, Some(&signed))
            .map_err(refused)?;
    }
    std::fs::write(&args.out, signed)
        .map_err(|e| Failure::io(format!("cannot write {}: {e}", args.out.display())))?;
    eprintln!(
        "wrote {}: attach it to the release {}",
        args.out.display(),
        measurement.release
    );
    Ok(())
}

/// Has `ssh-keygen` sign `message`. It reads the passphrase from the terminal itself.
fn sign(key: &Path, message: &str, out: &Path) -> Res<String> {
    let (request, answer) = (beside(out, ".request"), beside(out, ".request.sig"));
    let io = |e: std::io::Error| Failure::io(format!("{}: {e}", request.display()));
    // An old answer would be asked about, or taken for the new one.
    let _ = std::fs::remove_file(&answer);
    std::fs::write(&request, message).map_err(io)?;
    let status = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-n", NAMESPACE, "-f"])
        .arg(key)
        .arg(&request)
        .status();
    let signed = std::fs::read_to_string(&answer);
    let _ = std::fs::remove_file(&request);
    let _ = std::fs::remove_file(&answer);
    match status {
        Err(e) => Err(Failure::io(format!("cannot run ssh-keygen (OpenSSH): {e}"))),
        Ok(status) if !status.success() => Err(Failure::from("ssh-keygen did not sign")),
        Ok(_) => signed.map_err(|e| Failure::io(format!("{}: {e}", answer.display()))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// With the `ssh-keygen` of this machine.
    #[test]
    fn what_ssh_keygen_signs_here_is_an_approval() {
        let dir = std::env::temp_dir().join(format!("cli-release-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (key, out) = (dir.join("release key"), dir.join("measurements.approval"));
        let made = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(made.success());
        let measurement = attest::Measurement {
            release: "v1.0.0".into(),
            git_commit: Some("ab".repeat(20)),
            pcr0: [1; 48],
            pcr1: [2; 48],
            pcr2: [3; 48],
        };
        let message = approval::message(&measurement).unwrap();
        let public = read_approval(&beside(&key, ".pub")).unwrap();
        let keys = ReleaseKeys::from_lines(&public).unwrap();
        // Twice: what the first left is not in the way.
        for _ in 0..2 {
            let signed = sign(&key, &message, &out).unwrap();
            keys.check(&measurement, Some(&signed)).unwrap();
        }
        assert!(sign(&dir.join("no key"), &message, &out).is_err());
        let left = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(left, 2, "only the key and its public key are left");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
