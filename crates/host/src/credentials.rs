//! The AWS credentials the host hands to the enclave for the log bucket: from the instance
//! role (IMDSv2), or from a command that prints them as the AWS tools do (`credential_process`:
//! `aws configure export-credentials --format process`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

use lockedlog::Credentials;
use serde::Deserialize;

/// The instance metadata service.
const METADATA: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(169, 254, 169, 254)),
    80,
);
/// How long one request to the metadata service may take.
const METADATA_TIMEOUT: Duration = Duration::from_secs(5);
/// Most bytes of an answer of the metadata service.
const MAX_ANSWER: u64 = 64 * 1024;
/// Where the metadata service names the role of the instance.
const ROLE_PATH: &str = "/latest/meta-data/iam/security-credentials/";
/// Longest name of a role.
const MAX_ROLE: usize = 64;

/// Where the credentials come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The role of the EC2 instance, from its metadata service (IMDSv2).
    InstanceRole,
    /// What this shell command prints, in the form of `credential_process`.
    Command(String),
}

impl Source {
    /// Fetches credentials.
    pub fn fetch(&self) -> Result<Credentials, String> {
        match self {
            Self::InstanceRole => instance_role(METADATA),
            Self::Command(command) => {
                let output = Command::new("sh")
                    .args(["-c", command])
                    .stdin(Stdio::null())
                    .stderr(Stdio::inherit())
                    .output()
                    .map_err(|e| format!("cannot run the credentials command: {e}"))?;
                if !output.status.success() {
                    return Err(format!("the credentials command failed: {}", output.status));
                }
                parse(&output.stdout)
            }
        }
    }
}

/// The JSON of the metadata service and of `credential_process`.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Printed {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default, alias = "Token")]
    session_token: Option<String>,
    #[serde(default)]
    expiration: Option<String>,
}

fn parse(json: &[u8]) -> Result<Credentials, String> {
    // The error of serde_json names a position, not a value.
    let printed: Printed =
        serde_json::from_slice(json).map_err(|e| format!("not AWS credentials: {e}"))?;
    let expires_ms = printed
        .expiration
        .map(|text| {
            lockedlog::aws::parse_iso_date(&text)
                .ok_or_else(|| "the expiry of the credentials is not an ISO 8601 UTC time".into())
        })
        .transpose()
        .map_err(|e: String| e)?;
    Ok(Credentials {
        access_key_id: printed.access_key_id,
        secret_access_key: printed.secret_access_key,
        session_token: printed.session_token.unwrap_or_default(),
        expires_ms,
    })
}

fn metadata(at: SocketAddr, request: &str) -> Result<Vec<u8>, String> {
    let failed = |e: std::io::Error| format!("the instance metadata service: {e}");
    let mut stream = TcpStream::connect_timeout(&at, METADATA_TIMEOUT).map_err(failed)?;
    stream
        .set_read_timeout(Some(METADATA_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(METADATA_TIMEOUT)))
        .and_then(|()| {
            stream.write_all(
                format!("{request}Host: {}\r\nConnection: close\r\n\r\n", at.ip()).as_bytes(),
            )
        })
        .map_err(failed)?;
    let mut answer = Vec::new();
    stream
        .take(MAX_ANSWER)
        .read_to_end(&mut answer)
        .map_err(failed)?;
    match engine::response::read_reply(&answer) {
        Ok((200, body)) => Ok(body.to_vec()),
        Ok((status, _)) => Err(format!("the instance metadata service answered {status}")),
        Err(e) => Err(format!("the instance metadata service: {e}")),
    }
}

fn instance_role(at: SocketAddr) -> Result<Credentials, String> {
    let text = |bytes: Vec<u8>| {
        String::from_utf8(bytes)
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(|| "the instance metadata service gave no text".to_string())
    };
    let token = text(metadata(
        at,
        "PUT /latest/api/token HTTP/1.1\r\nX-aws-ec2-metadata-token-ttl-seconds: 60\r\nContent-Length: 0\r\n",
    )?)?;
    let get = |path: &str| {
        metadata(
            at,
            &format!("GET {path} HTTP/1.1\r\nX-aws-ec2-metadata-token: {token}\r\n"),
        )
    };
    let role = text(get(ROLE_PATH)?)?;
    if role.len() > MAX_ROLE {
        return Err("the instance has no single role".into());
    }
    parse(&get(&format!("{ROLE_PATH}{role}"))?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    const PRINTED: &str = r#"{"Version":1,"Code":"Success","AccessKeyId":"AKIA1","SecretAccessKey":"s","Token":"t","Expiration":"2026-12-31T23:59:59Z"}"#;

    #[test]
    fn both_forms_are_read() {
        let role = parse(PRINTED.as_bytes()).unwrap();
        assert_eq!(role.expires_ms, Some(1_798_761_599_000));
        assert_eq!(role.session_token, "t");
        let process = PRINTED.replace("Token", "SessionToken");
        assert_eq!(parse(process.as_bytes()).unwrap(), role);
        let lasting = parse(br#"{"AccessKeyId":"AKIA1","SecretAccessKey":"s"}"#).unwrap();
        assert_eq!(
            (lasting.expires_ms, lasting.session_token.as_str()),
            (None, "")
        );
        assert!(parse(PRINTED.replace("59Z", "59+09:00").as_bytes()).is_err());
        assert!(parse(b"{}").is_err());
    }

    #[test]
    fn the_instance_role_is_asked_for_with_a_token() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let service = thread::spawn(move || {
            let mut asked = Vec::new();
            for body in ["TOKEN", "my-role\n", PRINTED] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                asked.push(String::from_utf8(request).unwrap());
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).unwrap();
            }
            asked
        });
        assert_eq!(instance_role(at).unwrap().access_key_id, "AKIA1");
        let asked = service.join().unwrap();
        assert!(asked[0].starts_with("PUT /latest/api/token "));
        assert!(asked[1].contains("X-aws-ec2-metadata-token: TOKEN\r\n"));
        assert!(asked[2].starts_with(&format!("GET {ROLE_PATH}my-role ")));
    }
}
