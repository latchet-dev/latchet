//! The local commands: one JSON request and one JSON answer per connection on a
//! Unix socket in the state directory that only its owner can open.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use crate::gateway::Gateway;
use crate::limits::{
    LOCAL_REQUEST_TIMEOUT, MAX_LOCAL_ANSWER, MAX_LOCAL_CONNECTIONS, MAX_LOCAL_REQUEST,
};
use crate::outbound::Forward;
use crate::sys;

/// The socket's file name in the state directory.
pub const SOCKET_FILE: &str = "control.sock";

/// The path of a gateway's local socket.
pub fn socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SOCKET_FILE)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    ClaimOpen {
        seconds: u64,
    },
    ClaimClose,
    Devices,
    Approve {
        code: String,
        name: String,
        tags: Vec<String>,
        ports: Vec<u16>,
    },
    Add {
        address: IpAddr,
        name: String,
        tags: Vec<String>,
        ports: Vec<u16>,
        #[serde(default)]
        forwards: Vec<Forward>,
    },
    /// Replaces what is given; the rest stays.
    Change {
        name: String,
        address: Option<IpAddr>,
        /// An empty list takes them all away.
        #[serde(default)]
        ports: Option<Vec<u16>>,
        /// An empty list takes them all away.
        #[serde(default)]
        forwards: Option<Vec<Forward>>,
    },
    Forget {
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMode {
    pub open: bool,
    pub seconds_left: u64,
}

/// Why one forward of a machine failed to open or connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardError {
    pub forward: Forward,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedDevice {
    pub name: String,
    /// What the device shows; a machine without a key has neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The address of a machine without a key, which is all that identifies it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    pub tags: Vec<String>,
    pub publish: Vec<u16>,
    /// The address of this host that the machine connects to for a forward.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_address: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<Forward>,
    /// Why a port for a forward is not open, or the last connection through one
    /// failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_error: Option<String>,
    /// Per-forward bind or dial faults for this machine.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_errors: Vec<ForwardError>,
    /// `joining`, `starting`, `ready` or `failed`.
    pub state: String,
    /// The error code of a device that is not served because of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDevice {
    pub code: String,
    pub fingerprint: String,
    pub address: String,
    pub first_seen: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Devices {
    /// Nothing without a listener for microcontrollers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_mode: Option<ClaimMode>,
    /// The error code of the gateway's own node, when it is not running because
    /// of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_error: Option<String>,
    pub approved: Vec<ApprovedDevice>,
    pub pending: Vec<PendingDevice>,
}

/// What a command returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Answer {
    Devices(Devices),
    Changed {
        changed: ApprovedDevice,
    },
    Approved(ApprovedDevice),
    Forgotten {
        forgotten: String,
        remove_node_command: String,
        /// The short node key of the node to remove, when it is known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_key: Option<String>,
    },
    ClaimMode(ClaimMode),
}

/// Why a command did nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub code: String,
    pub message: String,
    pub hint: String,
}

impl Failure {
    pub fn new(code: &str, message: &str, hint: &str) -> Self {
        Self {
            code: code.to_owned(),
            message: message.to_owned(),
            hint: hint.to_owned(),
        }
    }

    pub(crate) fn invalid(message: &str, hint: &str) -> Self {
        Self::new("invalid_argument", message, hint)
    }

    pub(crate) fn io(error: io::Error) -> Self {
        Self::new(
            "io_error",
            &format!("The state directory could not be written: {error}."),
            "Check the free space and the permissions of the state directory.",
        )
    }
}

/// One answer on the wire: `{"ok":...}` or `{"error":...}`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reply {
    Ok(Box<Answer>),
    Error(Failure),
}

/// Reads up to the first newline or the end, at most `limit` bytes.
async fn read_line(stream: &mut (impl AsyncRead + Unpin), limit: usize) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).await?;
        let end = chunk[..read].iter().position(|byte| *byte == b'\n');
        line.extend_from_slice(&chunk[..end.unwrap_or(read)]);
        if line.len() > limit {
            return Err(io::Error::other("the message is longer than its limit"));
        }
        if end.is_some() || read == 0 {
            return Ok(line);
        }
    }
}

async fn run(gateway: &Arc<Gateway>, command: Command) -> Result<Answer, Failure> {
    match command {
        Command::ClaimOpen { seconds } => gateway.claim_open(Duration::from_secs(seconds)),
        Command::ClaimClose => Ok(gateway.claim_close()),
        Command::Devices => Ok(gateway.devices()),
        Command::Approve {
            code,
            name,
            tags,
            ports,
        } => gateway.approve(&code, &name, &tags, &ports).await,
        Command::Add {
            address,
            name,
            tags,
            ports,
            forwards,
        } => gateway.add(address, &name, &tags, &ports, &forwards).await,
        Command::Change {
            name,
            address,
            ports,
            forwards,
        } => {
            gateway
                .change(&name, address, ports.as_deref(), forwards.as_deref())
                .await
        }
        Command::Forget { name } => gateway.forget(&name).await,
    }
}

async fn connection(gateway: Arc<Gateway>, mut stream: sys::LocalStream) -> io::Result<()> {
    let line = tokio::time::timeout(
        LOCAL_REQUEST_TIMEOUT,
        read_line(&mut stream, MAX_LOCAL_REQUEST),
    )
    .await??;
    let reply = match serde_json::from_slice(&line) {
        // A change that started runs to its end even if the client leaves.
        Ok(command) => match run(&gateway, command).await {
            Ok(answer) => Reply::Ok(Box::new(answer)),
            Err(failure) => Reply::Error(failure),
        },
        Err(_) => Reply::Error(Failure::invalid(
            "The gateway did not understand the command.",
            "Use the same version of latchet-gateway as the running gateway.",
        )),
    };
    let mut bytes = serde_json::to_vec(&reply).map_err(io::Error::other)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    stream.shutdown().await
}

/// Answers local commands until the task is dropped.
pub async fn serve(gateway: Arc<Gateway>, listener: sys::LocalListener) {
    let slots = Arc::new(Semaphore::new(MAX_LOCAL_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let gateway = gateway.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if connection(gateway, stream).await.is_err() {
                tracing::debug!(code = "io_error", "a local command was dropped");
            }
        });
    }
}

/// Sends one command to the gateway of `state_dir`.
pub async fn call(state_dir: &Path, command: &Command) -> Result<Answer, Failure> {
    let failed = |_| {
        Failure::new(
            "not_running",
            "No gateway answered in that state directory.",
            "Start it with `latchet-gateway run`, and run this as the same user.",
        )
    };
    let exchange = async {
        let mut stream = sys::connect_local(&socket_path(state_dir)).await?;
        let mut bytes = serde_json::to_vec(command).map_err(io::Error::other)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_LOCAL_REQUEST {
            return Err(io::Error::other("the command is too long"));
        }
        stream.write_all(&bytes).await?;
        let line = read_line(&mut stream, MAX_LOCAL_ANSWER).await?;
        serde_json::from_slice::<Reply>(&line).map_err(io::Error::other)
    };
    match exchange.await.map_err(failed)? {
        Reply::Ok(answer) => Ok(*answer),
        Reply::Error(failure) => Err(failure),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_line_ends_at_the_newline_and_at_its_limit() {
        let mut input: &[u8] = b"{}\nrest";
        assert_eq!(read_line(&mut input, 2).await.unwrap(), b"{}");
        let mut long: &[u8] = &[b'a'; MAX_LOCAL_REQUEST + 1];
        assert!(read_line(&mut long, MAX_LOCAL_REQUEST).await.is_err());
    }

    #[test]
    fn an_unknown_command_or_member_is_refused() {
        for text in [
            r#"{"command":"remove_node","name":"a"}"#,
            r#"{"command":"forget","name":"a","extra":1}"#,
        ] {
            assert!(serde_json::from_str::<Command>(text).is_err(), "{text}");
        }
    }

    #[test]
    fn change_ports_distinguishes_omitted_empty_and_present() {
        let omitted: Command =
            serde_json::from_str(r#"{"command":"change","name":"printer","address":null}"#)
                .unwrap();
        assert_eq!(
            omitted,
            Command::Change {
                name: "printer".to_owned(),
                address: None,
                ports: None,
                forwards: None,
            }
        );

        let cleared: Command = serde_json::from_str(
            r#"{"command":"change","name":"printer","address":null,"ports":[]}"#,
        )
        .unwrap();
        assert_eq!(
            cleared,
            Command::Change {
                name: "printer".to_owned(),
                address: None,
                ports: Some(Vec::new()),
                forwards: None,
            }
        );

        let replaced: Command = serde_json::from_str(
            r#"{"command":"change","name":"printer","address":null,"ports":[631]}"#,
        )
        .unwrap();
        assert_eq!(
            replaced,
            Command::Change {
                name: "printer".to_owned(),
                address: None,
                ports: Some(vec![631]),
                forwards: None,
            }
        );
    }
}
