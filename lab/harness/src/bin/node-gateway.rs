//! A gateway that holds persistent child nodes, for the lab scenarios.
//!
//! Joins the network from LATCHET_JOIN as --name with its state in
//! --state-dir/parent; the join key must carry a delegation scope that allows
//! persistent children. For every name in --children it then starts one
//! child node in the same process, each with its own state directory under
//! --state-dir/children. A child without a state directory gets a single-use
//! persistent child key minted through the parent and joins with it; a child
//! with one comes back with the identity it already has, which is what a
//! restart of the gateway exercises. Every child echoes on --port.
//!
//! Lines: {"event":"child-up","name","node_id","ip6","restored"} per child,
//! then {"event":"ready"}. When the control plane says a child was removed,
//! the child stops, its state directory is deleted, the way a gateway drops a
//! revoked device's key, and {"event":"child-removed","name"} is printed.
//!
//! While running, a file `dial` in --ctl-dir holding "CHILD TARGET PORT" makes
//! that child dial TARGET:PORT and exchange one byte; the result is printed as
//! {"event":"child-dial","child","ok"} and the file is removed.
//!
//! Options: --state-dir, --ctl-dir, --children (comma separated), --port
//! (required); --name (gateway), --tags (device), --admission-secs (600).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latchet::{ConnectionState, ErrorCode, Node, NodeEvent, Target};
use latchet_lab_harness::{emit, fail, misuse, Args, BUFFER};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const OPTIONS: &[&str] = &[
    "state-dir",
    "ctl-dir",
    "children",
    "port",
    "name",
    "tags",
    "admission-secs",
];
/// How long one child dial may take before it counts as refused.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

type Children = Arc<Mutex<HashMap<String, Node>>>;

#[tokio::main]
async fn main() -> ExitCode {
    let args = match Args::parse(OPTIONS, &[]) {
        Ok(args) => args,
        Err(message) => return misuse(&message),
    };
    let (state, ctl, names, port) = match (
        args.required("state-dir"),
        args.required("ctl-dir"),
        args.required("children"),
        args.port("port", None),
    ) {
        (Ok(state), Ok(ctl), Ok(names), Ok(port)) => (PathBuf::from(state), ctl, names, port),
        (Err(message), ..)
        | (_, Err(message), ..)
        | (_, _, Err(message), _)
        | (.., Err(message)) => return misuse(&message),
    };
    let admission = match args.number("admission-secs", 600) {
        Ok(secs) => Duration::from_secs(secs),
        Err(message) => return misuse(&message),
    };
    let tags = args.value("tags", "device");
    let tags: Vec<&str> = tags.split(',').filter(|tag| !tag.is_empty()).collect();
    let name = args.value("name", "gateway");

    let parent = match Node::builder()
        .join_from_env()
        .state_dir(state.join("parent"))
        .name(&name)
        .build()
        .await
    {
        Ok(node) => node,
        Err(error) => return fail(&error),
    };
    drain(&parent);

    let children: Children = Arc::new(Mutex::new(HashMap::new()));
    for child in names.split(',').filter(|child| !child.is_empty()) {
        let dir = state.join("children").join(child);
        let restored = dir.exists();
        let mut builder = Node::builder().state_dir(&dir).name(child);
        if !restored {
            let token = match parent
                .runtime_unstable()
                .mint_persistent_child_key(&tags, admission)
                .await
            {
                Ok(token) => token,
                Err(error) => {
                    emit(json!({
                        "event": "error",
                        "code": error.code.as_str(),
                        "message": error.message,
                    }));
                    return ExitCode::FAILURE;
                }
            };
            builder = builder.join_token(token.token);
        }
        let node = match builder.build().await {
            Ok(node) => node,
            Err(error) => return fail(&error),
        };
        let listener = match node.listen(port).await {
            Ok(listener) => listener,
            Err(error) => return fail(&error),
        };
        tokio::spawn(echo(listener));
        emit(json!({
            "event": "child-up",
            "name": node.name().map(|name| name.as_str().to_owned()),
            "node_id": node.node_id().to_hex(),
            "ip6": node.status().ip6.map(|ip6| ip6.to_string()),
            "restored": restored,
        }));
        watch_removal(node.clone(), child.to_owned(), dir, children.clone());
        children
            .lock()
            .expect("children")
            .insert(child.to_owned(), node);
    }
    emit(json!({"event": "ready"}));

    let dial_file = Path::new(&ctl).join("dial");
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let Ok(text) = std::fs::read_to_string(&dial_file) else {
            continue;
        };
        let _ = std::fs::remove_file(&dial_file);
        let parts: Vec<&str> = text.split_whitespace().collect();
        let [child, target, port] = parts[..] else {
            emit(
                json!({"event": "error", "code": "usage", "message": "dial needs CHILD TARGET PORT"}),
            );
            continue;
        };
        let node = children.lock().expect("children").get(child).cloned();
        let ok = match (node, port.parse::<u16>()) {
            (Some(node), Ok(port)) => dial_once(&node, target, port).await,
            _ => false,
        };
        emit(json!({"event": "child-dial", "child": child, "target": target, "ok": ok}));
    }
}

/// Keeps a node's event channel drained so its control client keeps running.
fn drain(node: &Node) {
    let mut events = node.events();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
}

/// Drops a child whose membership the control plane ended.
fn watch_removal(node: Node, name: String, dir: PathBuf, children: Children) {
    let mut events = node.events();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            let NodeEvent::Control(ConnectionState::Failed(error)) = event else {
                continue;
            };
            if error.code != ErrorCode::NodeRemoved {
                continue;
            }
            children.lock().expect("children").remove(&name);
            let _ = node.shutdown().await;
            // The identity of a removed child can never come back, so keeping
            // its key would only leave a credential lying around.
            let _ = std::fs::remove_dir_all(&dir);
            emit(json!({"event": "child-removed", "name": name}));
            return;
        }
    });
}

/// Echoes every accepted stream until the listener closes.
async fn echo(mut listener: latchet::TcpListener) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut buffer = vec![0u8; BUFFER];
            while let Ok(read) = stream.read(&mut buffer).await {
                if read == 0 || stream.write_all(&buffer[..read]).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// Dials once and proves the stream carries one byte each way.
async fn dial_once(node: &Node, target: &str, port: u16) -> bool {
    let attempt = async {
        let mut stream = node
            .dial(Target::from(target.to_owned()), port)
            .await
            .ok()?;
        stream.write_all(b"x").await.ok()?;
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.ok()?;
        Some(())
    };
    matches!(
        tokio::time::timeout(DIAL_TIMEOUT, attempt).await,
        Ok(Some(()))
    )
}
