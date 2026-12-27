// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! The customer-connector example launcher.
//!
//! A connector is one node: it joins the vendor network with the router role
//! and runs the cross-organization mode over a directory of signed
//! authorizations and revocations. This launcher exists so an operator or a
//! lab scenario starts the whole deployment with one command instead of
//! remembering the flags; it holds no logic of its own and every flag maps
//! one to one onto the latchet daemon's own flags.

use std::path::PathBuf;
use std::process::ExitCode;



/// Builds and signs one revocation list from a JSON draft.
///
/// The draft carries the list version, the publisher's network id and the
/// entries; the output is the signed object the connector's revocation
/// directory holds. Signing happens on the operator's own machine with the
/// authorization key file, exactly like the authorization side.
fn build_revocation(
    draft: &str,
    key_file: &std::path::Path,
    role: latchet_proto::cross_org::Role,
) -> Result<Vec<u8>, String> {
    use ring::signature::Ed25519KeyPair;
    use latchet_proto::cross_org::{CrossOrgRevocation, RevocationEntry};

    let value: serde_json::Value =
        serde_json::from_str(draft).map_err(|error| format!("the draft is not valid JSON: {error}"))?;
    let list_version = value
        .get("list_version")
        .and_then(|item| item.as_u64())
        .ok_or_else(|| String::from("the draft is missing list_version"))?;
    let network = value
        .get("network_id")
        .and_then(|item| item.as_str())
        .ok_or_else(|| String::from("the draft is missing network_id"))?;
    let entries: Vec<RevocationEntry> = value
        .get("entries")
        .and_then(|item| item.as_array())
        .ok_or_else(|| String::from("the draft is missing entries"))?
        .iter()
        .map(|item| {
            let kind = item.get("kind").and_then(|item| item.as_u64()).unwrap_or(1);
            match kind {
                1 => {
                    let text = item
                        .get("authorization_id")
                        .and_then(|item| item.as_str())
                        .ok_or("a kind 1 entry is missing authorization_id")?;
                    let mut id = [0u8; 16];
                    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
                        let high = (pair[0] as char).to_digit(16).ok_or("authorization_id is not hex")? as u8;
                        let low = (pair[1] as char).to_digit(16).ok_or("authorization_id is not hex")? as u8;
                        id[index] = (high << 4) | low;
                    }
                    Ok(RevocationEntry::Authorization(id))
                }
                2 => {
                    let text = item
                        .get("subject")
                        .and_then(|item| item.as_str())
                        .ok_or("a kind 2 entry is missing subject")?;
                    let mut key = [0u8; 32];
                    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
                        let high = (pair[0] as char).to_digit(16).ok_or("subject is not hex")? as u8;
                        let low = (pair[1] as char).to_digit(16).ok_or("subject is not hex")? as u8;
                        key[index] = (high << 4) | low;
                    }
                    Ok(RevocationEntry::VendorSubject(latchet_proto::identity::NodeId::from_bytes(key)))
                }
                other => Err(format!("unknown entry kind {other}")),
            }
        })
        .collect::<Result<Vec<RevocationEntry>, String>>()?;
    let revocation = CrossOrgRevocation {
        list_version,
        network_id: latchet_proto::identity::NetworkId::parse(network)
            .map_err(|error| format!("network_id is not a valid network id: {error}"))?,
        issued_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_secs())
            .unwrap_or(0),
        entries,
    };
    let bytes = revocation.sign_bytes().map_err(|error| format!("the draft is not encodable: {error}"))?;
    // The role check runs on the signer's own machine: a customer draft
    // carrying kind 2 is refused here, not only by the connector later.
    let unsigned = {
        let mut object = bytes.clone();
        object.extend_from_slice(&[0u8; 64]);
        CrossOrgRevocation::decode_signed_for_role(&object, role)
            .map_err(|error| format!("this role may not issue that list: {error}"))?
    };
    let _ = unsigned;
    let document = std::fs::read(key_file).map_err(|error| format!("the key file could not be read: {error}"))?;
    let pair = Ed25519KeyPair::from_pkcs8(&document)
        .map_err(|_| String::from("the key file is not a PKCS#8 ed25519 private key"))?;
    let signature = pair.sign(&bytes);
    let mut signature_bytes = [0u8; 64];
    signature_bytes.copy_from_slice(signature.as_ref());
    revocation
        .encode_signed(&signature_bytes)
        .map_err(|error| format!("the object could not be encoded: {error}"))
}

/// The entry point of the deprecated revocation subcommand.
fn run_revocation(args: &[String]) -> ExitCode {
    eprintln!(
        "customer-connector revocation is deprecated; use `latchet cross-org revoke` instead."
    );
    let mut input = None;
    let mut output = None;
    let mut key = None;
    let mut role_text = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--draft" => input = args.next().cloned(),
            "--out" => output = args.next().cloned(),
            "--key" => key = args.next().cloned(),
            "--role" => role_text = args.next().cloned(),
            other => {
                eprintln!("customer-connector revocation: unknown flag {other}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(input), Some(output), Some(key), Some(role_text)) = (input, output, key, role_text)
    else {
        eprintln!("usage: customer-connector revocation --draft DRAFT --out FILE --key KEY --role customer|vendor");
        return ExitCode::from(2);
    };
    let role = match latchet_proto::cross_org::Role::parse(&role_text) {
        Some(role) => role,
        None => {
            eprintln!("customer-connector revocation: --role must be customer or vendor");
            return ExitCode::from(2);
        }
    };
    let draft = match std::fs::read_to_string(&input) {
        Ok(draft) => draft,
        Err(error) => {
            eprintln!("customer-connector revocation: the draft could not be read: {error}");
            return ExitCode::from(2);
        }
    };
    match build_revocation(&draft, std::path::Path::new(&key), role) {
        Ok(bytes) => {
            if let Err(error) = std::fs::write(&output, &bytes) {
                eprintln!("customer-connector revocation: the output could not be written: {error}");
                return ExitCode::from(2);
            }
            println!("wrote {} signed revocation bytes to {output}", bytes.len());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("customer-connector revocation: {error}");
            ExitCode::from(2)
        }
    }
}

/// Builds the canonical body bytes of one authorization from a JSON draft.
///
/// The draft fields mirror the specification's body fields; the output is
/// exactly the bytes both signatures cover, so the signer tools never
/// re-encode. This keeps the JSON-to-canonical step in one place: the
/// example, which is also the deployment helper.
fn build_body(draft: &str) -> Result<Vec<u8>, String> {
    use latchet_proto::cross_org::{CrossOrgAuthorization, ServiceEntry, ServiceTarget};
    use latchet_proto::identity::{NetworkId, NodeId};

    let value: serde_json::Value =
        serde_json::from_str(draft).map_err(|error| format!("the draft is not valid JSON: {error}"))?;
    let field = |name: &str| -> Result<String, String> {
        value
            .get(name)
            .and_then(|item| item.as_str())
            .map(|text| text.to_owned())
            .ok_or_else(|| format!("the draft is missing {name}"))
    };
    let id_text = field("authorization_id")?;
    let id: [u8; 16] = (0..16)
        .map(|index| {
            u8::from_str_radix(&id_text[index * 2..index * 2 + 2], 16)
                .map_err(|error| format!("authorization_id is not hex: {error}"))
        })
        .collect::<Result<Vec<u8>, String>>()?
        .try_into()
        .map_err(|_| String::from("authorization_id must be 32 hex characters"))?;
    let version = value
        .get("version")
        .and_then(|item| item.as_u64())
        .ok_or_else(|| String::from("the draft is missing version"))?;
    let customer_network =
        NetworkId::parse(&field("customer_network_id")?).map_err(|error| format!("{error}"))?;
    let vendor_network =
        NetworkId::parse(&field("vendor_network_id")?).map_err(|error| format!("{error}"))?;
    let connector_key_text = field("connector_vendor_key")?;
    let mut connector_key = [0u8; 32];
    for (index, pair) in connector_key_text.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char).to_digit(16).ok_or("connector key is not hex")? as u8;
        let low = (pair[1] as char).to_digit(16).ok_or("connector key is not hex")? as u8;
        connector_key[index] = (high << 4) | low;
    }
    let subjects: Vec<NodeId> = value
        .get("subjects")
        .and_then(|item| item.as_array())
        .ok_or_else(|| String::from("the draft is missing subjects"))?
        .iter()
        .map(|item| {
            let text = item.as_str().ok_or("a subject is not a string")?;
            let mut key = [0u8; 32];
            for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
                let high = (pair[0] as char).to_digit(16).ok_or("a subject is not hex")? as u8;
                let low = (pair[1] as char).to_digit(16).ok_or("a subject is not hex")? as u8;
                key[index] = (high << 4) | low;
            }
            Ok(NodeId::from_bytes(key))
        })
        .collect::<Result<Vec<NodeId>, String>>()?;
    let services: Vec<ServiceEntry> = value
        .get("services")
        .and_then(|item| item.as_array())
        .ok_or_else(|| String::from("the draft is missing services"))?
        .iter()
        .map(|item| {
            let port = item.get("port").and_then(|item| item.as_u64()).ok_or("a service is missing port")? as u16;
            let kind = item.get("kind").and_then(|item| item.as_u64()).unwrap_or(1);
            let target = match kind {
                1 => ServiceTarget::Address(item.get("address").and_then(|item| item.as_str()).ok_or("a service is missing address")?.parse::<std::net::Ipv4Addr>().map_err(|error| format!("bad address: {error}"))?),
                2 => ServiceTarget::HostName(item.get("host").and_then(|item| item.as_str()).ok_or("a host service is missing host")?.to_owned()),
                other => return Err(format!("unknown service kind {other}")),
            };
            Ok(ServiceEntry { target, port })
        })
        .collect::<Result<Vec<ServiceEntry>, String>>()?;
    let max_streams = value.get("max_streams").and_then(|item| item.as_u64()).unwrap_or(64) as u32;
    let max_new = value
        .get("max_new_streams_per_sec")
        .and_then(|item| item.as_u64())
        .unwrap_or(50) as u16;
    let auth = CrossOrgAuthorization {
        id,
        version,
        customer_network_id: customer_network,
        vendor_network_id: vendor_network,
        connector_vendor_key: NodeId::from_bytes(connector_key),
        not_before: value.get("not_before").and_then(|item| item.as_u64()).unwrap_or(0),
        not_after: value
            .get("not_after")
            .and_then(|item| item.as_u64())
            .ok_or_else(|| String::from("the draft is missing not_after"))?,
        subjects,
        services,
        max_streams,
        max_new_streams_per_sec: max_new,
    };
    auth.sign_bytes().map_err(|error| format!("the draft is not encodable: {error}"))
}

/// The entry point of the deprecated body subcommand.
fn run_body(args: &[String]) -> ExitCode {
    eprintln!("customer-connector body is deprecated; use `latchet cross-org draft` instead.");
    let mut input = None;
    let mut output = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--draft" => input = args.next().cloned(),
            "--out" => output = args.next().cloned(),
            other => {
                eprintln!("customer-connector body: unknown flag {other}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(input), Some(output)) = (input, output) else {
        eprintln!("usage: customer-connector body --draft DRAFT --out FILE");
        return ExitCode::from(2);
    };
    let draft = match std::fs::read_to_string(&input) {
        Ok(draft) => draft,
        Err(error) => {
            eprintln!("customer-connector body: the draft could not be read: {error}");
            return ExitCode::from(2);
        }
    };
    match build_body(&draft) {
        Ok(bytes) => {
            if let Err(error) = std::fs::write(&output, &bytes) {
                eprintln!("customer-connector body: the output could not be written: {error}");
                return ExitCode::from(2);
            }
            println!("wrote {} canonical body bytes to {output}", bytes.len());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("customer-connector body: {error}");
            ExitCode::from(2)
        }
    }
}

/// The draft's validity window is capped at 30 days by the format: the
/// encoder refuses a span past it with a clear message, so an operator sees
/// the limit at signing time, not on the connector.
fn usage() -> &'static str {
    "usage:
  customer-connector body --draft DRAFT --out FILE
      Build the canonical body bytes of one authorization from a JSON draft.
  customer-connector --join KEY_FILE --cross-org-dir DIR [options]

Starts the latchet daemon as a cross-organization connector: one node that
joins the vendor network with the router role and serves routed requests
only when a doubly signed authorization covers them.

Options:
  --join FILE         Join key file (or set LATCHET_JOIN); the token must
                      belong to the vendor network.
  --cross-org-dir DIR The watched directory: the two pinned public keys, the
                      network pair file, and the signed objects.
  --state-dir DIR     This node's state directory (default: ./connector-state).
  --name NAME         Node name to request in the vendor network.
  --latchet BINARY     The latchet binary to run (default: latchet on PATH).
  --foreground-arg A  Extra argument passed to latchet up, repeatable.

The deployment files in --cross-org-dir are documented in the protocol
specification: cross-org.json names the two networks, the two .pub files pin
the customer and vendor authorization keys, .coa files are signed
authorizations, and customer/ or vendor/ subdirectories hold .corev
revocation lists."
}

struct Options {
    join: Option<PathBuf>,
    cross_org_dir: PathBuf,
    state_dir: PathBuf,
    name: Option<String>,
    latchet: PathBuf,
    extra: Vec<String>,
}

fn fail(message: &str) -> ExitCode {
    eprintln!("customer-connector: {message}");
    eprintln!("{}", usage());
    ExitCode::from(2)
}

fn parse_args() -> Result<Options, ExitCode> {
    let mut options = Options {
        join: None,
        cross_org_dir: PathBuf::new(),
        state_dir: PathBuf::from("connector-state"),
        name: None,
        latchet: PathBuf::from("latchet"),
        extra: Vec::new(),
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |options: &mut Options, field: &mut Option<String>| {
            match args.next() {
                Some(value) => {
                    *field = Some(value);
                    Ok(())
                }
                None => {
                    let _ = options;
                    Err(format!("{arg} needs a value"))
                }
            }
        };
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{}", usage());
                std::process::exit(0);
            }
            "--join" => {
                let mut path = None;
                value(&mut options, &mut path).map_err(|error| fail(&error))?;
                options.join = path.map(PathBuf::from);
            }
            "--cross-org-dir" => {
                let mut path = None;
                value(&mut options, &mut path).map_err(|error| fail(&error))?;
                options.cross_org_dir = path.map(PathBuf::from).unwrap_or_default();
            }
            "--state-dir" => {
                let mut path = None;
                value(&mut options, &mut path).map_err(|error| fail(&error))?;
                options.state_dir = path.map(PathBuf::from).unwrap_or_default();
            }
            "--name" => {
                let mut name = None;
                value(&mut options, &mut name).map_err(|error| fail(&error))?;
                options.name = name;
            }
            "--latchet" => {
                let mut path = None;
                value(&mut options, &mut path).map_err(|error| fail(&error))?;
                options.latchet = path.map(PathBuf::from).unwrap_or_default();
            }
            "--foreground-arg" => {
                let mut value_text = None;
                value(&mut options, &mut value_text).map_err(|error| fail(&error))?;
                options.extra.push(value_text.unwrap_or_default());
            }
            other => {
                return Err(fail(&format!("unknown flag {other}")));
            }
        }
    }
    if options.cross_org_dir.as_os_str().is_empty() {
        return Err(fail("--cross-org-dir is required"));
    }
    if options.join.is_none() && std::env::var_os("LATCHET_JOIN").is_none() {
        return Err(fail("a join key is required: pass --join FILE or set LATCHET_JOIN"));
    }
    Ok(options)
}

fn is_bare_binary_name(path: &std::path::Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none()
        && !path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|&byte| std::path::is_separator(byte as char))
}

fn is_executable_file(path: &std::path::Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolves a binary path for spawning the `latchet` daemon.
///
/// Explicit paths (containing a parent directory component or path separator)
/// bypass `PATH` lookup and succeed only when they refer to an existing file.
/// Bare binary names are searched across non-empty entries in `path_env`,
/// returning the first existing executable file (falling back to the platform
/// executable suffix such as `.exe` on Windows when no extension is given).
fn resolve_binary(path: &std::path::Path, path_env: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    resolve_binary_with_exe_suffix(path, path_env, std::env::consts::EXE_SUFFIX)
}

fn resolve_binary_with_exe_suffix(
    path: &std::path::Path,
    path_env: Option<&std::ffi::OsStr>,
    exe_suffix: &str,
) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        return None;
    }
    if !is_bare_binary_name(path) {
        return std::fs::metadata(path)
            .is_ok_and(|metadata| metadata.is_file())
            .then(|| path.to_path_buf());
    }
    let path_env = path_env?;
    let name_with_suffix = if !exe_suffix.is_empty() && path.extension().is_none() {
        let mut name = path.as_os_str().to_os_string();
        name.push(exe_suffix);
        Some(name)
    } else {
        None
    };
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(path);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        if let Some(ref suffixed_name) = name_with_suffix {
            let suffixed = dir.join(suffixed_name);
            if is_executable_file(&suffixed) {
                return Some(suffixed);
            }
        }
    }
    None
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|arg| arg == "body").unwrap_or(false) {
        args.remove(0);
        return run_body(&args);
    }
    if args.first().map(|arg| arg == "revocation").unwrap_or(false) {
        args.remove(0);
        return run_revocation(&args);
    }
    let options = match parse_args() {
        Ok(options) => options,
        Err(code) => return code,
    };
    let Some(latchet) = resolve_binary(&options.latchet, std::env::var_os("PATH").as_deref())
    else {
        eprintln!(
            "customer-connector: the latchet binary {} was not found on PATH or at the given path; install it on PATH or pass --latchet <path>",
            options.latchet.display()
        );
        return ExitCode::from(2);
    };
    let mut command = std::process::Command::new(&latchet);
    command.arg("up").arg("--router").arg("--cross-org-dir").arg(&options.cross_org_dir);
    command.arg("--state-dir").arg(&options.state_dir);
    if let Some(name) = &options.name {
        command.arg("--name").arg(name);
    }
    // The token file never lands on a command line: the daemon reads the
    // environment, and the launcher feeds the file into it.
    let mut join_taken = false;
    if let Some(join) = &options.join {
        match std::fs::read_to_string(join) {
            Ok(token) => {
                command.env("LATCHET_JOIN", token.trim());
                join_taken = true;
            }
            Err(error) => {
                eprintln!(
                    "customer-connector: the join key file {} could not be read: {error}",
                    join.display()
                );
                return ExitCode::from(2);
            }
        }
    }
    let _ = join_taken;
    for extra in &options.extra {
        command.arg(extra);
    }
    let args: Vec<_> = command
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // Never debug-format `command`: that prints `.env("LATCHET_JOIN", ...)` in plaintext.
    println!(
        "starting the connector daemon: {} {}",
        command.get_program().to_string_lossy(),
        args.join(" ")
    );
    match command.status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => ExitCode::from(status.code().unwrap_or(1).clamp(1, 255) as u8),
        Err(error) => {
            eprintln!("customer-connector: the daemon could not start: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_binary, resolve_binary_with_exe_suffix};
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "customer-connector-test-{}-{}-{id}",
                std::process::id(),
                label
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(path: &Path, executable: bool) {
        std::fs::write(path, b"#!/bin/sh\nexit 0\n").expect("write test file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if executable { 0o755 } else { 0o644 };
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .expect("set permissions");
        }
        #[cfg(not(unix))]
        let _ = executable;
    }

    #[test]
    fn resolves_bare_binary_from_path() {
        let dir1 = TempDir::new("bare-1");
        let dir2 = TempDir::new("bare-2");
        let expected = dir2.path().join("latchet");
        write_file(&expected, true);

        let path_env = std::env::join_paths([dir1.path(), dir2.path()]).expect("join paths");
        assert_eq!(resolve_binary(Path::new("latchet"), Some(&path_env)), Some(expected));
    }

    #[test]
    fn missing_binary_on_path_or_missing_path_env_returns_none() {
        let dir = TempDir::new("missing");
        let path_env = std::env::join_paths([dir.path()]).expect("join paths");

        assert_eq!(resolve_binary(Path::new("latchet"), Some(&path_env)), None);
        assert_eq!(resolve_binary(Path::new("latchet"), None), None);
        assert_eq!(resolve_binary(Path::new(""), Some(&path_env)), None);
    }

    #[test]
    fn skips_empty_path_entries() {
        let dir = TempDir::new("empty-entries");
        let expected = dir.path().join("latchet");
        write_file(&expected, true);

        let sep = if cfg!(windows) { ";" } else { ":" };
        let mut path_env = OsString::from(sep);
        path_env.push(dir.path());
        path_env.push(sep);
        assert_eq!(resolve_binary(Path::new("latchet"), Some(&path_env)), Some(expected));

        // Empty PATH entries must not fall back to searching the current directory.
        let empty_only = format!("{sep}{sep}{sep}");
        assert_eq!(resolve_binary(Path::new("build.sh"), Some(OsStr::new(""))), None);
        assert_eq!(resolve_binary(Path::new("build.sh"), Some(OsStr::new(&empty_only))), None);
    }

    #[test]
    fn explicit_path_bypasses_path_lookup() {
        let dir = TempDir::new("explicit");
        let path_bin_dir = TempDir::new("explicit-path-env");
        write_file(&path_bin_dir.path().join("latchet"), true);
        let path_env = std::env::join_paths([path_bin_dir.path()]).expect("join paths");

        let explicit_file = dir.path().join("custom-latchet");
        write_file(&explicit_file, true);
        assert_eq!(
            resolve_binary(&explicit_file, Some(&path_env)),
            Some(explicit_file.clone())
        );

        let missing_explicit = dir.path().join("latchet");
        assert_eq!(resolve_binary(&missing_explicit, Some(&path_env)), None);

        // An explicit path pointing to a directory must be rejected.
        assert_eq!(resolve_binary(dir.path(), Some(&path_env)), None);

        // A relative path with a parent directory component must bypass PATH.
        assert_eq!(resolve_binary(Path::new("./latchet"), Some(&path_env)), None);
    }

    #[test]
    fn skips_directories_and_non_executable_files_on_path() {
        let dir_with_subdir = TempDir::new("skip-dir");
        let dir_with_non_exec = TempDir::new("skip-non-exec");
        let dir_with_exec = TempDir::new("skip-exec");

        std::fs::create_dir(dir_with_subdir.path().join("latchet")).expect("create subdir");
        write_file(&dir_with_non_exec.path().join("latchet"), false);
        let expected = dir_with_exec.path().join("latchet");
        write_file(&expected, true);

        let path_env = std::env::join_paths([
            dir_with_subdir.path(),
            dir_with_non_exec.path(),
            dir_with_exec.path(),
        ])
        .expect("join paths");

        assert_eq!(resolve_binary(Path::new("latchet"), Some(&path_env)), Some(expected));

        // When only a directory and a non-executable file exist on PATH, resolution fails.
        let invalid_only =
            std::env::join_paths([dir_with_subdir.path(), dir_with_non_exec.path()])
                .expect("join paths");
        #[cfg(unix)]
        assert_eq!(resolve_binary(Path::new("latchet"), Some(&invalid_only)), None);
        #[cfg(not(unix))]
        assert_eq!(
            resolve_binary(Path::new("latchet"), Some(&invalid_only)),
            Some(dir_with_non_exec.path().join("latchet"))
        );
    }

    #[test]
    fn resolves_bare_binary_with_exe_suffix() {
        let dir1 = TempDir::new("exe-1");
        let dir2 = TempDir::new("exe-2");
        std::fs::create_dir(dir1.path().join("latchet")).expect("create subdir");
        let expected = dir1.path().join("latchet.exe");
        write_file(&expected, true);
        write_file(&dir2.path().join("latchet"), true);

        let path_env = std::env::join_paths([dir1.path(), dir2.path()]).expect("join paths");

        // Bare name resolves to `latchet.exe` in the earlier PATH directory,
        // skipping a directory named `latchet`.
        assert_eq!(
            resolve_binary_with_exe_suffix(Path::new("latchet"), Some(&path_env), ".exe"),
            Some(expected.clone())
        );
        // Explicit `.exe` extension still resolves without doubling the suffix.
        assert_eq!(
            resolve_binary_with_exe_suffix(Path::new("latchet.exe"), Some(&path_env), ".exe"),
            Some(expected)
        );
        // Empty suffix does not fall back to `.exe`, so it finds `dir2/latchet`.
        assert_eq!(
            resolve_binary_with_exe_suffix(Path::new("latchet"), Some(&path_env), ""),
            Some(dir2.path().join("latchet"))
        );
        // A bare name that already has an extension does not append `.exe`.
        write_file(&dir1.path().join("latchet.cmd.exe"), true);
        assert_eq!(
            resolve_binary_with_exe_suffix(Path::new("latchet.cmd"), Some(&path_env), ".exe"),
            None
        );
    }
}
