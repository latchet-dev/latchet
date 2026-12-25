//! `latchet update`: downloads, cryptographically verifies, and atomically
//! installs a release binary using pinned Ed25519 keys.
//!
//! Zero remote shell or PowerShell scripts are downloaded or executed. All
//! network requests use `rustls` with `webpki-roots` over HTTPS (loopback
//! `http://` is permitted only for local tests), and `SHA256SUMS` is verified
//! against the pinned Ed25519 keys before any archive checksum is read.

pub mod http;
pub mod verify;

use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use latchet_proto::control::{is_newer_release, is_release_version};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;
use serde_json::json;

use crate::sys::uninstall::{self as install, InstallScope};
use crate::sys::update::{self as sys_update, RunningApply};
use http::{DownloadClient, DownloadUrl};
use verify::ReleaseKey;

const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// Which installer-made install this program is. None for a container, a
/// package or a build of one's own, which cannot update themselves.
pub fn installed_scope() -> Option<InstallScope> {
    let exe = std::env::current_exe().ok()?;
    [InstallScope::System, InstallScope::User]
        .into_iter()
        .find(|scope| {
            install::layout_for(*scope).is_ok_and(|layout| install::same_file(&exe, &layout.binary))
        })
}

/// Runs `latchet update` (or the internal detached `--apply-staged` step).
pub async fn run(
    version: Option<String>,
    json: bool,
    apply_staged: Option<PathBuf>,
    apply_scope: Option<String>,
) -> Result<ExitCode, ErrorObject> {
    if let Some(staging_dir) = apply_staged {
        let scope = match apply_scope.as_deref() {
            Some("system") => InstallScope::System,
            Some("user") => InstallScope::User,
            _ => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "Missing or invalid --apply-scope for staged update.",
                ));
            }
        };
        sys_update::apply_staged(&staging_dir, scope)
            .map_err(|reason| ErrorObject::new(ErrorCode::IoError, reason))?;
        return Ok(ExitCode::SUCCESS);
    }

    sys_update::cleanup_stale_old_binary();

    let given_base = std::env::var("LATCHET_DOWNLOAD_BASE")
        .ok()
        .filter(|base| !base.is_empty());
    let base_raw = given_base
        .clone()
        .unwrap_or_else(|| naming::download_base().to_owned());
    let base_str = base_raw.trim_end_matches('/');
    let base_url = DownloadUrl::parse_base(base_str).map_err(|reason| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("LATCHET_DOWNLOAD_BASE is not a usable HTTPS address: {reason}."),
        )
        .with_hint(
            "Use an https:// URL, or unset LATCHET_DOWNLOAD_BASE to use the Latchet download site.",
        )
    })?;

    let scope = installed_scope().ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::Unsupported,
            "This latchet was not installed by the Latchet installer, so it cannot update itself.",
        )
        .with_hint(format!(
            "Update it the way it was installed; for a container, pull the new image. See {}/operator/install",
            naming::docs_base()
        ))
    })?;

    let client =
        DownloadClient::new().map_err(|reason| ErrorObject::new(ErrorCode::IoError, reason))?;

    let target = match version {
        Some(version) => {
            let version = version.trim_start_matches('v').to_owned();
            if !is_release_version(&version) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "The version is not a release number.",
                )
                .with_hint("Pass one such as 0.2.7, or leave --version out for the latest."));
            }
            (version != CURRENT).then_some(version)
        }
        None => {
            let text = client
                .get_text(&base_url.join_path("VERSION"))
                .await
                .map_err(|reason| download_error(base_str, &reason))?;
            let latest = published_version(&text).ok_or_else(|| {
                download_error(base_str, "the download site did not name a release")
            })?;
            is_newer_release(&latest, CURRENT).then_some(latest)
        }
    };

    let Some(target) = target else {
        if json {
            println!(
                "{}",
                json!({"from": CURRENT, "to": CURRENT, "updated": false})
            );
        } else {
            println!("Latchet {CURRENT} is up to date.");
        }
        return Ok(ExitCode::SUCCESS);
    };

    if scope == InstallScope::System && !install::is_elevated() {
        // Ask for the password on an interactive Unix terminal when using the
        // default download site (sudo strips custom environment variables).
        if !json && given_base.is_none() && io::stdin().is_terminal() {
            if let Some(status) = sys_update::run_with_sudo(&target) {
                return Ok(match status {
                    true => ExitCode::SUCCESS,
                    false => ExitCode::FAILURE,
                });
            }
        }
        return Err(ErrorObject::new(
            ErrorCode::PermissionDenied,
            "Updating the system-wide Latchet needs root or Administrator privileges.",
        )
        .with_hint("Run the command again with sudo or as root (or from an Administrator shell on Windows)."));
    }

    let keys = verify::embedded_release_keys()
        .map_err(|reason| ErrorObject::new(ErrorCode::Internal, reason))?;
    let archive_name = sys_update::archive_name()
        .map_err(|reason| ErrorObject::new(ErrorCode::Unsupported, reason))?;

    if !json {
        println!(
            "Updating Latchet {CURRENT} to {target}. The node restarts, which ends connections through it."
        );
    }

    let staging_dir = download_and_verify_release(&client, &base_url, &target, archive_name, &keys)
        .await
        .map_err(|reason| download_error(base_str, &reason))?;

    let running = match sys_update::start_apply(&staging_dir, scope, json) {
        Ok(running) => running,
        Err(reason) => {
            let _ = std::fs::remove_dir_all(&staging_dir);
            return Err(ErrorObject::new(ErrorCode::IoError, reason));
        }
    };

    let finished = match running {
        Some(running) => follow(running, json)
            .map_err(|error| ErrorObject::new(ErrorCode::IoError, error.to_string()))?,
        None => true,
    };

    if !finished {
        if json {
            println!(
                "{}",
                json!({"from": CURRENT, "to": target, "updated": false})
            );
        }
        return Ok(ExitCode::FAILURE);
    }
    if json {
        println!(
            "{}",
            json!({"from": CURRENT, "to": target, "updated": true})
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Downloads `SHA256SUMS`, `SHA256SUMS.sig`, and the platform archive into a
/// private staging directory, verifies the Ed25519 signature over `SHA256SUMS`
/// BEFORE parsing any checksum, verifies the archive SHA-256 digest, and
/// extracts the verified binary.
pub async fn download_and_verify_release(
    client: &DownloadClient,
    base_url: &DownloadUrl,
    target_version: &str,
    archive_name: &str,
    keys: &[ReleaseKey],
) -> Result<PathBuf, String> {
    let version_base = base_url.join_path(target_version);
    let sums_text = client
        .get_text(&version_base.join_path("SHA256SUMS"))
        .await?;
    let sig_pem = client
        .get_text(&version_base.join_path("SHA256SUMS.sig"))
        .await?;

    // Authenticate SHA256SUMS against pinned Ed25519 keys BEFORE reading any hash.
    verify::verify_sshsig(sums_text.as_bytes(), &sig_pem, keys)?;

    let expected_hash = verify::expected_sha256(&sums_text, archive_name)?;

    let staging_dir = sys_update::create_staging_dir().map_err(|error| error.to_string())?;
    let stage = async {
        let archive_path = staging_dir.join(archive_name);
        client
            .download_file(&version_base.join_path(archive_name), &archive_path)
            .await?;
        verify::verify_file_sha256(&archive_path, &expected_hash)?;
        let _extracted = sys_update::extract_binary(&archive_path, &staging_dir)?;
        let _ = std::fs::remove_file(&archive_path);
        Ok::<(), String>(())
    }
    .await;

    if let Err(reason) = stage {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(reason);
    }
    Ok(staging_dir)
}

/// Tails the detached apply process log until it exits, tolerating a closed
/// stdout/stderr if the terminal or SSH session disconnects.
fn follow(mut running: RunningApply, json: bool) -> io::Result<bool> {
    let mut log = match &running.log {
        Some(path) => std::fs::File::open(path).ok(),
        None => None,
    };
    let status = loop {
        let status = running.child.try_wait()?;
        if let Some(log) = &mut log {
            let mut text = Vec::new();
            let _ = log.read_to_end(&mut text);
            if !text.is_empty() {
                // A closed terminal must not stop the apply process or its cleanup.
                let _ = if json {
                    io::stderr().write_all(&text)
                } else {
                    io::stdout()
                        .write_all(&text)
                        .and_then(|()| io::stdout().flush())
                };
            }
        }
        if let Some(status) = status {
            break status;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = std::fs::remove_dir_all(&running.folder);
    Ok(status.success())
}

fn download_error(base: &str, reason: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("Could not get the update from {base}: {reason}"),
    )
    .with_hint("Check the network connection, then run the command again.")
}

/// The release named by the download site's VERSION file.
pub fn published_version(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix("version "))
        .map(str::trim)
        .filter(|version| is_release_version(version))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::collections::HashMap;
    #[cfg(unix)]
    use std::sync::Arc;
    #[cfg(unix)]
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    #[cfg(unix)]
    use tokio::net::TcpListener;

    #[test]
    fn the_version_file_names_one_release() {
        let text = "tag v0.2.7\ncommit abc\nversion 0.2.7\nbuilt 2026-12-23T08:20:25Z\n";
        assert_eq!(published_version(text).as_deref(), Some("0.2.7"));
        assert_eq!(published_version("<html>not found</html>"), None);
        assert_eq!(published_version("version 0.2.7;reboot\n"), None);
    }

    #[cfg(unix)]
    async fn serve_files(files: HashMap<String, Vec<u8>>) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let files = Arc::new(files);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                let files = files.clone();
                tokio::spawn(async move {
                    let mut req = [0u8; 2048];
                    let Ok(n) = tcp.read(&mut req).await else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&req[..n]);
                    let path = head
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if let Some(body) = files.get(path) {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(resp.as_bytes()).await;
                        let _ = tcp.write_all(body).await;
                    } else {
                        let _ = tcp
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });
        (port, handle)
    }

    #[cfg(unix)]
    fn build_test_tar_gz(script_body: &str) -> Vec<u8> {
        use std::os::unix::fs::PermissionsExt;

        let dir = sys_update::create_staging_dir().expect("temp dir");
        let bin = dir.join("latchet");
        std::fs::write(&bin, script_body).expect("write fake bin");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let archive = dir.join("latchet.tar.gz");
        let status = std::process::Command::new("tar")
            .args(["-czf"])
            .arg(&archive)
            .args(["-C"])
            .arg(&dir)
            .arg("latchet")
            .status()
            .expect("tar");
        assert!(status.success());
        let bytes = std::fs::read(&archive).expect("read archive");
        let _ = std::fs::remove_dir_all(&dir);
        bytes
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn end_to_end_signed_download_verify_and_atomic_swap() {
        let archive_name = "latchet-linux-amd64.tar.gz";
        let new_script = "#!/bin/sh\necho 'latchet 9.9.9'\n";
        let archive_bytes = build_test_tar_gz(new_script);
        let digest_hex = verify::encode_hex(&verify::sha256_bytes(&archive_bytes));
        let sums = format!("{digest_hex}  {archive_name}\n");

        let kp = verify::test_helpers::random_ed25519_keypair();
        let (key, sig_pem) = verify::test_helpers::sign_ed25519_sshsig(
            &kp,
            sums.as_bytes(),
            verify::RELEASE_NAMESPACE,
            "sha512",
        );

        let mut files = HashMap::new();
        files.insert("/9.9.9/SHA256SUMS".to_owned(), sums.as_bytes().to_vec());
        files.insert(
            "/9.9.9/SHA256SUMS.sig".to_owned(),
            sig_pem.as_bytes().to_vec(),
        );
        files.insert(format!("/9.9.9/{archive_name}"), archive_bytes.clone());
        let (port, server) = serve_files(files).await;

        let client = DownloadClient::new().expect("client");
        let base = DownloadUrl::parse_base(&format!("http://127.0.0.1:{port}")).expect("base");

        // Happy path: verifies signature, verifies SHA-256, extracts, and atomically replaces binary.
        let staging = download_and_verify_release(
            &client,
            &base,
            "9.9.9",
            archive_name,
            std::slice::from_ref(&key),
        )
        .await
        .expect("verified download");

        let target_dir = sys_update::create_staging_dir().expect("target dir");
        let target_bin = target_dir.join("latchet");
        std::fs::write(&target_bin, "#!/bin/sh\necho 'latchet 0.1.0'\n").expect("seed old");
        let layout = install::InstallLayout {
            scope: InstallScope::User,
            base_root: Some(target_dir.clone()),
            install_dir: None,
            binary: target_bin.clone(),
            service_file: None,
            service_dropin_dir: None,
            service_wants_link: None,
            default_state_dir: target_dir.join("state"),
            config_dir: None,
            log_file: None,
            companion_files: Vec::new(),
            scheduled_task: None,
            service_kind: None,
            expected_uid: install::current_uid(),
        };

        sys_update::apply_staged_to_layout(&staging, &layout, false).expect("apply");
        assert_eq!(
            std::fs::read_to_string(&target_bin).expect("read new"),
            new_script
        );

        // Unknown signing key must fail before touching target binary.
        let other_kp = verify::test_helpers::random_ed25519_keypair();
        let (other_key, _) = verify::test_helpers::sign_ed25519_sshsig(
            &other_kp,
            b"x",
            verify::RELEASE_NAMESPACE,
            "sha512",
        );
        let err = download_and_verify_release(&client, &base, "9.9.9", archive_name, &[other_key])
            .await
            .expect_err("unknown key must fail");
        assert!(err.contains("unrecognized key"), "{err}");

        server.abort();
        let _ = std::fs::remove_dir_all(&staging);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mismatched_archive_hash_fails_before_extraction() {
        let archive_name = "latchet-linux-amd64.tar.gz";
        let good_archive = build_test_tar_gz("#!/bin/sh\necho 'latchet 9.9.9'\n");
        let bad_archive = build_test_tar_gz("#!/bin/sh\necho 'tampered'\n");
        let digest_hex = verify::encode_hex(&verify::sha256_bytes(&good_archive));
        let sums = format!("{digest_hex}  {archive_name}\n");

        let kp = verify::test_helpers::random_ed25519_keypair();
        let (key, sig_pem) = verify::test_helpers::sign_ed25519_sshsig(
            &kp,
            sums.as_bytes(),
            verify::RELEASE_NAMESPACE,
            "sha512",
        );

        let mut files = HashMap::new();
        files.insert("/9.9.9/SHA256SUMS".to_owned(), sums.as_bytes().to_vec());
        files.insert(
            "/9.9.9/SHA256SUMS.sig".to_owned(),
            sig_pem.as_bytes().to_vec(),
        );
        // Server serves tampered archive whose SHA-256 does not match signed SHA256SUMS.
        files.insert(format!("/9.9.9/{archive_name}"), bad_archive);
        let (port, server) = serve_files(files).await;

        let client = DownloadClient::new().expect("client");
        let base = DownloadUrl::parse_base(&format!("http://127.0.0.1:{port}")).expect("base");
        let err = download_and_verify_release(&client, &base, "9.9.9", archive_name, &[key])
            .await
            .expect_err("mismatched hash must fail");
        assert!(err.contains("SHA-256 checksum"), "{err}");
        server.abort();
    }

    #[cfg(unix)]
    #[test]
    fn detached_process_group_survives_parent_sighup() {
        use std::os::unix::process::CommandExt;

        let dir = sys_update::create_staging_dir().expect("dir");
        let ready = dir.join("ready");
        let marker = dir.join("done");
        let mut cmd = std::process::Command::new(crate::sys::tool::resolve("nohup"));
        cmd.arg(crate::sys::tool::resolve("sh"))
            .arg("-c")
            .arg("printf 1 > \"$1\"; sleep 0.2; printf ok > \"$2\"")
            .arg("sh")
            .arg(&ready)
            .arg(&marker)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .process_group(0);
        let mut child = cmd.spawn().expect("spawn detached");
        // Wait until nohup has exec'd sh (with SIGHUP ignored) before sending SIGHUP.
        for _ in 0..100 {
            if ready.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ready.exists(), "detached child did not start in time");
        // Simulate SSH session hangup by sending SIGHUP to the detached child.
        let pid = child.id().to_string();
        let _ = std::process::Command::new(crate::sys::tool::resolve("kill"))
            .args(["-HUP", &pid])
            .status();
        let status = child.wait().expect("wait");
        assert!(status.success(), "detached process should survive SIGHUP");
        assert_eq!(std::fs::read_to_string(&marker).expect("marker"), "ok");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
