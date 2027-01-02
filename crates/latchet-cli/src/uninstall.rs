//! `latchet uninstall`: detect, confirm, and remove a Latchet installation.
//!
//! All operating-system details (paths, privilege checks, service managers,
//! ownership and symlink guards, Windows self-deletion) live in
//! `crate::sys::uninstall`.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use latchet_core::state::StateLocation;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use serde::Serialize;
use serde_json::json;

use crate::daemon::protocol::{self, Method};
use crate::sys::socket::{self, DaemonProbe};
use crate::sys::state_dir as sys_state_dir;
use crate::sys::system_proxy::{self, RestoreOutcome};
use crate::sys::uninstall::{
    self as sys_uninstall, InstallLayout, InstallScope, SkippedItem, VerifyStatus,
};

/// Options passed to `latchet uninstall`.
#[derive(Debug, Clone)]
pub struct UninstallOptions {
    /// Explicit scope (`--user` or `--system`), or `None` to auto-detect.
    pub scope: Option<InstallScope>,
    /// Explicit `--state-dir` / `LATCHET_STATE_DIR`, if provided.
    pub state_dir: Option<PathBuf>,
    /// Also delete the state directory and system configuration files.
    pub purge: bool,
    /// Skip interactive confirmation.
    pub yes: bool,
    /// Emit one JSON object instead of human text.
    pub json: bool,
}

/// Summary of what `latchet uninstall` will change, built before mutating disk.
#[derive(Debug, Clone)]
struct UninstallPlan {
    layout: InstallLayout,
    state_dir: PathBuf,
    state_dir_status: VerifyStatus,
    purge: bool,
    daemon_running: bool,
    registered: bool,
    binary_status: VerifyStatus,
    service_status: VerifyStatus,
    has_companion_files: bool,
    has_proxy_backup: bool,
    has_tun_markers: bool,
    state_dir_exists: bool,
    config_dir_exists: bool,
    log_file_exists: bool,
}

impl UninstallPlan {
    fn nothing_to_do(&self) -> bool {
        let has_service = self.service_status != VerifyStatus::Absent;
        let has_binary = self.binary_status != VerifyStatus::Absent;
        let has_purge_target =
            self.purge && (self.state_dir_exists || self.config_dir_exists || self.log_file_exists);
        !self.daemon_running
            && !has_binary
            && !has_service
            && !self.has_companion_files
            && !self.has_proxy_backup
            && !self.has_tun_markers
            && !has_purge_target
    }

    fn preview_skipped(&self) -> Vec<SkippedItem> {
        let mut items = sys_uninstall::service_skipped_items(&self.layout);
        if let VerifyStatus::Skipped(reason) = &self.binary_status {
            push_skipped_unique(
                &mut items,
                SkippedItem {
                    path: self.layout.binary.display().to_string(),
                    reason: reason.clone(),
                },
            );
        }
        if let VerifyStatus::Skipped(reason) = &self.state_dir_status {
            push_skipped_unique(
                &mut items,
                SkippedItem {
                    path: self.state_dir.display().to_string(),
                    reason: reason.clone(),
                },
            );
        }
        items
    }
}

fn push_skipped_unique(items: &mut Vec<SkippedItem>, item: SkippedItem) {
    if !items.iter().any(|existing| existing.path == item.path) {
        items.push(item);
    }
}

/// Stable JSON report printed by `latchet uninstall --json`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UninstallReport {
    /// `"system"` or `"user"`.
    pub scope: InstallScope,
    /// Whether `--purge` was requested.
    pub purge: bool,
    /// True when uninstall ran (false when nothing was installed).
    pub uninstalled: bool,
    /// True when no Latchet installation artifacts were found.
    pub nothing_to_do: bool,
    /// True if a running daemon was stopped.
    pub daemon_stopped: bool,
    /// True if the node logged out of the control plane.
    pub logged_out: bool,
    /// True if a service or autostart entry was removed.
    pub service_removed: bool,
    /// `"restored"`, `"not_needed"`, or `"failed"`.
    pub system_proxy: String,
    /// Manual recovery command when system proxy restore failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_system_proxy_command: Option<String>,
    /// True if TUN DNS or routing leftovers were cleaned up.
    pub tun_cleaned: bool,
    /// True if the installed binary was removed (or scheduled for removal on Windows).
    pub binary_removed: bool,
    /// True on Windows when deleting the running `latchet.exe` was deferred until process exit.
    pub binary_deferred: bool,
    /// State directory path.
    pub state_dir: String,
    /// True when the state directory exists and was kept (non-purge mode).
    pub state_dir_kept: bool,
    /// True when the state directory was deleted (`--purge`).
    pub state_dir_removed: bool,
    /// True when the system configuration directory (`/etc/latchet`) was deleted (`--purge`).
    pub config_dir_removed: bool,
    /// Paths removed during uninstall.
    pub removed: Vec<String>,
    /// Paths left untouched because they failed safety checks.
    pub skipped: Vec<SkippedItem>,
    /// Non-fatal warnings encountered during uninstall.
    pub warnings: Vec<String>,
}

/// Runs `latchet uninstall`.
pub async fn run(options: UninstallOptions) -> Result<ExitCode, ErrorObject> {
    let layout = resolve_layout(options.scope, options.state_dir.as_deref(), options.purge)?;

    // Refuse early without escalating privileges when system scope needs
    // root/Admin, or when running as root against another user's HOME.
    sys_uninstall::check_scope_privilege(&layout, options.purge)?;

    let raw_state_dir = options
        .state_dir
        .clone()
        .unwrap_or_else(|| layout.default_state_dir.clone());
    let state_dir = validate_state_dir(&raw_state_dir, options.purge)?;

    let plan = build_plan(layout, state_dir, options.purge);
    if plan.nothing_to_do() {
        let report = UninstallReport {
            scope: plan.layout.scope,
            purge: plan.purge,
            uninstalled: false,
            nothing_to_do: true,
            daemon_stopped: false,
            logged_out: false,
            service_removed: false,
            system_proxy: String::from("not_needed"),
            restore_system_proxy_command: None,
            tun_cleaned: false,
            binary_removed: false,
            binary_deferred: false,
            state_dir: plan.state_dir.display().to_string(),
            state_dir_kept: !plan.purge && plan.state_dir_exists,
            state_dir_removed: false,
            config_dir_removed: false,
            removed: Vec::new(),
            skipped: Vec::new(),
            warnings: Vec::new(),
        };
        emit_report(&report, options.json);
        return Ok(ExitCode::SUCCESS);
    }

    confirm_or_abort(&plan, options.yes, options.json)?;

    let report = execute_uninstall(plan).await?;
    emit_report(&report, options.json);
    Ok(ExitCode::SUCCESS)
}

/// Resolves which installation scope to target (explicit or auto-detected).
fn resolve_layout(
    explicit_scope: Option<InstallScope>,
    explicit_state_dir: Option<&Path>,
    purge: bool,
) -> Result<InstallLayout, ErrorObject> {
    if let Some(scope) = explicit_scope {
        return sys_uninstall::layout_for(scope);
    }

    let system_layout = sys_uninstall::layout_for(InstallScope::System).ok();
    let user_layout = sys_uninstall::layout_for(InstallScope::User).ok();

    let current_exe = std::env::current_exe().ok();
    let scope = choose_scope(
        explicit_state_dir,
        current_exe.as_deref(),
        system_layout.as_ref(),
        user_layout.as_ref(),
        purge,
        sys_uninstall::is_elevated,
    );

    match scope {
        InstallScope::System => system_layout.ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::IoError,
                "Could not determine the system-wide Latchet installation layout.",
            )
            .with_hint("Pass --user to uninstall a per-user installation.")
        }),
        InstallScope::User => user_layout.ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Could not determine the per-user Latchet installation layout.",
            )
            .with_hint("Set HOME (or LOCALAPPDATA on Windows) or pass --system.")
        }),
    }
}

/// Pure scope auto-detection decision.
fn choose_scope(
    explicit_state_dir: Option<&Path>,
    current_exe: Option<&Path>,
    system: Option<&InstallLayout>,
    user: Option<&InstallLayout>,
    purge: bool,
    is_elevated: impl FnOnce() -> bool,
) -> InstallScope {
    // 1. An explicit --state-dir matching a standard install directory selects that scope.
    if let Some(given) = explicit_state_dir {
        let given_norm = sys_uninstall::normalize_for_compare(given);
        if let Some(sys) = system {
            if given_norm == sys_uninstall::normalize_for_compare(&sys.default_state_dir) {
                return InstallScope::System;
            }
        }
        if let Some(usr) = user {
            if given_norm == sys_uninstall::normalize_for_compare(&usr.default_state_dir) {
                return InstallScope::User;
            }
        }
        if let Some(def) = sys_state_dir::default_state_dir() {
            if given_norm == sys_uninstall::normalize_for_compare(&def) {
                return InstallScope::User;
            }
        }
    }

    // 2. If invoked directly from the installed binary, match that installation.
    //    Only match verified Latchet binaries (never symlinks or foreign files),
    //    except when root invokes a non-symlink binary inside another user's HOME
    //    so `check_scope_privilege` can reject the `sudo` misuse explicitly.
    if let Some(exe) = current_exe {
        if let Some(sys) = system {
            if sys_uninstall::check_binary(sys) == VerifyStatus::Ours
                && sys_uninstall::same_file(exe, &sys.binary)
            {
                return InstallScope::System;
            }
        }
        if let Some(usr) = user {
            let usr_matches = sys_uninstall::check_binary(usr) == VerifyStatus::Ours
                || (sys_uninstall::is_root_with_foreign_home(usr)
                    && !sys_uninstall::is_symlink_or_reparse(&usr.binary));
            if usr_matches && sys_uninstall::same_file(exe, &usr.binary) {
                return InstallScope::User;
            }
        }
    }

    // 3. Otherwise inspect which scope has installed artifacts on disk.
    let has_system = system.is_some_and(|l| scope_has_artifacts(l, purge));
    let has_user = user.is_some_and(|l| scope_has_artifacts(l, purge));
    match (has_system, has_user) {
        (true, false) => InstallScope::System,
        (false, true) => InstallScope::User,
        (true, true) | (false, false) => {
            if is_elevated() {
                InstallScope::System
            } else if user.is_some() {
                InstallScope::User
            } else {
                InstallScope::System
            }
        }
    }
}

fn scope_has_artifacts(layout: &InstallLayout, purge: bool) -> bool {
    if sys_uninstall::check_binary(layout) == VerifyStatus::Ours {
        return true;
    }
    if sys_uninstall::check_service(layout) == VerifyStatus::Ours {
        return true;
    }
    if layout
        .companion_files
        .iter()
        .any(|p| sys_uninstall::path_is_owned_non_symlink(p, layout.expected_uid))
    {
        return true;
    }
    if layout
        .service_dropin_dir
        .as_ref()
        .is_some_and(|d| sys_uninstall::path_is_owned_non_symlink(d, layout.expected_uid))
    {
        return true;
    }
    let state_dir = &layout.default_state_dir;
    if sys_uninstall::verify_state_dir(state_dir, layout.expected_uid) == VerifyStatus::Ours {
        if socket::probe(state_dir) != DaemonProbe::NotRunning {
            return true;
        }
        if sys_state_dir::has_saved_state(state_dir)
            || sys_uninstall::verify_state_file(state_dir, "system-proxy.json", layout.expected_uid)
                == VerifyStatus::Ours
        {
            return true;
        }
        if purge {
            return true;
        }
    }
    if purge {
        if layout
            .config_dir
            .as_ref()
            .is_some_and(|d| sys_uninstall::path_is_owned_non_symlink(d, layout.expected_uid))
        {
            return true;
        }
        if layout
            .log_file
            .as_ref()
            .is_some_and(|f| sys_uninstall::path_is_owned_non_symlink(f, layout.expected_uid))
        {
            return true;
        }
    }
    false
}

/// Validates `--state-dir` before uninstall or `--purge` touches anything.
///
/// Rejects empty paths, control characters, parent-directory traversal (`..`),
/// symlinks/reparse points, system or home root directories, and (on `--purge`)
/// non-standard directories that hold no Latchet state marker files.
pub fn validate_state_dir(raw: &Path, purge: bool) -> Result<PathBuf, ErrorObject> {
    let text = raw.to_string_lossy();
    if text.is_empty() || text.contains('\0') || text.contains('\n') || text.contains('\r') {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The state directory path is empty or contains invalid characters.",
        )
        .with_hint("Pass a valid directory path with --state-dir."));
    }

    for comp in raw.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "The state directory {} must not contain '..' path segments.",
                    raw.display()
                ),
            )
            .with_hint("Pass a direct path to the Latchet state directory."));
        }
    }

    let resolved = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        if raw.components().all(|c| matches!(c, Component::CurDir)) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Refusing to use '.' as the Latchet state directory.",
            )
            .with_hint("Pass the explicit path to the Latchet state directory."));
        }
        let cwd = std::env::current_dir().map_err(|err| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not read the current working directory: {err}."),
            )
            .with_hint("Pass an absolute path with --state-dir.")
        })?;
        cwd.join(raw)
    };

    if sys_uninstall::is_symlink_or_reparse(&resolved) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "Refusing to use {}: the state directory is a symbolic link.",
                resolved.display()
            ),
        )
        .with_hint("Point --state-dir at a real Latchet state directory, not a symbolic link."));
    }

    if sys_uninstall::is_forbidden_state_dir(&resolved) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "Refusing to use {} as a Latchet state directory because it is a system or home root directory.",
                resolved.display()
            ),
        )
        .with_hint("Pass a dedicated Latchet state directory (for example, ~/.latchet or /var/lib/latchet)."));
    }

    if let Ok(canon) = std::fs::canonicalize(&resolved) {
        if sys_uninstall::is_forbidden_state_dir(&canon) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Refusing to use {} (resolves to {}) as a Latchet state directory.",
                    resolved.display(),
                    canon.display()
                ),
            )
            .with_hint("Pass a dedicated Latchet state directory (for example, ~/.latchet or /var/lib/latchet)."));
        }
    }

    if purge && sys_uninstall::path_exists_no_follow(&resolved) {
        let meta = std::fs::symlink_metadata(&resolved).map_err(|err| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not inspect {}: {err}.", resolved.display()),
            )
            .with_hint("Check permissions on the state directory and try again.")
        })?;
        if !meta.is_dir() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Refusing to purge {}: it is not a directory.",
                    resolved.display()
                ),
            )
            .with_hint("Pass the Latchet state directory path with --state-dir."));
        }
        let norm = sys_uninstall::normalize_for_compare(&resolved);
        let is_standard = sys_uninstall::standard_state_dirs()
            .iter()
            .any(|std_dir| sys_uninstall::normalize_for_compare(std_dir) == norm);
        if !is_standard {
            let empty = sys_uninstall::is_dir_empty(&resolved).unwrap_or(false);
            if !empty && !sys_uninstall::has_latchet_state_marker(&resolved) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "Refusing to purge {}: it does not look like a Latchet state directory.",
                        resolved.display()
                    ),
                )
                .with_hint(
                    "Check --state-dir, or remove the directory manually if you are sure.",
                ));
            }
        }
    }

    Ok(resolved)
}

fn build_plan(layout: InstallLayout, state_dir: PathBuf, purge: bool) -> UninstallPlan {
    let state_dir_status = sys_uninstall::verify_state_dir(&state_dir, layout.expected_uid);
    let state_dir_trusted = state_dir_status == VerifyStatus::Ours;
    let daemon_running = state_dir_trusted && socket::probe(&state_dir) == DaemonProbe::Running;
    let registered = state_dir_trusted && sys_state_dir::has_registration(&state_dir);
    let binary_status = sys_uninstall::check_binary(&layout);
    let service_status = sys_uninstall::check_service(&layout);
    let has_companion_files = layout
        .companion_files
        .iter()
        .any(|p| sys_uninstall::path_exists_no_follow(p))
        || layout
            .service_dropin_dir
            .as_ref()
            .is_some_and(|d| sys_uninstall::path_exists_no_follow(d));
    let has_proxy_backup =
        sys_uninstall::verify_state_file(&state_dir, "system-proxy.json", layout.expected_uid)
            == VerifyStatus::Ours;
    let has_tun_markers = sys_uninstall::verify_state_file(
        &state_dir,
        crate::tun::RULE_RECORD_FILE,
        layout.expected_uid,
    ) == VerifyStatus::Ours
        || sys_uninstall::verify_state_file(&state_dir, "resolver-settings", layout.expected_uid)
            == VerifyStatus::Ours;
    let state_dir_exists = sys_uninstall::path_exists_no_follow(&state_dir);
    let config_dir_exists = layout
        .config_dir
        .as_ref()
        .is_some_and(|d| sys_uninstall::path_exists_no_follow(d));
    let log_file_exists = layout
        .log_file
        .as_ref()
        .is_some_and(|f| sys_uninstall::path_exists_no_follow(f));

    UninstallPlan {
        layout,
        state_dir,
        state_dir_status,
        purge,
        daemon_running,
        registered,
        binary_status,
        service_status,
        has_companion_files,
        has_proxy_backup,
        has_tun_markers,
        state_dir_exists,
        config_dir_exists,
        log_file_exists,
    }
}

/// Gives up the registration in one network's directory without a daemon.
async fn offline_logout(dir: &Path, expected_uid: Option<u32>, warnings: &mut Vec<String>) -> bool {
    let verify = |name| sys_uninstall::verify_state_file(dir, name, expected_uid);
    if verify(latchet_proto::naming::STATE_FILE) != VerifyStatus::Ours
        || matches!(
            verify(latchet_proto::naming::NODE_KEY_FILE),
            VerifyStatus::Skipped(_)
        )
    {
        return false;
    }
    let location = StateLocation::directory(dir.to_path_buf());
    match tokio::time::timeout(
        Duration::from_secs(10),
        latchet_core::control::logout_saved(&location),
    )
    .await
    {
        Ok(Ok(
            latchet_core::control::SavedLogout::LoggedOut
            | latchet_core::control::SavedLogout::Removed,
        )) => true,
        Ok(Ok(latchet_core::control::SavedLogout::Nothing)) => false,
        Ok(Err(err)) => {
            warnings.push(format!(
                "Could not notify the control server to log out ({}); local state will still be removed.",
                err.message
            ));
            false
        }
        Err(_) => {
            warnings.push(String::from(
                "Timed out notifying the control server to log out; local state will still be removed.",
            ));
            false
        }
    }
}

fn confirm_or_abort(plan: &UninstallPlan, yes: bool, json: bool) -> Result<(), ErrorObject> {
    if yes {
        return Ok(());
    }
    if json {
        return Err(ErrorObject::new(
            ErrorCode::ConfirmationRequired,
            "Uninstalling with --json requires --yes to confirm.",
        )
        .with_hint(
            "Run the command again with --yes (for example, latchet uninstall --yes --json).",
        ));
    }
    if !io::stdin().is_terminal() {
        return Err(ErrorObject::new(
            ErrorCode::ConfirmationRequired,
            "Cannot ask for confirmation because standard input is not a terminal.",
        )
        .with_hint("Run the command again with --yes to uninstall without prompting."));
    }

    print!("{}", render_plan_text(plan));
    print!("Proceed? [y/N] ");
    let _ = io::stdout().flush();

    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).map_err(|err| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("Could not read confirmation input: {err}."),
        )
        .with_hint("Run the command again with --yes to uninstall without prompting.")
    })?;
    if !parse_confirmation(&line) {
        return Err(ErrorObject::new(
            ErrorCode::Cancelled,
            "Uninstall cancelled. Nothing was changed.",
        )
        .with_hint("Run latchet uninstall again when you are ready."));
    }
    Ok(())
}

/// Parses an interactive yes/no prompt response.
pub fn parse_confirmation(input: &str) -> bool {
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn render_plan_text(plan: &UninstallPlan) -> String {
    let mut out = format!(
        "This will uninstall the {} Latchet installation:\n",
        plan.layout.scope.label()
    );
    if plan.daemon_running {
        if plan.purge {
            out.push_str("  - Log out the node and stop the running daemon\n");
        } else {
            out.push_str("  - Stop the running daemon\n");
        }
    } else if plan.purge && plan.registered {
        out.push_str("  - Log out the saved node registration from the network\n");
    }
    if plan.service_status == VerifyStatus::Ours {
        let kind = plan.layout.service_kind.unwrap_or("background service");
        if let Some(target) = sys_uninstall::service_plan_target(&plan.layout) {
            out.push_str(&format!("  - Stop and remove the {kind} ({target})\n"));
        } else {
            out.push_str(&format!("  - Stop and remove the {kind}\n"));
        }
    }
    if plan.has_proxy_backup || plan.daemon_running {
        out.push_str("  - Restore saved system proxy settings, if changed by Latchet\n");
    }
    out.push_str("  - Remove TUN DNS and routing leftovers, if any\n");
    if plan.binary_status == VerifyStatus::Ours {
        out.push_str(&format!(
            "  - Remove the binary ({})\n",
            plan.layout.binary.display()
        ));
    }
    if plan.purge {
        if plan.state_dir_exists && plan.state_dir_status == VerifyStatus::Ours {
            out.push_str(&format!(
                "  - Delete the state directory ({})\n",
                plan.state_dir.display()
            ));
        }
        if plan.config_dir_exists {
            if let Some(cfg) = &plan.layout.config_dir {
                out.push_str(&format!(
                    "  - Delete installer configuration ({})\n",
                    cfg.display()
                ));
            }
        }
        if plan.log_file_exists {
            if let Some(log) = &plan.layout.log_file {
                out.push_str(&format!("  - Delete daemon log file ({})\n", log.display()));
            }
        }
    } else if plan.state_dir_exists {
        out.push_str(&format!(
            "State directory will be kept at {} (pass --purge to delete it).\n",
            plan.state_dir.display()
        ));
    }
    for item in plan.preview_skipped() {
        out.push_str(&format!(
            "Will leave {} untouched ({}).\n",
            item.path, item.reason
        ));
    }
    out
}

async fn execute_uninstall(plan: UninstallPlan) -> Result<UninstallReport, ErrorObject> {
    // Keep an existing SDK directory locked while offline logout waits and
    // until purge has finished removing the identity.
    let sdk_lock = if plan.purge && plan.state_dir_status == VerifyStatus::Ours {
        std::fs::File::open(plan.state_dir.join(latchet_proto::naming::SDK_LOCK_FILE)).ok()
    } else {
        None
    };
    if let Some(file) = &sdk_lock {
        file.try_lock_shared().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => ErrorObject::new(
                ErrorCode::AlreadyRunning,
                format!("An SDK process is using {}.", plan.state_dir.display()),
            )
            .with_hint("Stop the SDK node before uninstalling with --purge."),
            std::fs::TryLockError::Error(error) => ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not lock the SDK state directory: {error}."),
            )
            .with_hint("Check the state directory permissions and try again."),
        })?;
    }
    let mut removed = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut daemon_stopped = false;
    let mut logged_out = false;

    let state_dir = plan.state_dir.clone();
    let expected_uid = plan.layout.expected_uid;
    let had_proxy_backup_before =
        sys_uninstall::verify_state_file(&state_dir, "system-proxy.json", expected_uid)
            == VerifyStatus::Ours;

    // Read now: a purge logs out first, which forgets it.
    let answerer = sys_uninstall::saved_answerer(&state_dir);

    // The session may run through this node and end when it stops.
    crate::sys::signal::ignore_hangup();

    // 1. Ask a running daemon to shut down cleanly (and log out when --purge).
    if plan.daemon_running {
        let params = if plan.purge {
            json!({ "logout": true, "all": true })
        } else {
            json!({})
        };
        let call = tokio::time::timeout(
            Duration::from_secs(25),
            protocol::call_once(&state_dir, Method::Down, params),
        )
        .await;
        match call {
            Ok(Ok(reply)) => {
                daemon_stopped = true;
                logged_out = plan.purge && protocol::logout_completed(&state_dir, &reply);
            }
            Ok(Err(err)) if plan.purge && err.code == ErrorCode::NotFound => {
                daemon_stopped = true;
                logged_out = true;
            }
            Ok(Err(err)) if err.code == ErrorCode::NotRunning => {}
            Ok(Err(err)) => {
                warnings.push(format!(
                    "Could not stop the running daemon cleanly ({}); continuing via service cleanup.",
                    err.message
                ));
            }
            Err(_) => {
                warnings.push(String::from(
                    "Timed out waiting for the daemon to stop cleanly; continuing via service cleanup.",
                ));
            }
        }
        // Wait briefly for the daemon process to complete its teardown after replying.
        for _ in 0..20 {
            if socket::probe(&state_dir) != DaemonProbe::Running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    // 2. Stop, disable, and remove the background service and autostart files.
    let layout_for_service = plan.layout.clone();
    let (service_removed, srv_removed, srv_skipped, srv_warnings) =
        tokio::task::spawn_blocking(move || {
            let mut r = Vec::new();
            let mut s = Vec::new();
            let mut w = Vec::new();
            let ok = sys_uninstall::remove_service(&layout_for_service, &mut r, &mut s, &mut w);
            (ok, r, s, w)
        })
        .await
        .map_err(|err| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("Service removal task failed: {err}."),
            )
            .with_hint(
                "Run latchet uninstall again, or follow the manual uninstall steps in the documentation.",
            )
        })?;
    removed.extend(srv_removed);
    for item in srv_skipped {
        push_skipped_unique(&mut skipped, item);
    }
    warnings.extend(srv_warnings);

    // 3. Stop any residual background daemon process still holding the state directory.
    if !matches!(plan.state_dir_status, VerifyStatus::Skipped(_)) {
        let dir_for_stop = state_dir.clone();
        let (stopped_residual, stop_warnings) = tokio::task::spawn_blocking(move || {
            let mut w = Vec::new();
            let stopped = sys_uninstall::stop_residual_daemons(&dir_for_stop, expected_uid, &mut w);
            (stopped, w)
        })
        .await
        .map_err(|err| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("Daemon stop task failed: {err}."),
            )
            .with_hint(
                "Run latchet uninstall again, or stop any remaining latchet process manually.",
            )
        })?;
        if stopped_residual {
            daemon_stopped = true;
        }
        warnings.extend(stop_warnings);
    }

    // 4. On --purge, if the daemon was not running or did not finish logout, try offline logout.
    if plan.purge && sys_uninstall::verify_state_dir(&state_dir, expected_uid) == VerifyStatus::Ours
    {
        if !logged_out {
            logged_out = offline_logout(&state_dir, expected_uid, &mut warnings).await;
        }
        for dir in latchet_tun::joined::further_dirs(&state_dir) {
            logged_out |= offline_logout(&dir, expected_uid, &mut warnings).await;
        }
    }

    // 5. Restore modified system proxy settings if a verified backup remains.
    let (system_proxy, restore_system_proxy_command) = match sys_uninstall::verify_state_file(
        &state_dir,
        "system-proxy.json",
        expected_uid,
    ) {
        VerifyStatus::Ours => {
            let dir_for_proxy = state_dir.clone();
            let proxy_outcome = tokio::task::spawn_blocking(move || {
                    system_proxy::restore_report(Some(&dir_for_proxy))
                })
                .await
                .map_err(|err| {
                    ErrorObject::new(
                        ErrorCode::Internal,
                        format!("System proxy restore task failed: {err}."),
                    )
                    .with_hint(
                        "Run latchet local-proxy --restore-system-proxy to restore the system proxy manually.",
                    )
                })?;
            match proxy_outcome {
                RestoreOutcome::Restored => (String::from("restored"), None),
                RestoreOutcome::NothingToRestore | RestoreOutcome::SkippedUserChanged => {
                    if had_proxy_backup_before
                        && !sys_uninstall::path_exists_no_follow(
                            &state_dir.join("system-proxy.json"),
                        )
                    {
                        (String::from("restored"), None)
                    } else {
                        (String::from("not_needed"), None)
                    }
                }
                RestoreOutcome::Failed {
                    reason,
                    manual_command,
                } => {
                    warnings.push(format!(
                            "Could not restore the system proxy setting automatically ({reason}); backup preserved. Run: {manual_command}"
                        ));
                    (String::from("failed"), Some(manual_command))
                }
            }
        }
        VerifyStatus::Absent => {
            // If a verified backup existed before step 1 and is now gone,
            // the daemon restored the system proxy cleanly during shutdown.
            if had_proxy_backup_before
                && !sys_uninstall::path_exists_no_follow(&state_dir.join("system-proxy.json"))
            {
                (String::from("restored"), None)
            } else {
                (String::from("not_needed"), None)
            }
        }
        VerifyStatus::Skipped(reason) => {
            let skipped_path = if matches!(
                sys_uninstall::verify_state_dir(&state_dir, expected_uid),
                VerifyStatus::Skipped(_)
            ) {
                state_dir.clone()
            } else {
                state_dir.join("system-proxy.json")
            };
            push_skipped_unique(
                &mut skipped,
                SkippedItem {
                    path: skipped_path.display().to_string(),
                    reason: reason.clone(),
                },
            );
            warnings.push(format!(
                "Skipped restoring system proxy from {}: {reason}.",
                skipped_path.display()
            ));
            (String::from("not_needed"), None)
        }
    };

    // 6. Tear down TUN DNS and routing leftovers for this state directory.
    let dir_for_tun = state_dir.clone();
    let (tun_cleaned, tun_skipped, tun_warnings) = tokio::task::spawn_blocking(move || {
        let mut s = Vec::new();
        let mut w = Vec::new();
        let cleaned = sys_uninstall::cleanup_tun_leftovers(
            &dir_for_tun,
            expected_uid,
            answerer,
            &mut s,
            &mut w,
        );
        (cleaned, s, w)
    })
    .await
    .map_err(|err| {
        ErrorObject::new(
            ErrorCode::Internal,
            format!("TUN cleanup task failed: {err}."),
        )
        .with_hint(
            "Run latchet uninstall again, or inspect /etc/hosts and system DNS settings manually.",
        )
    })?;
    for item in tun_skipped {
        push_skipped_unique(&mut skipped, item);
    }
    warnings.extend(tun_warnings);

    // 7. Remove the verified Latchet binary, unless it is still needed: the
    // warnings above ask to run uninstall again.
    let unfinished = socket::probe(&state_dir) == DaemonProbe::Running
        || sys_uninstall::daemon_remains(&state_dir, expected_uid)
        || [
            crate::tun::RULE_RECORD_FILE,
            "resolver-settings",
            crate::sys::resolver::OPENRESOLV_RECORD,
        ]
        .iter()
        .any(|name| {
            sys_uninstall::verify_state_file(&state_dir, name, expected_uid) == VerifyStatus::Ours
        });
    let mut bin_skipped = Vec::new();
    let (binary_removed, binary_deferred) = if unfinished
        && sys_uninstall::check_binary(&plan.layout) == VerifyStatus::Ours
    {
        bin_skipped.push(SkippedItem {
            path: plan.layout.binary.display().to_string(),
            reason: String::from(
                "kept to finish the cleanup. Fix the problem above, then run latchet uninstall again.",
            ),
        });
        (false, false)
    } else {
        sys_uninstall::remove_binary(&plan.layout, &mut removed, &mut bin_skipped, &mut warnings)
    };
    for item in bin_skipped {
        push_skipped_unique(&mut skipped, item);
    }

    // 8. Keep or purge the state directory and system configuration.
    let mut state_dir_removed = false;
    let mut config_dir_removed = false;
    let mut state_dir_kept = false;
    if plan.purge {
        let preserve_proxy_backup = system_proxy == "failed";
        let mut purge_skipped = Vec::new();
        state_dir_removed = sys_uninstall::purge_state_dir(
            &state_dir,
            plan.layout.expected_uid,
            preserve_proxy_backup,
            sdk_lock,
            &mut removed,
            &mut purge_skipped,
            &mut warnings,
        )?;
        config_dir_removed = sys_uninstall::purge_config_dir(
            &plan.layout,
            &mut removed,
            &mut purge_skipped,
            &mut warnings,
        );
        for item in purge_skipped {
            push_skipped_unique(&mut skipped, item);
        }
        sys_uninstall::try_remove_empty_state_parent(&plan.layout, &mut removed);
        if !binary_deferred {
            sys_uninstall::try_remove_empty_install_dir(&plan.layout, &mut removed);
        }
    } else {
        state_dir_kept = sys_uninstall::path_exists_no_follow(&state_dir);
    }

    Ok(UninstallReport {
        scope: plan.layout.scope,
        purge: plan.purge,
        uninstalled: true,
        nothing_to_do: false,
        daemon_stopped,
        logged_out,
        service_removed,
        system_proxy,
        restore_system_proxy_command,
        tun_cleaned,
        binary_removed,
        binary_deferred,
        state_dir: state_dir.display().to_string(),
        state_dir_kept,
        state_dir_removed,
        config_dir_removed,
        removed,
        skipped,
        warnings,
    })
}

fn emit_report(report: &UninstallReport, json_mode: bool) {
    let text = if json_mode {
        match serde_json::to_string_pretty(report) {
            Ok(text) => text + "\n",
            Err(_) => return,
        }
    } else {
        render_report_text(report)
    };
    // The terminal may be gone by now, which must not end in a panic.
    let _ = std::io::stdout().write_all(text.as_bytes());
}

fn render_report_text(report: &UninstallReport) -> String {
    let mut out = String::new();
    if report.nothing_to_do {
        out.push_str(&format!(
            "No {} Latchet installation was found.\n",
            report.scope.label()
        ));
        if report.state_dir_kept {
            out.push_str(&format!(
                "State directory is still kept at {} (pass --purge to remove it).\n",
                report.state_dir
            ));
        }
        return out;
    }

    out.push_str(&format!(
        "Uninstalled the {} Latchet installation.\n",
        report.scope.label()
    ));
    if report.daemon_stopped {
        if report.logged_out {
            out.push_str("Stopped the node and logged out of the network.\n");
        } else {
            out.push_str("Stopped the running node.\n");
        }
    } else if report.logged_out {
        out.push_str("Logged out of the network.\n");
    }
    if report.service_removed {
        out.push_str("Removed the background service.\n");
    }
    if report.system_proxy == "restored" {
        out.push_str("Restored the previous system proxy setting.\n");
    }
    if report.tun_cleaned {
        out.push_str("Cleaned up TUN DNS and routing settings.\n");
    }
    if report.binary_removed {
        if report.binary_deferred {
            out.push_str("Scheduled the latchet binary for removal as this command exits.\n");
        } else {
            out.push_str("Removed the latchet binary.\n");
        }
    }
    if report.state_dir_removed {
        out.push_str(&format!("Deleted state directory {}.\n", report.state_dir));
    } else if report.state_dir_kept {
        out.push_str(&format!(
            "State directory kept at {} (node identity preserved; pass --purge to delete it).\n",
            report.state_dir
        ));
    }
    if report.config_dir_removed {
        out.push_str("Deleted system configuration files.\n");
    }
    for item in &report.skipped {
        out.push_str(&format!(
            "Left {} untouched ({}).\n",
            item.path, item.reason
        ));
    }
    for warning in &report.warnings {
        out.push_str(&format!("Warning: {warning}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "latchet-uninstall-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::canonicalize(&dir).unwrap_or(dir)
    }

    fn fake_layout(scope: InstallScope, root: &Path) -> InstallLayout {
        InstallLayout {
            scope,
            base_root: Some(root.to_path_buf()),
            install_dir: None,
            binary: root.join("bin/latchet"),
            service_file: Some(root.join("service/latchet.service")),
            service_dropin_dir: None,
            service_wants_link: None,
            default_state_dir: root.join("state"),
            config_dir: None,
            log_file: None,
            companion_files: Vec::new(),
            scheduled_task: None,
            service_kind: Some("service"),
            expected_uid: sys_uninstall::current_uid(),
        }
    }

    #[test]
    fn confirmation_parser_accepts_only_y_or_yes() {
        assert!(parse_confirmation("y\n"));
        assert!(parse_confirmation("Y"));
        assert!(parse_confirmation("  yes \r\n"));
        assert!(parse_confirmation("YES"));
        assert!(!parse_confirmation(""));
        assert!(!parse_confirmation("n"));
        assert!(!parse_confirmation("no"));
        assert!(!parse_confirmation("ye"));
    }

    #[test]
    fn json_without_yes_requires_confirmation() {
        let root = temp_dir("json-confirm");
        let layout = fake_layout(InstallScope::User, &root);
        let plan = build_plan(layout, root.join("state"), false);
        let err = confirm_or_abort(&plan, false, true).expect_err("must require --yes");
        assert_eq!(err.code, ErrorCode::ConfirmationRequired);
        assert!(err.hint.contains("--yes"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_state_dir_rejects_traversal_and_non_latchet_purge_target() {
        let err = validate_state_dir(Path::new("/tmp/a/../b"), false).expect_err("traversal");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let err = validate_state_dir(Path::new("."), false).expect_err("dot");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let err = validate_state_dir(Path::new(""), false).expect_err("empty");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        // Non-standard directory with unrelated user files must be rejected for --purge.
        let root = temp_dir("foreign-state");
        let unrelated = root.join("my-project");
        std::fs::create_dir_all(&unrelated).expect("mkdir");
        std::fs::write(unrelated.join("README.md"), "hello").expect("write");
        let err = validate_state_dir(&unrelated, true).expect_err("foreign dir");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err
            .message
            .contains("does not look like a Latchet state directory"));

        // Adding a Latchet marker makes --purge accept it (and purge still skips README.md).
        std::fs::write(unrelated.join("state.json"), "{}").expect("state");
        let ok = validate_state_dir(&unrelated, true).expect("valid state dir");
        assert_eq!(ok, unrelated);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scope_auto_detection_prefers_installed_scope_or_matching_state_dir() {
        let root = temp_dir("scope-detect");
        let sys_root = root.join("sys");
        let usr_root = root.join("usr");
        std::fs::create_dir_all(sys_root.join("state")).expect("sys state");
        std::fs::create_dir_all(usr_root.join("state")).expect("usr state");
        let sys = fake_layout(InstallScope::System, &sys_root);
        let usr = fake_layout(InstallScope::User, &usr_root);

        // Explicit --state-dir matching system wins.
        assert_eq!(
            choose_scope(
                Some(&sys.default_state_dir),
                None,
                Some(&sys),
                Some(&usr),
                false,
                || false,
            ),
            InstallScope::System
        );

        // Only user has saved state -> detects User even if elevated.
        std::fs::write(usr.default_state_dir.join("state.json"), "{}").expect("usr state");
        assert_eq!(
            choose_scope(None, None, Some(&sys), Some(&usr), false, || true),
            InstallScope::User
        );

        // Both have saved state -> elevated picks System, unprivileged picks User.
        std::fs::write(sys.default_state_dir.join("state.json"), "{}").expect("sys state");
        assert_eq!(
            choose_scope(None, None, Some(&sys), Some(&usr), false, || true),
            InstallScope::System
        );
        assert_eq!(
            choose_scope(None, None, Some(&sys), Some(&usr), false, || false),
            InstallScope::User
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn report_text_mentions_kept_state_dir_in_one_sentence() {
        let report = UninstallReport {
            scope: InstallScope::User,
            purge: false,
            uninstalled: true,
            nothing_to_do: false,
            daemon_stopped: true,
            logged_out: false,
            service_removed: true,
            system_proxy: String::from("restored"),
            restore_system_proxy_command: None,
            tun_cleaned: false,
            binary_removed: true,
            binary_deferred: false,
            state_dir: String::from("/home/alice/.latchet"),
            state_dir_kept: true,
            state_dir_removed: false,
            config_dir_removed: false,
            removed: vec![String::from("/home/alice/.local/bin/latchet")],
            skipped: Vec::new(),
            warnings: Vec::new(),
        };
        let text = render_report_text(&report);
        assert!(text.contains("State directory kept at /home/alice/.latchet"));
        assert!(text.contains("--purge"));
        assert!(text.contains("Restored the previous system proxy setting."));

        let encoded = serde_json::to_value(&report).expect("json");
        assert_eq!(encoded["scope"], "user");
        assert_eq!(encoded["state_dir_kept"], true);
        assert_eq!(encoded["system_proxy"], "restored");
        assert!(encoded.get("restore_system_proxy_command").is_none());
    }

    #[test]
    fn scope_auto_detection_ignores_skipped_foreign_binary_and_service() {
        let root = temp_dir("scope-foreign");
        let sys_root = root.join("sys");
        let usr_root = root.join("usr");
        std::fs::create_dir_all(sys_root.join("bin")).expect("sys bin");
        std::fs::create_dir_all(sys_root.join("service")).expect("sys service");
        std::fs::create_dir_all(usr_root.join("state")).expect("usr state");
        let sys = fake_layout(InstallScope::System, &sys_root);
        let usr = fake_layout(InstallScope::User, &usr_root);

        // Place non-Latchet files at system binary and service locations.
        std::fs::write(&sys.binary, "#!/bin/sh\necho foreign\n").expect("foreign bin");
        std::fs::write(
            sys.service_file.as_ref().expect("srv"),
            "[Unit]\nDescription=Foreign\n[Service]\nExecStart=/bin/true\n",
        )
        .expect("foreign srv");

        assert!(matches!(
            sys_uninstall::check_binary(&sys),
            VerifyStatus::Skipped(_)
        ));
        assert!(matches!(
            sys_uninstall::check_service(&sys),
            VerifyStatus::Skipped(_)
        ));
        assert!(
            !scope_has_artifacts(&sys, false),
            "Skipped foreign artifacts must not count as an installed scope"
        );
        assert_eq!(
            choose_scope(None, None, Some(&sys), Some(&usr), false, || false),
            InstallScope::User
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_preview_lists_log_file_independently_of_config_dir() {
        let root = temp_dir("plan-log");
        let mut layout = fake_layout(InstallScope::System, &root);
        let missing_cfg = root.join("etc-latchet-missing");
        let log_file = root.join("latchet.log");
        std::fs::write(&log_file, "log\n").expect("write log");
        layout.config_dir = Some(missing_cfg.clone());
        layout.log_file = Some(log_file.clone());

        let plan = build_plan(layout, root.join("state-missing"), true);
        assert!(!plan.nothing_to_do());
        let preview = render_plan_text(&plan);
        assert!(
            preview.contains(&log_file.display().to_string()),
            "preview should list existing log file: {preview}"
        );
        assert!(
            !preview.contains(&missing_cfg.display().to_string()),
            "preview should not list missing config dir: {preview}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn purge_refuses_an_sdk_started_after_the_preview() {
        let root = temp_dir("sdk-preview");
        let dir = root.join("state");
        std::fs::create_dir(&dir).unwrap();
        let key = dir.join("node.key");
        std::fs::write(&key, "saved").unwrap();
        let plan = build_plan(fake_layout(InstallScope::User, &root), dir.clone(), true);
        let lock = latchet_core::state::acquire_sdk_lock(&StateLocation::directory(dir)).unwrap();
        let result = execute_uninstall(plan).await;
        assert!(key.exists(), "purge deleted the active SDK key");
        assert_eq!(result.unwrap_err().code, ErrorCode::AlreadyRunning);
        drop(lock);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The record stays because the system cannot be asked about the rule, so
    /// the program that removes it stays too.
    #[tokio::test]
    async fn the_binary_is_kept_while_cleanup_is_unfinished() {
        if crate::sys::tun::ROUTE_TOOL != crate::tun::RouteTool::Ip {
            return;
        }
        let root = temp_dir("unfinished");
        let layout = fake_layout(InstallScope::User, &root);
        std::fs::create_dir_all(root.join("bin")).expect("bin");
        std::fs::copy(std::env::current_exe().expect("exe"), &layout.binary).expect("copy");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).expect("state");
        std::fs::write(
            state_dir.join(crate::tun::RULE_RECORD_FILE),
            "not-a-network\n",
        )
        .expect("record");

        let binary = layout.binary.clone();
        let report = execute_uninstall(build_plan(layout, state_dir, false))
            .await
            .expect("execute");
        assert!(!report.binary_removed);
        assert!(
            binary.exists(),
            "the program was removed: {:?}",
            report.warnings
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn execute_uninstall_skips_foreign_owned_state_dir_and_proxy_backup() {
        let Some(uid) = sys_uninstall::current_uid() else {
            // Ownership check is Unix-only; Windows uses ACLs + reparse-point checks.
            return;
        };
        let root = temp_dir("foreign-owner");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).expect("mkdir state");

        let victim = root.join("victim-file");
        std::fs::write(&victim, "original-secret").expect("write victim");
        let kde_backup = serde_json::json!({
            "version": 1,
            "pac_url": "http://127.0.0.1:41580/latchet/proxy.pac",
            "saved": {
                "kind": "kde",
                "path": victim,
                "existed": false,
                "proxy_type": null,
                "proxy_config_script": null
            }
        });
        std::fs::write(
            state_dir.join("system-proxy.json"),
            serde_json::to_string(&kde_backup).expect("json"),
        )
        .expect("write proxy backup");

        let mut layout = fake_layout(InstallScope::System, &root);
        // Simulate a mismatched owner (e.g. root running against a user-owned state dir).
        layout.expected_uid = Some(uid.wrapping_add(1));

        let plan = build_plan(layout, state_dir.clone(), true);
        let report = execute_uninstall(plan).await.expect("execute");
        assert_eq!(report.system_proxy, "not_needed");
        assert!(!report.state_dir_removed);
        assert_eq!(
            std::fs::read_to_string(&victim).expect("victim intact"),
            "original-secret"
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.path == state_dir.display().to_string()),
            "foreign-owned state dir must appear in skipped: {:?}",
            report.skipped
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
