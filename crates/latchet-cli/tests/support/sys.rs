//! Platform-specific fixtures for the CLI tests.
use std::path::{Path, PathBuf};

pub fn set_home(cmd: &mut std::process::Command, home: &Path) {
    #[cfg(unix)]
    cmd.env("HOME", home);
    #[cfg(windows)]
    cmd.env("LOCALAPPDATA", home);
}

pub fn user_install_paths(home: &Path) -> (PathBuf, Option<PathBuf>, PathBuf) {
    #[cfg(target_os = "macos")]
    {
        (
            home.join(".local/bin/latchet"),
            Some(home.join("Library/LaunchAgents/com.latchet.agent.plist")),
            home.join(".latchet"),
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        (
            home.join(".local/bin/latchet"),
            Some(home.join(".config/systemd/user/latchet.service")),
            home.join(".latchet"),
        )
    }
    #[cfg(windows)]
    {
        (
            home.join("Latchet").join("latchet.exe"),
            None,
            home.join("Latchet").join("state"),
        )
    }
}

pub fn write_latchet_user_service(service_path: &Path, binary: &Path, state_dir: &Path) {
    if let Some(parent) = service_path.parent() {
        std::fs::create_dir_all(parent).expect("create service parent");
    }
    #[cfg(target_os = "macos")]
    {
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <plist version=\"1.0\"><dict>\n\
             <key>Label</key><string>com.latchet.agent</string>\n\
             <key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string>\n\
             <string>exec \"{}\" up --state-dir \"{}\" --json</string></array>\n\
             </dict></plist>\n",
            binary.display(),
            state_dir.display()
        );
        std::fs::write(service_path, plist).expect("write plist");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let unit = format!(
            "[Unit]\nDescription=Latchet node\n\n[Service]\nType=simple\n\
             ExecStart=\"{}\" up --state-dir \"{}\" --json\n\n\
             [Install]\nWantedBy=default.target\n",
            binary.display(),
            state_dir.display()
        );
        std::fs::write(service_path, unit).expect("write unit");
    }
    #[cfg(windows)]
    let _ = (service_path, binary, state_dir);
}

pub fn short_temp_root() -> PathBuf {
    #[cfg(target_os = "macos")]
    let base = std::path::PathBuf::from("/tmp");
    #[cfg(not(target_os = "macos"))]
    let base = std::env::temp_dir();
    base
}
pub fn state_dirs(_fake_home: &Path, _xdg_state: &Path) -> (PathBuf, PathBuf) {
    #[cfg(target_os = "macos")]
    let dirs = (
        _fake_home.join(".latchet"),
        _fake_home.join("Library/Application Support/latchet"),
    );
    #[cfg(all(unix, not(target_os = "macos")))]
    let dirs = (_fake_home.join(".latchet"), _xdg_state.join("latchet"));
    #[cfg(windows)]
    let dirs = (
        _xdg_state.join("Latchet").join("state"),
        _xdg_state.join("latchet"),
    );
    dirs
}
