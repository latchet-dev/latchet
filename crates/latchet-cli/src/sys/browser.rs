//! Opening a link in the user's web browser.

use std::process::{Command, Stdio};

/// True when this session can show a browser to the person at the keyboard.
///
/// A Linux session needs a display; a remote login over SSH never opens one,
/// because the browser would appear on the other machine.
pub fn available() -> bool {
    let var = |name: &str| std::env::var(name).ok();
    available_with(
        std::env::consts::OS,
        var("DISPLAY").as_deref(),
        var("WAYLAND_DISPLAY").as_deref(),
        var("SSH_CONNECTION").is_some() || var("SSH_TTY").is_some(),
    )
}

fn available_with(os: &str, display: Option<&str>, wayland: Option<&str>, over_ssh: bool) -> bool {
    if over_ssh {
        return false;
    }
    let set = |value: Option<&str>| value.is_some_and(|text| !text.is_empty());
    match os {
        "linux" => set(display) || set(wayland),
        "macos" | "windows" => true,
        _ => false,
    }
}

/// Starts the platform's opener for `url` and returns whether it started.
///
/// The link is one argument, never passed through a shell: on Windows
/// `rundll32` takes it directly, where `start` would read `&` as a command.
pub fn open(url: &str) -> bool {
    let mut command = match std::env::consts::OS {
        "macos" => {
            let mut command = Command::new("open");
            command.arg(url);
            command
        }
        "windows" => {
            let mut command = crate::sys::tool::command("rundll32");
            command.args(["url.dll,FileProtocolHandler", url]);
            command
        }
        _ => {
            let mut command = Command::new("xdg-open");
            command.arg(url);
            command
        }
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match command.spawn() {
        Ok(mut child) => {
            // Reap the opener without making the login wait for it.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            true
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::available_with;

    #[test]
    fn linux_needs_a_display() {
        assert!(!available_with("linux", None, None, false));
        assert!(!available_with("linux", Some(""), Some(""), false));
        assert!(available_with("linux", Some(":0"), None, false));
        assert!(available_with("linux", None, Some("wayland-0"), false));
    }

    #[test]
    fn macos_and_windows_have_a_browser_unless_remote() {
        assert!(available_with("macos", None, None, false));
        assert!(available_with("windows", None, None, false));
        assert!(!available_with("macos", None, None, true));
        assert!(!available_with("linux", Some(":0"), None, true));
        assert!(!available_with("freebsd", Some(":0"), None, false));
    }
}
