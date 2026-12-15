//! Opening a link in the user's web browser.

use std::path::Path;
use std::process::{Command, Stdio};

/// The person who ran `sudo`, whose browser and desktop session are the ones
/// that matter when this process runs as root.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RealUser {
    uid: u32,
    name: String,
}

/// The display-related settings of the user's session on Linux.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Session {
    display: Option<String>,
    wayland: Option<String>,
    runtime_dir: Option<String>,
    bus: Option<String>,
}

/// A program and its arguments, built without a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Spec {
    program: String,
    args: Vec<String>,
}

const SUDO: &str = "/usr/bin/sudo";

/// True when this session can show a browser to the person at the keyboard.
///
/// A Linux session needs a display; a remote login over SSH never opens one,
/// because the browser would appear on the other machine. Under `sudo` the
/// display of the user who ran it counts, not the stripped root environment.
pub fn available() -> bool {
    let var = |name: &str| std::env::var(name).ok();
    let over_ssh = var("SSH_CONNECTION").is_some() || var("SSH_TTY").is_some();
    let (display, wayland) = match real_user() {
        Some(user) => {
            let session = linux_session(&user, var, |path| Path::new(path).exists());
            (session.display, session.wayland)
        }
        None => (var("DISPLAY"), var("WAYLAND_DISPLAY")),
    };
    available_with(
        std::env::consts::OS,
        display.as_deref(),
        wayland.as_deref(),
        over_ssh,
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

/// The user behind `sudo`, when this process is root and that user can be
/// established for certain. Anything doubtful gives `None`, which keeps the
/// opener running as the current user.
fn real_user() -> Option<RealUser> {
    let uid = std::env::var("SUDO_UID").ok()?;
    let name = std::env::var("SUDO_USER").ok()?;
    // Only a root process needs to hand the link to someone else.
    if id_of(&[])? != 0 {
        return None;
    }
    real_user_from(&uid, &name, |name| id_of(&[name]))
}

/// Runs `id -u [name]`; the full path keeps `PATH` out of a root process.
fn id_of(extra: &[&str]) -> Option<u32> {
    let output = Command::new("/usr/bin/id")
        .arg("-u")
        .args(extra)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()?.trim().parse().ok()
}

/// Accepts the `sudo` variables only when the name is a plain account name,
/// the uid is not root's, and the system agrees the name owns that uid.
fn real_user_from(uid: &str, name: &str, lookup: impl Fn(&str) -> Option<u32>) -> Option<RealUser> {
    let uid: u32 = uid.parse().ok().filter(|uid| *uid != 0)?;
    let plain = !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'));
    if !plain || lookup(name)? != uid {
        return None;
    }
    Some(RealUser {
        uid,
        name: name.to_owned(),
    })
}

/// The settings for a browser on the user's own desktop. `DISPLAY` and
/// `WAYLAND_DISPLAY` come from the environment when `sudo` kept them, else from
/// the sockets in the user's runtime directory; that directory and its bus are
/// only named when they exist.
fn linux_session(
    user: &RealUser,
    var: impl Fn(&str) -> Option<String>,
    exists: impl Fn(&str) -> bool,
) -> Session {
    let runtime = format!("/run/user/{}", user.uid);
    let have_runtime = exists(&runtime);
    let non_empty = |name: &str| var(name).filter(|text| !text.is_empty());
    let mut session = Session {
        display: non_empty("DISPLAY"),
        wayland: non_empty("WAYLAND_DISPLAY"),
        ..Session::default()
    };
    if have_runtime {
        if session.wayland.is_none() && exists(&format!("{runtime}/wayland-0")) {
            session.wayland = Some("wayland-0".to_owned());
        }
        let bus = format!("{runtime}/bus");
        session.bus = non_empty("DBUS_SESSION_BUS_ADDRESS")
            .or_else(|| exists(&bus).then(|| format!("unix:path={bus}")));
        session.runtime_dir = Some(runtime);
    }
    if session.display.is_none() && exists("/tmp/.X11-unix/X0") {
        session.display = Some(":0".to_owned());
    }
    session
}

/// The command that opens `url` on a Unix desktop. With a real user the link
/// goes to that user's session: on macOS `launchctl asuser` enters their GUI
/// session, since root's own LaunchServices default browser is Safari; on Linux
/// the opener runs as them with their session variables. The link is always one
/// argument, never read by a shell.
fn unix_spec(os: &str, url: &str, user: Option<&RealUser>, session: &Session) -> Spec {
    let spec = |program: &str, args: Vec<String>| Spec {
        program: program.to_owned(),
        args,
    };
    let strings = |items: &[&str]| {
        items
            .iter()
            .map(|item| (*item).to_owned())
            .collect::<Vec<_>>()
    };
    match (os, user) {
        ("macos", None) => spec("open", strings(&[url])),
        ("macos", Some(user)) => {
            let mut args = strings(&["asuser"]);
            args.push(user.uid.to_string());
            args.extend(strings(&[SUDO, "-n", "-u"]));
            args.push(user.name.clone());
            args.extend(strings(&["/usr/bin/open", url]));
            spec("/bin/launchctl", args)
        }
        (_, None) => spec("xdg-open", strings(&[url])),
        (_, Some(user)) => {
            let mut args = strings(&["-n", "-u"]);
            args.push(user.name.clone());
            args.push("/usr/bin/env".to_owned());
            for (key, value) in [
                ("DISPLAY", &session.display),
                ("WAYLAND_DISPLAY", &session.wayland),
                ("XDG_RUNTIME_DIR", &session.runtime_dir),
                ("DBUS_SESSION_BUS_ADDRESS", &session.bus),
            ] {
                if let Some(value) = value {
                    args.push(format!("{key}={value}"));
                }
            }
            args.extend(strings(&["xdg-open", url]));
            spec(SUDO, args)
        }
    }
}

/// Starts the platform's opener for `url` and returns whether it started.
///
/// The link is one argument, never passed through a shell: on Windows
/// `rundll32` takes it directly, where `start` would read `&` as a command.
pub fn open(url: &str) -> bool {
    let os = std::env::consts::OS;
    let mut command = if os == "windows" {
        let mut command = crate::sys::tool::command("rundll32");
        command.args(["url.dll,FileProtocolHandler", url]);
        command
    } else {
        let user = real_user();
        let session = user
            .as_ref()
            .map(|user| {
                linux_session(
                    user,
                    |name| std::env::var(name).ok(),
                    |path| Path::new(path).exists(),
                )
            })
            .unwrap_or_default();
        let spec = unix_spec(os, url, user.as_ref(), &session);
        let mut command = Command::new(spec.program);
        command.args(spec.args);
        command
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
    use super::{available_with, linux_session, real_user_from, unix_spec, RealUser, Session};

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

    fn alice() -> RealUser {
        RealUser {
            uid: 501,
            name: "alice".to_owned(),
        }
    }

    fn lookup(name: &str) -> Option<u32> {
        (name == "alice").then_some(501)
    }

    #[test]
    fn root_under_sudo_on_macos_opens_in_the_users_gui_session() {
        let url = "https://x.test/a?b=1&c=2";
        let spec = unix_spec("macos", url, Some(&alice()), &Session::default());
        assert_eq!(spec.program, "/bin/launchctl");
        assert_eq!(
            spec.args,
            [
                "asuser",
                "501",
                "/usr/bin/sudo",
                "-n",
                "-u",
                "alice",
                "/usr/bin/open",
                url
            ]
        );
    }

    #[test]
    fn root_under_sudo_on_linux_carries_the_users_session() {
        let session = Session {
            display: Some(":1".to_owned()),
            wayland: None,
            runtime_dir: Some("/run/user/501".to_owned()),
            bus: Some("unix:path=/run/user/501/bus".to_owned()),
        };
        let spec = unix_spec("linux", "https://x.test/?a=1&b=2", Some(&alice()), &session);
        assert_eq!(spec.program, "/usr/bin/sudo");
        assert_eq!(
            spec.args,
            [
                "-n",
                "-u",
                "alice",
                "/usr/bin/env",
                "DISPLAY=:1",
                "XDG_RUNTIME_DIR=/run/user/501",
                "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/501/bus",
                "xdg-open",
                "https://x.test/?a=1&b=2"
            ]
        );
    }

    #[test]
    fn without_a_real_user_the_opener_is_unchanged() {
        let none = Session::default();
        let mac = unix_spec("macos", "https://x.test", None, &none);
        assert_eq!(
            (mac.program.as_str(), mac.args),
            ("open", vec!["https://x.test".to_owned()])
        );
        let linux = unix_spec("linux", "https://x.test", None, &none);
        assert_eq!(
            (linux.program.as_str(), linux.args),
            ("xdg-open", vec!["https://x.test".to_owned()])
        );
    }

    #[test]
    fn the_sudo_user_must_be_real_and_not_root() {
        assert_eq!(real_user_from("501", "alice", lookup), Some(alice()));
        assert_eq!(real_user_from("0", "root", |_| Some(0)), None);
        assert_eq!(real_user_from("0", "alice", lookup), None);
        assert_eq!(real_user_from("501", "ghost", lookup), None);
        assert_eq!(real_user_from("502", "alice", lookup), None);
        assert_eq!(real_user_from("abc", "alice", lookup), None);
        assert_eq!(real_user_from("501", "", lookup), None);
        assert_eq!(real_user_from("501", "-n", |_| Some(501)), None);
        assert_eq!(real_user_from("501", "a b", |_| Some(501)), None);
    }

    #[test]
    fn the_linux_session_names_only_what_exists() {
        let env = |name: &str| (name == "DISPLAY").then(|| ":2".to_owned());
        let none = linux_session(&alice(), env, |_| false);
        assert_eq!(none.display.as_deref(), Some(":2"));
        assert_eq!((none.runtime_dir, none.bus), (None, None));

        let present = |path: &str| path == "/run/user/501" || path == "/run/user/501/bus";
        let some = linux_session(&alice(), |_| None, present);
        assert_eq!(some.runtime_dir.as_deref(), Some("/run/user/501"));
        assert_eq!(some.bus.as_deref(), Some("unix:path=/run/user/501/bus"));
        assert_eq!(some.display, None);
    }
}
