//! What this machine already does about proxies.
//!
//! `latchet local-proxy` and `latchet doctor` need to know three things:
//! whether the operating system's proxy setting is in use and where it points,
//! whether the default route leaves through another program's tunnel, and which
//! proxy applications have a configuration on this machine. Everything here
//! only reads; changing the system automatic proxy setting in user mode lives
//! in `system_proxy`. The readers run the system's own tools (`scutil`,
//! `gsettings`, `reg`, `ip`, `route`) or read KDE's `kioslaverc` and parse
//! their text; a tool or file that is not there means "not detected", never an
//! error.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The operating system's proxy setting.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemProxy {
    /// True when some proxy setting is switched on.
    pub set: bool,
    /// Where the setting was read: `macos`, `gnome`, `kde`, `windows` or `environment`.
    pub source: String,
    /// What is set, one entry per protocol, for example `http 127.0.0.1:7890`.
    /// URLs carry no user name or password.
    pub settings: Vec<String>,
}

/// The interface a public address is reached through.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DefaultRoute {
    /// Interface name.
    pub interface: String,
    /// True when the name is a tunnel device that is not Latchet's own.
    pub other_tun: bool,
}

/// A proxy application with a configuration on this machine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyApp {
    /// Application name.
    pub app: String,
    /// Its configuration file or directory.
    pub config: String,
}

/// Reads the operating system's proxy setting.
pub fn system_proxy() -> SystemProxy {
    let from_system = platform_system_proxy();
    if from_system.set {
        return from_system;
    }
    let env = environment_proxy(&|name| std::env::var(name).ok());
    if env.set {
        return env;
    }
    from_system
}

/// Reads the interface a public address leaves through.
///
/// `own_tun` is the device of Latchet's own TUN mode, which is never reported as
/// another program's tunnel.
pub fn default_route(own_tun: Option<&str>) -> Option<DefaultRoute> {
    let interface = platform_route_interface()?;
    let other_tun = Some(interface.as_str()) != own_tun && looks_like_tunnel(&interface);
    Some(DefaultRoute {
        interface,
        other_tun,
    })
}

/// Lists the proxy applications whose configuration is on this machine.
pub fn proxy_apps() -> Vec<ProxyApp> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok();
    let appdata = std::env::var("APPDATA").ok();
    let mut found = Vec::new();
    for (app, candidates) in app_candidates() {
        for candidate in *candidates {
            let path = if let Some(rest) = candidate.strip_prefix("~/") {
                home.as_ref().map(|home| PathBuf::from(home).join(rest))
            } else if let Some(rest) = candidate.strip_prefix("%APPDATA%/") {
                appdata.as_ref().map(|dir| PathBuf::from(dir).join(rest))
            } else {
                Some(PathBuf::from(candidate))
            };
            if let Some(path) = path.filter(|path| path.exists()) {
                found.push(ProxyApp {
                    app: (*app).to_owned(),
                    config: path.display().to_string(),
                });
                break;
            }
        }
    }
    found
}

/// The configuration places of the applications Latchet can tell apart.
///
/// Only a path that exists is reported; nothing is read from it.
fn app_candidates() -> &'static [(&'static str, &'static [&'static str])] {
    #[cfg(target_os = "macos")]
    {
        &[
            ("mihomo", &["~/.config/mihomo/config.yaml"]),
            ("clash", &["~/.config/clash/config.yaml"]),
            ("clash-meta", &["~/.config/clash.meta/config.yaml"]),
            (
                "clash-verge",
                &["~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"],
            ),
            ("sing-box", &["~/.config/sing-box/config.json"]),
            (
                "surge",
                &[
                    "~/Library/Application Support/com.nssurge.surge-mac",
                    "~/Library/Mobile Documents/iCloud~com~nssurge~inc/Documents",
                ],
            ),
        ]
    }
    #[cfg(target_os = "windows")]
    {
        &[
            ("mihomo", &["~/.config/mihomo/config.yaml"]),
            ("clash", &["~/.config/clash/config.yaml"]),
            (
                "clash-verge",
                &["%APPDATA%/io.github.clash-verge-rev.clash-verge-rev"],
            ),
            ("sing-box", &["~/.config/sing-box/config.json"]),
        ]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        &[
            (
                "mihomo",
                &["~/.config/mihomo/config.yaml", "/etc/mihomo/config.yaml"],
            ),
            ("clash", &["~/.config/clash/config.yaml"]),
            ("clash-meta", &["~/.config/clash.meta/config.yaml"]),
            (
                "clash-verge",
                &["~/.local/share/io.github.clash-verge-rev.clash-verge-rev"],
            ),
            (
                "sing-box",
                &[
                    "~/.config/sing-box/config.json",
                    "/etc/sing-box/config.json",
                ],
            ),
        ]
    }
}

/// True for the names tunnel devices commonly have.
pub fn looks_like_tunnel(interface: &str) -> bool {
    let lower = interface.to_ascii_lowercase();
    [
        "utun",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "ppp",
        "ipsec",
        "zt",
        "nebula",
        "meta",
        "mihomo",
        "clash",
        "sing-box",
        "singbox",
        "wintun",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

/// Removes a user name and password from a proxy URL or address.
pub fn without_credentials(text: &str) -> String {
    match text.split_once("://") {
        Some((scheme, rest)) => {
            let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let (authority, tail) = rest.split_at(authority_end);
            let authority = authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host);
            format!("{scheme}://{authority}{tail}")
        }
        None => text
            .rsplit_once('@')
            .map_or(text, |(_, host)| host)
            .to_owned(),
    }
}

/// [`without_credentials`] for the address of a proxy, which has no query to
/// keep: its password may hold `/`, `?` or `#`.
fn proxy_without_credentials(text: &str) -> String {
    let (scheme, rest) = match text.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, text),
    };
    let host = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    match scheme {
        Some(scheme) => format!("{scheme}://{host}"),
        None => host.to_owned(),
    }
}

// The readers below are parsers of text, kept apart from the commands that
// produce it so the tests can feed them a captured output on any platform.

/// Parses `scutil --proxy`.
pub fn parse_scutil(text: &str) -> SystemProxy {
    let mut values = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(" : ") {
            values.insert(key.trim().to_owned(), value.trim().to_owned());
        }
    }
    let on = |key: &str| values.get(key).is_some_and(|value| value == "1");
    let mut settings = Vec::new();
    for (label, enable, host, port) in [
        ("http", "HTTPEnable", "HTTPProxy", "HTTPPort"),
        ("https", "HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        ("socks", "SOCKSEnable", "SOCKSProxy", "SOCKSPort"),
    ] {
        if on(enable) {
            let host = values.get(host).cloned().unwrap_or_default();
            let port = values.get(port).cloned().unwrap_or_default();
            settings.push(format!("{label} {host}:{port}"));
        }
    }
    if on("ProxyAutoConfigEnable") {
        let url = values
            .get("ProxyAutoConfigURLString")
            .map(|url| without_credentials(url))
            .unwrap_or_default();
        settings.push(format!("pac {url}"));
    }
    if on("ProxyAutoDiscoveryEnable") {
        settings.push(String::from("wpad"));
    }
    SystemProxy {
        set: !settings.is_empty(),
        source: String::from("macos"),
        settings,
    }
}

/// Parses the proxy variables of the environment.
pub fn environment_proxy(get: &dyn Fn(&str) -> Option<String>) -> SystemProxy {
    let mut settings = Vec::new();
    for name in ["http_proxy", "https_proxy", "all_proxy"] {
        let value = get(name)
            .or_else(|| get(&name.to_ascii_uppercase()))
            .filter(|value| !value.trim().is_empty());
        if let Some(value) = value {
            settings.push(format!(
                "{name} {}",
                proxy_without_credentials(value.trim())
            ));
        }
    }
    SystemProxy {
        set: !settings.is_empty(),
        source: String::from("environment"),
        settings,
    }
}

/// Parses the output of `reg query` on the Internet Settings key.
pub fn parse_reg(text: &str) -> SystemProxy {
    let mut enabled = false;
    let mut settings = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(name), Some(kind)) = (parts.next(), parts.next()) else {
            continue;
        };
        let value = line
            .split_once(kind)
            .map(|(_, rest)| rest.trim())
            .unwrap_or_default();
        if name.eq_ignore_ascii_case("ProxyEnable") && kind.eq_ignore_ascii_case("REG_DWORD") {
            enabled = is_reg_dword_nonzero(value);
        } else if name.eq_ignore_ascii_case("ProxyServer")
            && (kind.eq_ignore_ascii_case("REG_SZ") || kind.eq_ignore_ascii_case("REG_EXPAND_SZ"))
            && !value.is_empty()
        {
            settings.push(format!("manual {}", without_credentials(value)));
        } else if name.eq_ignore_ascii_case("AutoConfigURL")
            && (kind.eq_ignore_ascii_case("REG_SZ") || kind.eq_ignore_ascii_case("REG_EXPAND_SZ"))
            && !value.is_empty()
        {
            settings.push(format!("pac {}", without_credentials(value)));
        }
    }
    // A server that is listed but switched off is not in use.
    if !enabled {
        settings.retain(|setting| setting.starts_with("pac "));
    }
    SystemProxy {
        set: !settings.is_empty(),
        source: String::from("windows"),
        settings,
    }
}

/// True when a `reg query` REG_DWORD value represents a non-zero integer.
pub(crate) fn is_reg_dword_nonzero(value: &str) -> bool {
    let trimmed = value.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).is_ok_and(|n| n != 0)
    } else {
        trimmed.parse::<u32>().is_ok_and(|n| n != 0)
    }
}

/// Parses `gsettings get` answers for the GNOME proxy settings.
pub fn parse_gsettings(mode: &str, http: &str, https: &str, socks: &str, pac: &str) -> SystemProxy {
    let unquote = |text: &str| text.trim().trim_matches('\'').to_owned();
    let mut settings = Vec::new();
    match unquote(mode).as_str() {
        "manual" => {
            for (label, value) in [("http", http), ("https", https), ("socks", socks)] {
                let value = unquote(value);
                if !value.is_empty() && !value.starts_with(':') && value != "0" {
                    settings.push(format!("{label} {value}"));
                }
            }
        }
        "auto" => {
            let url = unquote(pac);
            if !url.is_empty() {
                settings.push(format!("pac {}", without_credentials(&url)));
            }
        }
        _ => {}
    }
    SystemProxy {
        set: !settings.is_empty(),
        source: String::from("gnome"),
        settings,
    }
}

/// Parses KDE's `kioslaverc` `[Proxy Settings]` section.
pub fn parse_kioslaverc(text: &str) -> SystemProxy {
    let mut in_proxy = false;
    let mut proxy_type = String::new();
    let mut entries = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_proxy = line == "[Proxy Settings]";
            continue;
        }
        if !in_proxy || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            if key == "ProxyType" {
                proxy_type = value.to_owned();
            } else if !value.is_empty() {
                entries.insert(key.to_owned(), value.to_owned());
            }
        }
    }
    let mut settings = Vec::new();
    match proxy_type.as_str() {
        "1" => {
            for (label, key) in [
                ("http", "httpProxy"),
                ("https", "httpsProxy"),
                ("socks", "socksProxy"),
            ] {
                if let Some(value) = entries.get(key) {
                    settings.push(format!("{label} {}", without_credentials(value)));
                }
            }
        }
        "2" => {
            if let Some(url) = entries.get("Proxy Config Script") {
                settings.push(format!("pac {}", without_credentials(url)));
            }
        }
        "3" => settings.push(String::from("wpad")),
        _ => {}
    }
    SystemProxy {
        set: !settings.is_empty(),
        source: String::from("kde"),
        settings,
    }
}

/// Parses `ip route get` or `route -n get`: the interface name.
pub fn parse_route_interface(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("interface:") {
            return Some(rest.trim().to_owned()).filter(|name| !name.is_empty());
        }
        let mut words = line.split_whitespace();
        while let Some(word) = words.next() {
            if word == "dev" {
                return words.next().map(str::to_owned);
            }
        }
    }
    None
}

const DETECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn output_with_timeout(
    program: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Option<String> {
    let result = crate::sys::tool::run_command_timeout(program, args, timeout).ok()?;
    result
        .success
        .then(|| String::from_utf8_lossy(&result.stdout).into_owned())
}

fn output(program: &str, args: &[&str]) -> Option<String> {
    output_with_timeout(program, args, DETECT_TIMEOUT)
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_scutil_proxy() -> SystemProxy {
    output("scutil", &["--proxy"])
        .map(|text| parse_scutil(&text))
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn platform_system_proxy() -> SystemProxy {
    macos_scutil_proxy()
}

#[cfg(target_os = "windows")]
fn platform_system_proxy() -> SystemProxy {
    output(
        "reg",
        &[
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ],
    )
    .map(|text| parse_reg(&text))
    .unwrap_or_default()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_system_proxy() -> SystemProxy {
    let kde_preferred = std::env::var("KDE_FULL_SESSION").is_ok_and(|v| !v.trim().is_empty())
        || std::env::var("XDG_CURRENT_DESKTOP")
            .map(|v| v.to_ascii_lowercase().contains("kde"))
            .unwrap_or(false);
    if kde_preferred {
        let kde = read_kde_proxy();
        if kde.set {
            return kde;
        }
    }
    let gnome = read_gnome_proxy();
    if gnome.set {
        return gnome;
    }
    if !kde_preferred {
        let kde = read_kde_proxy();
        if kde.set {
            return kde;
        }
    }
    gnome
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn read_kde_proxy() -> SystemProxy {
    let path = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(|xdg| PathBuf::from(xdg).join("kioslaverc"))
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| PathBuf::from(home).join(".config").join("kioslaverc"))
        });
    let Some(path) = path else {
        return SystemProxy::default();
    };
    std::fs::read_to_string(path)
        .map(|text| parse_kioslaverc(&text))
        .unwrap_or_default()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn read_gnome_proxy() -> SystemProxy {
    let get = |schema: &str, key: &str| output("gsettings", &["get", schema, key]);
    let Some(mode) = get("org.gnome.system.proxy", "mode") else {
        return SystemProxy::default();
    };
    let host_port = |schema: &str| {
        let host = get(schema, "host").unwrap_or_default();
        let port = get(schema, "port").unwrap_or_default();
        let host = host.trim().trim_matches('\'');
        if host.is_empty() {
            String::new()
        } else {
            format!("{host}:{}", port.trim())
        }
    };
    parse_gsettings(
        &mode,
        &host_port("org.gnome.system.proxy.http"),
        &host_port("org.gnome.system.proxy.https"),
        &host_port("org.gnome.system.proxy.socks"),
        &get("org.gnome.system.proxy", "autoconfig-url").unwrap_or_default(),
    )
}

#[cfg(target_os = "macos")]
fn platform_route_interface() -> Option<String> {
    parse_route_interface(&output("route", &["-n", "get", "1.1.1.1"])?)
}

#[cfg(target_os = "windows")]
fn platform_route_interface() -> Option<String> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_route_interface() -> Option<String> {
    parse_route_interface(&output("ip", &["-4", "route", "get", "1.1.1.1"])?)
}

/// True where `latchet local-proxy --env` prints PowerShell syntax.
pub fn powershell_default() -> bool {
    cfg!(target_os = "windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scutil_output_lists_what_is_switched_on() {
        let text = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 0\n  HTTPSPort : 7890\n  HTTPSProxy : 127.0.0.1\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://u:p@127.0.0.1:7378/latchet/proxy.pac\n  SOCKSEnable : 1\n  SOCKSPort : 7891\n  SOCKSProxy : 127.0.0.1\n}\n";
        let proxy = parse_scutil(text);
        assert!(proxy.set);
        assert_eq!(
            proxy.settings,
            [
                "http 127.0.0.1:7890",
                "socks 127.0.0.1:7891",
                "pac http://127.0.0.1:7378/latchet/proxy.pac"
            ]
        );
        assert!(!parse_scutil("<dictionary> {\n  HTTPEnable : 0\n}\n").set);
    }

    #[test]
    fn registry_output_needs_the_switch_for_a_manual_server() {
        let on =
            "    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    127.0.0.1:7890\n";
        assert_eq!(parse_reg(on).settings, ["manual 127.0.0.1:7890"]);
        let off = "    ProxyEnable    REG_DWORD    0x0\n    ProxyServer    REG_SZ    127.0.0.1:7890\n    AutoConfigURL    REG_SZ    http://127.0.0.1:7378/latchet/proxy.pac\n";
        let proxy = parse_reg(off);
        assert_eq!(
            proxy.settings,
            ["pac http://127.0.0.1:7378/latchet/proxy.pac"]
        );
        assert!(proxy.set);
        assert!(!parse_reg("    ProxyEnable    REG_DWORD    0x0\n").set);
    }

    #[test]
    fn gnome_settings_are_read_by_mode() {
        let manual = parse_gsettings("'manual'\n", "127.0.0.1:7890", "", "127.0.0.1:7891", "''");
        assert_eq!(
            manual.settings,
            ["http 127.0.0.1:7890", "socks 127.0.0.1:7891"]
        );
        let auto = parse_gsettings(
            "'auto'",
            "",
            "",
            "",
            "'http://127.0.0.1:7378/latchet/proxy.pac'\n",
        );
        assert_eq!(
            auto.settings,
            ["pac http://127.0.0.1:7378/latchet/proxy.pac"]
        );
        assert!(!parse_gsettings("'none'", "x:1", "", "", "").set);
    }

    #[test]
    fn the_environment_hides_credentials() {
        let vars: BTreeMap<&str, &str> = [
            ("HTTPS_PROXY", "http://user:secret@203.0.113.9:3128"),
            ("all_proxy", "socks5://127.0.0.1:1080"),
        ]
        .into_iter()
        .collect();
        let proxy = environment_proxy(&|name| vars.get(name).map(|value| (*value).to_owned()));
        assert_eq!(
            proxy.settings,
            [
                "https_proxy http://203.0.113.9:3128",
                "all_proxy socks5://127.0.0.1:1080"
            ]
        );
        assert!(!proxy.settings.iter().any(|line| line.contains("secret")));
        assert!(!environment_proxy(&|_| None).set);
    }

    #[test]
    fn the_route_interface_is_read_from_both_tools() {
        assert_eq!(
            parse_route_interface(
                "1.1.1.1 via 10.0.0.1 dev utun4 src 198.18.0.1 uid 1000\n    cache\n"
            ),
            Some("utun4".to_owned())
        );
        assert_eq!(
            parse_route_interface("   route to: 1.1.1.1\ndestination: default\n  interface: en0\n"),
            Some("en0".to_owned())
        );
        assert_eq!(
            parse_route_interface("RTNETLINK answers: Network is unreachable"),
            None
        );
    }

    #[test]
    fn tunnel_devices_are_told_from_ordinary_interfaces() {
        for name in [
            "utun4",
            "tun0",
            "Meta",
            "wg0",
            "tailscale0",
            "clash0",
            "sing-box",
        ] {
            assert!(looks_like_tunnel(name), "{name}");
        }
        for name in ["en0", "eth0", "wlan0", "enp3s0", "ens18", "bridge0"] {
            assert!(!looks_like_tunnel(name), "{name}");
        }
    }

    #[test]
    fn kde_kioslaverc_is_read_by_proxy_type() {
        let pac = "[Proxy Settings]\nProxyType=2\nProxy Config Script=http://u:p@127.0.0.1:7378/latchet/proxy.pac\n";
        let parsed = parse_kioslaverc(pac);
        assert!(parsed.set);
        assert_eq!(parsed.source, "kde");
        assert_eq!(
            parsed.settings,
            ["pac http://127.0.0.1:7378/latchet/proxy.pac"]
        );
        let manual = "[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1 7890\n";
        assert_eq!(
            parse_kioslaverc(manual).settings,
            ["http http://127.0.0.1 7890"]
        );
        assert!(!parse_kioslaverc("[Proxy Settings]\nProxyType=0\n").set);
    }

    #[test]
    fn credentials_never_survive() {
        assert_eq!(without_credentials("http://a:b@h:1/x"), "http://h:1/x");
        assert_eq!(
            without_credentials("http://evil.com?@127.0.0.1:7378/latchet/proxy.pac"),
            "http://evil.com?@127.0.0.1:7378/latchet/proxy.pac"
        );
        assert_eq!(without_credentials("a:b@h:1"), "h:1");
        assert_eq!(without_credentials("h:1"), "h:1");
        let env = environment_proxy(&|_| Some("http://u:pa#s/s@h:1".to_owned()));
        assert_eq!(env.settings[0], "http_proxy http://h:1");
    }

    #[test]
    fn windows_reg_detects_case_insensitive_value_names() {
        let parsed = parse_reg(
            "    proxyenable    reg_dword    0x1\n    proxyserver    reg_sz    127.0.0.1:7890\n    autoconfigurl    reg_expand_sz    http://corp.example/proxy.pac\n",
        );
        assert!(parsed.set);
        assert_eq!(
            parsed.settings,
            ["manual 127.0.0.1:7890", "pac http://corp.example/proxy.pac"]
        );
    }

    #[test]
    fn macos_scutil_detects_wpad_auto_discovery() {
        let parsed = parse_scutil(
            "<dictionary> {\n  HTTPEnable : 0\n  ProxyAutoConfigEnable : 0\n  ProxyAutoDiscoveryEnable : 1\n}\n",
        );
        assert!(parsed.set);
        assert_eq!(parsed.source, "macos");
        assert_eq!(parsed.settings, ["wpad"]);
    }

    #[cfg(unix)]
    #[test]
    fn output_with_timeout_returns_none_when_helper_hangs() {
        let started = std::time::Instant::now();
        let res = output_with_timeout("sleep", &["4"], std::time::Duration::from_millis(150));
        assert_eq!(res, None);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }
}
