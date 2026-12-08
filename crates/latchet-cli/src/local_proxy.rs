//! `latchet local-proxy` and the doctor checks about proxies.
//!
//! The daemon knows what it serves ([LocalProxyView]); this side adds what only
//! the user's machine knows: the operating system's proxy setting, the route to
//! the public internet and the proxy applications with a configuration. A person
//! or a coding agent reads the result to decide what to change, and nothing here
//! changes anything.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::daemon::view::LocalProxyView;
use crate::doctor::Check;
use crate::sys::proxy_detect::{self, DefaultRoute, ProxyApp, SystemProxy};

/// What was found on this machine.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Detected {
    /// The operating system's proxy setting.
    pub system_proxy: SystemProxy,
    /// True when that setting points at the local proxy or its script.
    pub system_proxy_is_latchet: bool,
    /// The interface a public address leaves through.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_route: Option<DefaultRoute>,
    /// Proxy applications with a configuration on this machine.
    pub proxy_apps: Vec<ProxyApp>,
}

/// The whole `latchet local-proxy --json` answer.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LocalProxyReport {
    /// What the daemon serves.
    #[serde(flatten)]
    pub view: LocalProxyView,
    /// What is on this machine.
    pub detected: Detected,
    /// What to do, when the daemon was started without the option.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Reads this machine. `own_tun` is the device of Latchet's own TUN mode.
pub fn detect(view: &LocalProxyView, own_tun: Option<&str>) -> Detected {
    let system_proxy = proxy_detect::system_proxy();
    let system_proxy_is_latchet = points_to_latchet(&system_proxy, view);
    Detected {
        system_proxy,
        system_proxy_is_latchet,
        default_route: proxy_detect::default_route(own_tun),
        proxy_apps: proxy_detect::proxy_apps(),
    }
}

fn points_to_latchet(proxy: &SystemProxy, view: &LocalProxyView) -> bool {
    let Some(address) = view.address.as_deref() else {
        return false;
    };
    proxy
        .settings
        .iter()
        .any(|setting| setting.contains(address))
}

/// Builds the report from the daemon's view and what was detected.
pub fn report(view: LocalProxyView, detected: Detected) -> LocalProxyReport {
    let hint = (!view.enabled)
        .then(|| String::from("Run `latchet set local-proxy on` to serve the proxy."));
    LocalProxyReport {
        view,
        detected,
        hint,
    }
}

/// The proxy environment variables, in the order they are printed, or none when
/// the local proxy is off.
///
/// Both spellings are given because programs differ in which one they read.
/// `localhost` and `127.0.0.1` stay out of the proxy; every other address is
/// connected directly by the proxy when it is not private.
pub fn env_vars(view: &LocalProxyView) -> Option<BTreeMap<String, String>> {
    let http = view.http_url.as_deref()?;
    let socks = view.socks5_url.as_deref()?;
    let mut vars = BTreeMap::new();
    for (name, value) in [
        ("HTTP_PROXY", http),
        ("HTTPS_PROXY", http),
        ("ALL_PROXY", socks),
        ("NO_PROXY", "localhost,127.0.0.1"),
    ] {
        vars.insert(name.to_owned(), value.to_owned());
        vars.insert(name.to_ascii_lowercase(), value.to_owned());
    }
    Some(vars)
}

/// The variables as lines for a shell: `export` for POSIX shells, `$env:` for
/// PowerShell. Upper case first, then lower case.
pub fn render_env(vars: &BTreeMap<String, String>, powershell: bool) -> String {
    let mut names: Vec<&String> = vars.keys().collect();
    names.sort_by_key(|name| (name.chars().any(|c| c.is_ascii_lowercase()), name.as_str()));
    let mut out = String::new();
    for name in names {
        let value = &vars[name];
        if powershell {
            out.push_str(&format!("$env:{name} = '{value}'\n"));
        } else {
            out.push_str(&format!("export {name}='{value}'\n"));
        }
    }
    out
}

/// Prints the report for a person.
pub fn print(report: &LocalProxyReport) {
    let view = &report.view;
    if !view.enabled {
        println!("The local proxy is off.");
        if let Some(hint) = &report.hint {
            println!("{hint}");
        }
    } else {
        println!(
            "local proxy   {}",
            view.address.as_deref().unwrap_or_default()
        );
        println!(
            "http proxy    {}",
            view.http_url.as_deref().unwrap_or_default()
        );
        println!(
            "socks5 proxy  {}",
            view.socks5_url.as_deref().unwrap_or_default()
        );
        for (name, url) in &view.endpoints {
            println!("{name:<16}{url}");
        }
        match &view.dns {
            Some(dns) if dns.answers == "mapped" => {
                println!(
                    "dns           udp {} (private DNS names resolve to mapped addresses)",
                    dns.address
                );
            }
            Some(dns) => println!(
                "dns           udp {} (private DNS names resolve to {})",
                dns.address,
                dns.placeholder.as_deref().unwrap_or_default()
            ),
            None => println!("dns           not served on this platform"),
        }
    }
    let detected = &report.detected;
    if detected.system_proxy.set {
        let target = if detected.system_proxy_is_latchet {
            " (points at the local proxy)"
        } else {
            ""
        };
        println!(
            "system proxy  {}: {}{target}",
            detected.system_proxy.source,
            detected.system_proxy.settings.join(", ")
        );
    } else {
        println!("system proxy  not set");
    }
    if let Some(route) = &detected.default_route {
        let note = if route.other_tun {
            " (another program's tunnel)"
        } else {
            ""
        };
        println!("default route {}{note}", route.interface);
    }
    for app in &detected.proxy_apps {
        println!("proxy app     {}  {}", app.app, app.config);
    }
}

/// Asks the local proxy for its script, the way a browser would.
pub async fn probe(address: &str) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let attempt = async {
        let mut stream = tokio::net::TcpStream::connect(address).await.ok()?;
        let request = format!(
            "GET /latchet/proxy.pac HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut head = [0u8; 16];
        stream.read_exact(&mut head).await.ok()?;
        Some(head.starts_with(b"HTTP/1.1 200"))
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), attempt)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// The doctor checks about proxies: the local proxy answers, and another
/// program's proxy or tunnel is not in Latchet's way.
pub fn checks(view: &LocalProxyView, detected: &Detected, listening: Option<bool>) -> Vec<Check> {
    let mut checks = Vec::new();
    if view.enabled {
        let address = view.address.as_deref().unwrap_or_default();
        match listening {
            Some(true) => checks.push(Check::ok(
                "local-proxy",
                format!("The local proxy answers on {address}."),
            )),
            Some(false) => checks.push(Check::warn(
                "local-proxy",
                format!("The local proxy does not answer on {address}."),
                String::from(
                    "Check that nothing blocks connections to that loopback port, then restart the daemon.",
                ),
            )),
            None => {}
        }
    }
    let rule = "Add a rule that sends the latchet process directly (PROCESS-NAME,latchet,DIRECT for Clash, Mihomo and Surge; a route rule with process_name latchet and the direct outbound for sing-box) above the rules that catch everything.";
    let tunnel = detected
        .default_route
        .as_ref()
        .filter(|route| route.other_tun);
    if let Some(route) = tunnel {
        checks.push(Check::warn(
            "proxy-app",
            format!(
                "Public addresses leave through {}, a tunnel of another program. Its tunnel mode also catches Latchet's own UDP, so direct paths fail and only the relay is left.",
                route.interface
            ),
            String::from(rule),
        ));
    } else if detected.system_proxy.set && !detected.system_proxy_is_latchet {
        checks.push(Check::warn(
            "proxy-app",
            format!(
                "The system proxy is set ({}: {}). Browsers use it for private DNS names too, so those names fail unless the proxy application sends them to Latchet.",
                detected.system_proxy.source,
                detected.system_proxy.settings.join(", ")
            ),
            String::from(
                "Add the Latchet name list and local proxy to your proxy application (see the local proxy page), or point the system proxy at the Latchet script. If its tunnel mode is on, also send the latchet process directly.",
            ),
        ));
    } else {
        checks.push(Check::ok(
            "proxy-app",
            String::from("No other program's proxy or tunnel is in the way."),
        ));
    }
    checks
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::doctor::Verdict;

    fn view() -> LocalProxyView {
        LocalProxyView {
            enabled: true,
            address: Some(String::from("127.0.0.1:7378")),
            http_url: Some(String::from("http://127.0.0.1:7378")),
            socks5_url: Some(String::from("socks5h://127.0.0.1:7378")),
            endpoints: BTreeMap::new(),
            dns: None,
        }
    }

    fn detected(system: SystemProxy, route: Option<DefaultRoute>) -> Detected {
        let system_proxy_is_latchet = points_to_latchet(&system, &view());
        Detected {
            system_proxy: system,
            system_proxy_is_latchet,
            default_route: route,
            proxy_apps: Vec::new(),
        }
    }

    fn system(settings: &[&str]) -> SystemProxy {
        SystemProxy {
            set: !settings.is_empty(),
            source: String::from("macos"),
            settings: settings.iter().map(|text| (*text).to_owned()).collect(),
        }
    }

    #[test]
    fn the_env_lines_name_the_listen_address_and_both_spellings() {
        let mut view = view();
        view.address = Some(String::from("127.0.0.1:9000"));
        view.http_url = Some(String::from("http://127.0.0.1:9000"));
        view.socks5_url = Some(String::from("socks5h://127.0.0.1:9000"));
        let vars = env_vars(&view).expect("vars");
        assert_eq!(vars.len(), 8);
        let posix = render_env(&vars, false);
        assert!(posix.contains("export HTTP_PROXY='http://127.0.0.1:9000'\n"));
        assert!(posix.contains("export HTTPS_PROXY='http://127.0.0.1:9000'\n"));
        assert!(posix.contains("export ALL_PROXY='socks5h://127.0.0.1:9000'\n"));
        assert!(posix.contains("export NO_PROXY='localhost,127.0.0.1'\n"));
        assert!(posix.contains("export all_proxy='socks5h://127.0.0.1:9000'\n"));
        assert!(
            posix.find("HTTP_PROXY").expect("upper") < posix.find("http_proxy").expect("lower")
        );
        let windows = render_env(&vars, true);
        assert!(windows.contains("$env:ALL_PROXY = 'socks5h://127.0.0.1:9000'\n"));
        assert!(!windows.contains("export"));
    }

    #[test]
    fn a_disabled_proxy_has_no_env() {
        assert!(env_vars(&LocalProxyView::default()).is_none());
    }

    #[test]
    fn nothing_in_the_way_is_ok() {
        let found = detected(system(&[]), None);
        let checks = checks(&view(), &found, Some(true));
        assert_eq!(checks.len(), 2);
        assert!(checks.iter().all(|check| check.verdict == Verdict::Ok));
    }

    #[test]
    fn a_system_proxy_pointing_at_latchet_is_fine() {
        let found = detected(
            system(&["pac http://127.0.0.1:7378/latchet/proxy.pac"]),
            None,
        );
        assert!(found.system_proxy_is_latchet);
        let checks = checks(&view(), &found, Some(true));
        assert!(checks.iter().all(|check| check.verdict == Verdict::Ok));
    }

    #[test]
    fn another_system_proxy_is_named_with_what_to_do() {
        let found = detected(system(&["http 127.0.0.1:7890"]), None);
        let checks = checks(&view(), &found, Some(true));
        let check = checks
            .iter()
            .find(|check| check.name == "proxy-app")
            .expect("check");
        assert_eq!(check.verdict, Verdict::Warn);
        assert!(check.message.contains("http 127.0.0.1:7890"));
        assert!(check.hint.contains("local proxy page"));
    }

    #[test]
    fn another_tunnel_on_the_default_route_gets_the_process_rule() {
        let route = DefaultRoute {
            interface: String::from("utun4"),
            other_tun: true,
        };
        let found = detected(system(&["http 127.0.0.1:7890"]), Some(route));
        let checks = checks(&view(), &found, None);
        assert_eq!(checks.len(), 1, "no listener check without a probe result");
        assert_eq!(checks[0].verdict, Verdict::Warn);
        assert!(checks[0].message.contains("utun4"));
        assert!(checks[0].hint.contains("PROCESS-NAME,latchet,DIRECT"));
        assert!(checks[0].hint.contains("process_name"));
    }

    #[test]
    fn a_proxy_that_does_not_answer_is_a_warning_and_a_disabled_one_is_silent() {
        let found = detected(system(&[]), None);
        let checks_on = checks(&view(), &found, Some(false));
        assert_eq!(checks_on[0].name, "local-proxy");
        assert_eq!(checks_on[0].verdict, Verdict::Warn);
        let off = LocalProxyView::default();
        let checks_off = checks(&off, &found, None);
        assert!(checks_off.iter().all(|check| check.name != "local-proxy"));
    }

    #[test]
    fn a_disabled_proxy_reports_how_to_turn_it_on() {
        let report = report(LocalProxyView::default(), detected(system(&[]), None));
        assert!(!report.view.enabled);
        assert!(report
            .hint
            .as_deref()
            .unwrap_or_default()
            .contains("latchet set local-proxy on"));
        let json = serde_json::to_value(&report).expect("json");
        assert_eq!(json["enabled"], false);
        assert_eq!(json["detected"]["system_proxy"]["set"], false);
    }
}
