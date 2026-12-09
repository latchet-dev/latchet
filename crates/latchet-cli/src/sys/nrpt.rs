//! Connects the DNS answerer to the Windows resolver.
//!
//! The Name Resolution Policy Table (NRPT) sends every query under a listed
//! domain to the listed name server and leaves all other queries where they
//! went, so only the network's names reach the answerer. A single label is
//! completed through the connection-specific suffix of the TUN adapter, which
//! Windows appends to bare names like the suffixes of its other adapters.
//!
//! The rule carries a fixed comment. Rules with that comment belong to this
//! program: every write replaces them, and a rule left by a run that was
//! killed is removed when TUN mode starts again. The suffix lives on the
//! adapter and goes away with it.
//!
//! The settings are changed with the DnsClient cmdlets of Windows PowerShell,
//! which also tell the DNS client service about the change; the script is
//! passed encoded, so no name is ever parsed by a command line.

use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use latchet_tun::dns::Domains;

use crate::tun::CommandRunner;

/// The comment of every rule this program writes.
pub const RULE_COMMENT: &str = "latchet: managed rule, removed when latchet stops";

/// Most domains one rule lists; a map with more is cut at this many.
const MAX_DOMAINS: usize = 256;

/// The NRPT rule and the adapter suffix of one TUN adapter.
pub struct NrptRules {
    device: String,
    program: String,
    runner: Arc<dyn CommandRunner>,
    /// What the last successful write set, so an unchanged map costs nothing.
    written: Mutex<Option<(Ipv4Addr, Domains)>>,
}

impl std::fmt::Debug for NrptRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NrptRules")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl NrptRules {
    /// Rules for the adapter with this alias, changed through `program`
    /// (Windows PowerShell).
    pub fn new(
        device: impl Into<String>,
        program: impl Into<String>,
        runner: Arc<dyn CommandRunner>,
    ) -> Self {
        Self {
            device: device.into(),
            program: program.into(),
            runner,
            written: Mutex::new(None),
        }
    }

    /// Sends the domains to the answerer and makes the search domain the
    /// adapter's suffix. Reports whether anything changed.
    pub fn write(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        let mut written = self
            .written
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if written
            .as_ref()
            .is_some_and(|(address, last)| *address == resolver && last == domains)
        {
            return Ok(false);
        }
        run(
            self.runner.as_ref(),
            &self.program,
            &write_script(&self.device, resolver, domains),
        )?;
        *written = Some((resolver, domains.clone()));
        Ok(true)
    }

    /// Removes the rule and the adapter suffix.
    pub fn revert(&self) -> io::Result<()> {
        let mut written = self
            .written
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        run(
            self.runner.as_ref(),
            &self.program,
            &remove_script(Some(&self.device)),
        )?;
        *written = None;
        Ok(())
    }
}

/// Removes the rules a previous run left behind.
pub fn remove_stale(runner: &dyn CommandRunner, program: &str) -> io::Result<()> {
    run(runner, program, &remove_script(None))
}

/// A PowerShell string literal: single quotes, with quotes inside doubled.
fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// The domains a rule may list: plain DNS names only, each as the name itself
/// and as a suffix for everything below it.
fn namespaces(domains: &Domains) -> Vec<String> {
    let mut out = Vec::new();
    for domain in domains
        .route
        .iter()
        .filter(|domain| crate::tun::valid_host_name(domain))
        .take(MAX_DOMAINS)
    {
        out.push(format!(".{domain}"));
        out.push(domain.clone());
    }
    out
}

fn remove_rules() -> String {
    format!(
        "Get-DnsClientNrptRule | Where-Object Comment -eq {} | Remove-DnsClientNrptRule -Force\n",
        quote(RULE_COMMENT)
    )
}

/// The script that replaces the rule and sets the adapter suffix.
///
/// The adapter does not register its address in DNS: the overlay address means
/// nothing to the name servers of the other networks.
pub fn write_script(device: &str, resolver: Ipv4Addr, domains: &Domains) -> String {
    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    script.push_str(&remove_rules());
    let names = namespaces(domains);
    if !names.is_empty() {
        let list: Vec<String> = names.iter().map(|name| quote(name)).collect();
        script.push_str(&format!(
            "Add-DnsClientNrptRule -Namespace @({}) -NameServers {} -Comment {}\n",
            list.join(","),
            quote(&resolver.to_string()),
            quote(RULE_COMMENT)
        ));
    }
    let suffix = domains
        .search
        .iter()
        .find(|domain| crate::tun::valid_host_name(domain));
    match suffix {
        Some(suffix) => script.push_str(&format!(
            "Set-DnsClient -InterfaceAlias {} -ConnectionSpecificSuffix {} -RegisterThisConnectionsAddress $false\n",
            quote(device),
            quote(suffix)
        )),
        None => script.push_str(&format!(
            "Set-DnsClient -InterfaceAlias {} -ResetConnectionSpecificSuffix -RegisterThisConnectionsAddress $false\n",
            quote(device)
        )),
    }
    script.push_str("Clear-DnsClientCache\n");
    script
}

/// The script that removes the rules and, for a running adapter, its suffix.
pub fn remove_script(device: Option<&str>) -> String {
    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    script.push_str(&remove_rules());
    if let Some(device) = device {
        // The adapter may already be gone, and with it the suffix.
        script.push_str(&format!(
            "Set-DnsClient -InterfaceAlias {} -ResetConnectionSpecificSuffix -ErrorAction SilentlyContinue\n",
            quote(device)
        ));
    }
    script.push_str("Clear-DnsClientCache\n");
    script
}

/// The PowerShell arguments that run `script`.
pub fn arguments(script: &str) -> Vec<String> {
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    vec![
        String::from("-NoLogo"),
        String::from("-NoProfile"),
        String::from("-NonInteractive"),
        String::from("-EncodedCommand"),
        base64::engine::general_purpose::STANDARD.encode(utf16),
    ]
}

fn run(runner: &dyn CommandRunner, program: &str, script: &str) -> io::Result<()> {
    let output = runner.run(program, &arguments(script))?;
    if output.success {
        return Ok(());
    }
    let detail = if output.stderr.trim().is_empty() {
        output.stdout.trim()
    } else {
        output.stderr.trim()
    };
    Err(io::Error::other(format!(
        "the resolver policy could not be changed: {detail}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::CommandOutput;

    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl CommandRunner for Recorder {
        fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
            self.calls
                .lock()
                .expect("lock")
                .push((program.to_owned(), args.to_vec()));
            Ok(CommandOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    fn decode(args: &[String]) -> String {
        let encoded = args.last().expect("script");
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("base64");
        let units: Vec<u16> = bytes
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).expect("utf-16")
    }

    fn domains() -> Domains {
        Domains {
            search: vec![String::from("latchet.internal")],
            route: vec![
                String::from("latchet.internal"),
                String::from("64.100.in-addr.arpa"),
            ],
        }
    }

    #[test]
    fn the_rule_lists_each_domain_and_its_subdomains() {
        let script = write_script("latchet0", Ipv4Addr::new(100, 127, 255, 53), &domains());
        assert!(script.contains(
            "Add-DnsClientNrptRule -Namespace @('.latchet.internal','latchet.internal','.64.100.in-addr.arpa','64.100.in-addr.arpa') -NameServers '100.127.255.53'"
        ));
        assert!(script.contains("-ConnectionSpecificSuffix 'latchet.internal'"));
        assert!(script.contains("-RegisterThisConnectionsAddress $false"));
        // The old rule goes before the new one is added.
        let removed = script.find("Remove-DnsClientNrptRule").expect("remove");
        let added = script.find("Add-DnsClientNrptRule").expect("add");
        assert!(removed < added);
    }

    #[test]
    fn names_that_are_not_plain_dns_names_never_reach_the_script() {
        let hostile = Domains {
            search: vec![String::from("x'; Remove-Item C:\\ -Recurse; '")],
            route: vec![
                String::from("ok.internal"),
                String::from("bad'name"),
                String::from("a b"),
            ],
        };
        let script = write_script("latchet0", Ipv4Addr::new(100, 127, 255, 53), &hostile);
        assert!(!script.contains("Remove-Item"));
        assert!(!script.contains("bad"));
        assert!(script.contains("'ok.internal'"));
        assert!(script.contains("-ResetConnectionSpecificSuffix"));
    }

    #[test]
    fn the_adapter_alias_is_quoted() {
        let script = remove_script(Some("it's 2"));
        assert!(script.contains("-InterfaceAlias 'it''s 2'"));
    }

    #[test]
    fn an_unchanged_map_runs_nothing_and_a_revert_runs_once() {
        let recorder = Arc::new(Recorder::default());
        let rules = NrptRules::new("latchet0", "powershell.exe", recorder.clone());
        let resolver = Ipv4Addr::new(100, 127, 255, 53);
        assert!(rules.write(resolver, &domains()).expect("write"));
        assert!(!rules.write(resolver, &domains()).expect("write again"));
        rules.revert().expect("revert");
        let calls = recorder.calls.lock().expect("lock");
        assert_eq!(calls.len(), 2);
        assert!(decode(&calls[0].1).contains("Add-DnsClientNrptRule"));
        let reverted = decode(&calls[1].1);
        assert!(reverted.contains("Remove-DnsClientNrptRule"));
        assert!(!reverted.contains("Add-DnsClientNrptRule"));
    }

    #[test]
    fn stale_rules_are_found_by_their_comment() {
        let recorder = Recorder::default();
        remove_stale(&recorder, "powershell.exe").expect("remove");
        let calls = recorder.calls.lock().expect("lock");
        let script = decode(&calls[0].1);
        assert!(script.contains(&format!("Where-Object Comment -eq '{RULE_COMMENT}'")));
        assert!(!script.contains("Set-DnsClient"));
    }
}
