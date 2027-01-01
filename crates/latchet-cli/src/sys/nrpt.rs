//! Connects the DNS answerer to the Windows resolver.
//!
//! The Name Resolution Policy Table (NRPT) sends every query under a listed
//! domain to the listed name server and leaves all other queries where they
//! went, so only the network's names reach the answerer. A single label is
//! completed through the connection-specific suffix of the TUN adapter, which
//! Windows appends to bare names like the suffixes of its other adapters.
//!
//! The rule carries a comment that names the daemon's instance. Rules with that
//! comment, or with the untagged comment of an older version, belong to this
//! program: every write replaces them, and a rule left by a run that was
//! killed is removed when TUN mode starts again. The suffix lives on the
//! adapter and goes away with it.
//!
//! The settings are changed with the DnsClient cmdlets of Windows PowerShell,
//! which also tell the DNS client service about the change. The script goes in
//! through standard input, so no name is ever parsed by a command line and the
//! number of names does not run into the command line length limit. The
//! PowerShell process gets a module path of the system directory only and
//! imports the DnsClient module from its full path: this program usually runs
//! as Administrator, and the environment of the user who started it is not
//! trusted.

use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use latchet_tun::dns::Domains;

use crate::sys::resolver::ResolverConflict;
use crate::tun::CommandRunner;

/// The comment of a rule written by a version without instance tags.
pub const RULE_COMMENT: &str = "latchet: managed rule, removed when latchet stops";

/// What follows the instance tag in the comment of a tagged rule.
const RULE_COMMENT_TAIL: &str = ": managed rule, removed when latchet stops";

/// The comment of the rules one instance writes.
fn rule_comment(instance: &str) -> String {
    if instance.is_empty() {
        String::from(RULE_COMMENT)
    } else {
        format!("latchet[{instance}]{RULE_COMMENT_TAIL}")
    }
}

/// The line a script prints when every step ran.
const DONE_MARKER: &str = "latchet-done";

/// The line a script prints, followed by `local` or `policy`, when a rule of
/// another program already covers the network's namespace.
const CONFLICT_MARKER: &str = "latchet-conflict";

/// Most domains one rule lists; a map with more is cut at this many.
const MAX_DOMAINS: usize = 256;

/// Most names in one rule. Windows 10 takes hundreds, but others who write such
/// rules report that some versions ignore one with more than this.
const MAX_RULE_NAMES: usize = 50;

/// The NRPT rule and the adapter suffix of one TUN adapter.
pub struct NrptRules {
    device: String,
    program: String,
    instance: String,
    runner: Arc<dyn CommandRunner>,
    /// What the last successful write set, so an unchanged map costs nothing.
    written: Mutex<Option<(Ipv4Addr, Domains)>>,
    /// Rules of other programs the last write found and left alone.
    conflicts: Mutex<Vec<ResolverConflict>>,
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
            instance: String::new(),
            runner,
            written: Mutex::new(None),
            conflicts: Mutex::new(Vec::new()),
        }
    }

    /// Makes the rules belong to one daemon: rules of another daemon are never
    /// replaced or removed.
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = instance.into();
        self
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
        let output = run(
            self.runner.as_ref(),
            &self.program,
            &write_script(&self.device, &self.instance, resolver, domains),
        )?;
        *self
            .conflicts
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = parse_conflicts(&output);
        *written = Some((resolver, domains.clone()));
        Ok(true)
    }

    /// The rules of other programs that cover the network's namespace. The
    /// last write left them alone and did not add its own rule.
    pub fn conflicts(&self) -> Vec<ResolverConflict> {
        self.conflicts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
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
            &remove_script(&self.instance, Some(&self.device)),
        )?;
        *written = None;
        Ok(())
    }
}

/// Removes the rules a previous run left behind, whatever instance wrote them.
///
/// Only for a caller that holds the lock that keeps a second daemon from
/// running: every rule with one of our comments is then a leftover.
pub fn remove_stale(runner: &dyn CommandRunner, program: &str) -> io::Result<()> {
    let steps = [
        format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq {} -or ($_.Comment -and $_.Comment.StartsWith('latchet[') -and $_.Comment.EndsWith({})) }} | Remove-DnsClientNrptRule -Force",
            quote(RULE_COMMENT),
            quote(RULE_COMMENT_TAIL)
        ),
        String::from("Clear-DnsClientCache"),
    ];
    run(runner, program, &script_line(&steps)).map(|_| ())
}

/// The line a stale-rule removal prints when it found rules to remove.
const REMOVED_MARKER: &str = "latchet-removed";

/// Removes the rules one instance left behind when it was killed, and no
/// others; reports whether there were any.
///
/// For a run that does not hold the adapter lock, because TUN mode fell back:
/// another daemon may be running and own the other rules. Nothing is changed
/// when there is nothing to remove, so a run without Administrator rights only
/// fails when it has a leftover to clean.
pub fn remove_stale_own(
    runner: &dyn CommandRunner,
    program: &str,
    instance: &str,
) -> io::Result<bool> {
    if instance.is_empty() {
        return Ok(false);
    }
    let output = run(runner, program, &stale_own_script(instance))?;
    Ok(output.lines().any(|line| line.trim() == REMOVED_MARKER))
}

/// The script behind [remove_stale_own]: the rules whose comment is exactly
/// the one this instance writes.
fn stale_own_script(instance: &str) -> String {
    let steps = [
        format!(
            "$stale = @(Get-DnsClientNrptRule | Where-Object Comment -eq {})",
            quote(&rule_comment(instance))
        ),
        format!(
            "if ($stale.Count -gt 0) {{ $stale | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache; [Console]::Out.WriteLine('{REMOVED_MARKER}') }}"
        ),
    ];
    script_line(&steps)
}

/// What a write script reported about rules of other programs.
fn parse_conflicts(output: &str) -> Vec<ResolverConflict> {
    let mut found = Vec::new();
    for line in output.lines() {
        let Some(source) = line.trim().strip_prefix(CONFLICT_MARKER) else {
            continue;
        };
        let (source, name) = source.trim().split_once(' ').unwrap_or((source.trim(), ""));
        let (place, todo) = match source {
            "policy" => (
                "a name rule from group policy",
                String::from(
                    "Ask the administrator to add the network's domain to the group policy rule, or to leave it out of the policy.",
                ),
            ),
            "local" => (
                "a name rule in the local settings",
                format!("Remove the rule for {name} from the local settings so that Latchet can use it."),
            ),
            _ => continue,
        };
        let conflict = ResolverConflict {
            place: place.to_owned(),
            did: String::from(
                "Latchet did not touch the rule and uses the hosts file for the names.",
            ),
            todo,
        };
        if !found.contains(&conflict) {
            found.push(conflict);
        }
    }
    found
}

/// A PowerShell string literal: single quotes, with quotes inside doubled.
///
/// PowerShell closes a literal at the typographic single quotes as well as at
/// `'`, and the script goes in as one line, so control characters (line breaks
/// included) are dropped: a name that needed them would not match anything
/// anyway, and the step fails instead of running text from the name.
pub(crate) fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for c in text
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}'))
    {
        out.push(c);
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// The domains a rule may list: plain DNS names only, each as the name itself
/// and as a suffix for everything below it.
fn namespaces(domains: &Domains) -> Vec<String> {
    let mut out = Vec::new();
    if domains.all_domains {
        out.push(String::from("."));
    }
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

/// Joins the steps into the one line PowerShell is given.
///
/// PowerShell reads standard input one line at a time and runs each line on its
/// own: an error does not stop the lines after it, and a block that spans lines
/// is not run at all. So the script is a single line, a `try` around all steps
/// that stops at the first error, reports it on standard error and exits with a
/// failing code. Success is also announced by [`DONE_MARKER`] as the last line
/// of standard output, because the exit code of a script read from standard
/// input is not something every PowerShell version passes on reliably. The
/// DnsClient module is loaded from System32 by its full path first.
fn script_line(steps: &[String]) -> String {
    format!(
        "try {{ $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; Import-Module -Name {}; {}; [Console]::Out.WriteLine({}) }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}; exit 0\n",
        quote(&module_path()),
        steps.join("; "),
        quote(DONE_MARKER)
    )
}

/// The DnsClient module in the system directory.
fn module_path() -> String {
    crate::sys::tun::system_directory()
        .join(r"WindowsPowerShell\v1.0\Modules\DnsClient\DnsClient.psd1")
        .display()
        .to_string()
}

/// The rule filter for the rules of one instance, or for all the others.
fn comment_filter(instance: &str, own: bool) -> String {
    let current = quote(&rule_comment(instance));
    if instance.is_empty() {
        return if own {
            format!("Where-Object Comment -eq {current}")
        } else {
            format!("Where-Object {{ $_.Comment -ne {current} }}")
        };
    }
    let legacy = quote(RULE_COMMENT);
    if own {
        format!("Where-Object {{ $_.Comment -eq {current} -or $_.Comment -eq {legacy} }}")
    } else {
        format!("Where-Object {{ $_.Comment -ne {current} -and $_.Comment -ne {legacy} }}")
    }
}

fn remove_rules(instance: &str) -> String {
    format!(
        "Get-DnsClientNrptRule | {} | Remove-DnsClientNrptRule -Force",
        comment_filter(instance, true)
    )
}

/// The script that replaces the rule and sets the adapter suffix.
///
/// The adapter does not register its address in DNS: the overlay address means
/// nothing to the name servers of the other networks.
pub fn write_script(device: &str, instance: &str, resolver: Ipv4Addr, domains: &Domains) -> String {
    let names = namespaces(domains);
    let suffix = domains
        .search
        .iter()
        .find(|domain| crate::tun::valid_host_name(domain));
    // Rules of other programs come first, read before ours is removed: one
    // that already covers one of our names is left alone and ours is not added
    // next to it, and so is a group policy, which makes the local
    // rules count for nothing.
    let mut steps = vec![
        format!(
            "$foreign = @(Get-DnsClientNrptRule | {} | ForEach-Object {{ $_.Namespace }})",
            comment_filter(instance, false)
        ),
        String::from("$policy = @(); try { $local = @(Get-DnsClientNrptRule | ForEach-Object { $_.Namespace }); $policy = @(Get-DnsClientNrptPolicy -Effective | ForEach-Object { $_.Namespace } | Where-Object { $local -notcontains $_ }) } catch { }"),
    ];
    let list: Vec<String> = names.iter().map(|name| quote(name)).collect();
    steps.push(format!("$names = @({})", list.join(",")));
    // Each name with the names below it: one that is taken does not take the
    // others with it.
    steps.push(String::from(
        "$taken = @($names | Where-Object { $foreign -contains $_ } | ForEach-Object { $_.TrimStart('.') } | Sort-Object -Unique)",
    ));
    steps.push(String::from(
        "$free = @($names | Where-Object { $taken -notcontains $_.TrimStart('.') })",
    ));
    steps.push(format!(
        "$taken | ForEach-Object {{ [Console]::Out.WriteLine('{CONFLICT_MARKER} local ' + $_) }}"
    ));
    steps.push(format!(
        "if ($policy.Count -gt 0) {{ [Console]::Out.WriteLine('{CONFLICT_MARKER} policy') }}"
    ));
    steps.push(remove_rules(instance));
    if !names.is_empty() {
        steps.push(format!(
            "for ($at = 0; $at -lt $free.Count; $at += {MAX_RULE_NAMES}) {{ if ($free.Count -gt 0 -and $policy.Count -eq 0) {{ Add-DnsClientNrptRule -Namespace $free[$at..($at + {})] -NameServers {} -Comment {} }} }}",
            MAX_RULE_NAMES - 1,
            quote(&resolver.to_string()),
            quote(&rule_comment(instance))
        ));
    }
    steps.push(match suffix {
        Some(suffix) => format!(
            "Set-DnsClient -InterfaceAlias {} -ConnectionSpecificSuffix {} -RegisterThisConnectionsAddress $false",
            quote(device),
            quote(suffix)
        ),
        None => format!(
            "Set-DnsClient -InterfaceAlias {} -ResetConnectionSpecificSuffix -RegisterThisConnectionsAddress $false",
            quote(device)
        ),
    });
    steps.push(String::from("Clear-DnsClientCache"));
    script_line(&steps)
}

/// The script that removes the rules and, for a running adapter, its suffix.
pub fn remove_script(instance: &str, device: Option<&str>) -> String {
    let mut steps = vec![remove_rules(instance)];
    if let Some(device) = device {
        // The adapter may already be gone, and with it the suffix.
        steps.push(format!(
            "Set-DnsClient -InterfaceAlias {} -ResetConnectionSpecificSuffix -ErrorAction SilentlyContinue",
            quote(device)
        ));
    }
    steps.push(String::from("Clear-DnsClientCache"));
    script_line(&steps)
}

/// The PowerShell arguments that read the script from standard input.
pub fn arguments() -> Vec<String> {
    ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-"]
        .into_iter()
        .map(String::from)
        .collect()
}

/// The environment of the PowerShell process: a module path that holds the
/// system modules only, so nothing the user can write is searched for a
/// module.
fn environment() -> [(&'static str, String); 1] {
    [(
        "PSModulePath",
        crate::sys::tun::system_directory()
            .join(r"WindowsPowerShell\v1.0\Modules")
            .display()
            .to_string(),
    )]
}

/// Runs a script and returns what it printed.
fn run(runner: &dyn CommandRunner, program: &str, script: &str) -> io::Result<String> {
    let output = runner.run_with_input_env(program, &arguments(), script, &environment())?;
    // The marker is what counts: it is only printed after the last step.
    if output.success && output.stdout.lines().any(|line| line.trim() == DONE_MARKER) {
        return Ok(output.stdout);
    }
    let detail = if output.stderr.trim().is_empty() {
        output.stdout.trim()
    } else {
        output.stderr.trim()
    };
    let detail = if detail.is_empty() {
        "PowerShell did not report that the change was made"
    } else {
        detail
    };
    let kind = if detail.contains("Access is denied")
        || detail.contains("UnauthorizedAccess")
        || detail.contains("PermissionDenied")
    {
        io::ErrorKind::PermissionDenied
    } else {
        io::ErrorKind::Other
    };
    Err(io::Error::new(
        kind,
        format!("the resolver policy could not be changed: {detail}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::CommandOutput;

    #[test]
    fn a_quoted_name_cannot_leave_its_literal() {
        assert_eq!(quote("it's"), "'it''s'");
        assert_eq!(
            quote("a\u{2019}b\u{2018}"),
            "'a\u{2019}\u{2019}b\u{2018}\u{2018}'"
        );
        assert_eq!(quote("a\r\nb\u{2028}c"), "'abc'");
        assert_eq!(quote("x\u{201B}; calc"), "'x\u{201B}\u{201B}; calc'");
    }

    type Call = (String, Vec<String>, String, Vec<(String, String)>);

    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<Call>>,
    }

    impl CommandRunner for Recorder {
        fn run(&self, _program: &str, _args: &[String]) -> io::Result<CommandOutput> {
            panic!("the script must go through standard input");
        }

        fn run_with_input_env(
            &self,
            program: &str,
            args: &[String],
            input: &str,
            env: &[(&str, String)],
        ) -> io::Result<CommandOutput> {
            self.calls.lock().expect("lock").push((
                program.to_owned(),
                args.to_vec(),
                input.to_owned(),
                env.iter()
                    .map(|(name, value)| ((*name).to_owned(), value.clone()))
                    .collect(),
            ));
            Ok(CommandOutput {
                success: true,
                stdout: format!("{DONE_MARKER}\n"),
                stderr: String::new(),
            })
        }
    }

    fn domains() -> Domains {
        Domains {
            search: vec![String::from("latchet.internal")],
            route: vec![
                String::from("latchet.internal"),
                String::from("64.100.in-addr.arpa"),
            ],
            all_domains: false,
        }
    }

    #[test]
    fn the_rule_lists_each_domain_and_its_subdomains() {
        let script = write_script("latchet0", "", Ipv4Addr::new(100, 127, 255, 53), &domains());
        assert!(script.contains(
            "$names = @('.latchet.internal','latchet.internal','.64.100.in-addr.arpa','64.100.in-addr.arpa')"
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
            all_domains: false,
        };
        let script = write_script("latchet0", "", Ipv4Addr::new(100, 127, 255, 53), &hostile);
        assert!(!script.contains("Remove-Item"));
        assert!(!script.contains("bad"));
        assert!(script.contains("'ok.internal'"));
        assert!(script.contains("-ResetConnectionSpecificSuffix"));
    }

    #[test]
    fn the_adapter_alias_is_quoted() {
        let script = remove_script("", Some("it's 2"));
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
        assert!(calls[0].2.contains("Add-DnsClientNrptRule"));
        let reverted = calls[1].2.clone();
        assert!(reverted.contains("Remove-DnsClientNrptRule"));
        assert!(!reverted.contains("Add-DnsClientNrptRule"));
    }

    /// A daemon removes the rules of its own instance and of an older version,
    /// and treats the rules of another instance as foreign ones.
    #[test]
    fn rules_of_another_instance_are_neither_removed_nor_replaced() {
        let script = write_script(
            "latchet0",
            "aaaaaaaa",
            Ipv4Addr::new(100, 127, 255, 53),
            &domains(),
        );
        let own = "latchet[aaaaaaaa]: managed rule, removed when latchet stops";
        assert!(script.contains(&format!(
            "Where-Object {{ $_.Comment -eq '{own}' -or $_.Comment -eq '{RULE_COMMENT}' }} | Remove-DnsClientNrptRule"
        )));
        assert!(script.contains(&format!(
            "$_.Comment -ne '{own}' -and $_.Comment -ne '{RULE_COMMENT}'"
        )));
        assert!(script.contains(&format!("-Comment '{own}'")));
        assert!(!script.contains("bbbbbbbb"));
    }

    #[test]
    fn stale_rules_are_found_by_their_comment() {
        let recorder = Recorder::default();
        remove_stale(&recorder, "powershell.exe").expect("remove");
        let calls = recorder.calls.lock().expect("lock");
        let script = calls[0].2.clone();
        assert!(script.contains(&format!("$_.Comment -eq '{RULE_COMMENT}'")));
        assert!(script.contains("StartsWith('latchet[')"));
        assert!(!script.contains("Set-DnsClient"));
    }

    /// A run that fell back removes only the rules with its own tag: not the
    /// rules of another daemon that may be running, not untagged ones.
    #[test]
    fn a_fallback_removes_only_the_rules_of_its_own_instance() {
        let script = stale_own_script("aaaaaaaa");
        let own = "latchet[aaaaaaaa]: managed rule, removed when latchet stops";
        assert!(script.contains(&format!("Where-Object Comment -eq '{own}'")));
        assert!(!script.contains(RULE_COMMENT));
        assert!(!script.contains("StartsWith"));
        assert!(!script.contains("-ne "));
        assert!(!script.contains("Set-DnsClient "));
        // Removal only runs when something matched.
        let removal = script.find("Remove-DnsClientNrptRule").expect("removal");
        let condition = script.find("if ($stale.Count -gt 0)").expect("condition");
        assert!(condition < removal);
        // A node without a tag shares it with every other such node.
        let recorder = Recorder::default();
        assert!(!remove_stale_own(&recorder, "powershell.exe", "").expect("nothing"));
        assert!(recorder.calls.lock().expect("lock").is_empty());
    }

    #[test]
    fn a_fallback_reports_whether_it_found_rules_to_remove() {
        struct Says(&'static str);
        impl CommandRunner for Says {
            fn run(&self, _: &str, _: &[String]) -> io::Result<CommandOutput> {
                unreachable!()
            }
            fn run_with_input_env(
                &self,
                _: &str,
                _: &[String],
                _: &str,
                _: &[(&str, String)],
            ) -> io::Result<CommandOutput> {
                Ok(CommandOutput {
                    success: true,
                    stdout: String::from(self.0),
                    stderr: String::new(),
                })
            }
        }
        let found = Says("latchet-removed\r\nlatchet-done\r\n");
        assert!(remove_stale_own(&found, "powershell.exe", "aaaaaaaa").expect("ran"));
        let none = Says("latchet-done\r\n");
        assert!(!remove_stale_own(&none, "powershell.exe", "aaaaaaaa").expect("ran"));
        let unfinished = Says("latchet-removed\r\n");
        assert!(remove_stale_own(&unfinished, "powershell.exe", "aaaaaaaa").is_err());
    }

    #[test]
    fn the_script_goes_in_through_standard_input_with_a_system_only_module_path() {
        let recorder = Recorder::default();
        remove_stale(&recorder, "powershell.exe").expect("remove");
        let calls = recorder.calls.lock().expect("lock");
        let (_, args, script, env) = &calls[0];
        assert_eq!(args.last().map(String::as_str), Some("-"));
        assert!(args.contains(&String::from("-Command")));
        assert!(!args.iter().any(|arg| arg == "-EncodedCommand"));
        // The module comes from System32 by its full path, before any cmdlet.
        let import = script.find("Import-Module -Name '").expect("import");
        assert!(script.contains(r"WindowsPowerShell\v1.0\Modules\DnsClient\DnsClient.psd1"));
        assert!(import < script.find("Get-DnsClientNrptRule").expect("cmdlet"));
        let (name, value) = &env[0];
        assert_eq!(name, "PSModulePath");
        assert!(value.ends_with(r"WindowsPowerShell\v1.0\Modules"));
        assert!(!value.contains(';'));
    }

    #[test]
    fn every_script_is_one_line_because_powershell_runs_standard_input_line_by_line() {
        let write = write_script("latchet0", "", Ipv4Addr::new(100, 127, 255, 53), &domains());
        let remove = remove_script("", Some("latchet0"));
        for script in [write, remove, remove_script("", None)] {
            assert_eq!(script.matches('\n').count(), 1, "{script}");
            assert!(script.ends_with("exit 0\n"));
            assert!(script.starts_with("try { $ErrorActionPreference = 'Stop';"));
        }
    }

    #[test]
    fn a_thousand_long_domains_do_not_grow_the_command_line() {
        let route: Vec<String> = (0..1024)
            .map(|index| {
                let label = format!("{index:04}{}", "a".repeat(59));
                format!("{label}.{label}.{}.example", "b".repeat(55))
            })
            .collect();
        assert!(route.iter().all(|name| crate::tun::valid_host_name(name)));
        let big = Domains {
            search: vec![String::from("latchet.internal")],
            route,
            all_domains: false,
        };
        let recorder = Arc::new(Recorder::default());
        let rules = NrptRules::new("latchet0", "powershell.exe", recorder.clone());
        assert!(rules
            .write(Ipv4Addr::new(100, 127, 255, 53), &big)
            .expect("write"));
        let calls = recorder.calls.lock().expect("lock");
        let (program, args, script, _) = &calls[0];
        // CreateProcess takes 32767 characters, cmd.exe 8191.
        let line: usize = program.len() + args.iter().map(|arg| arg.len() + 1).sum::<usize>();
        assert!(line < 1024, "command line of {line} characters");
        // The names themselves are in the script, up to the cap.
        assert!(script.len() > 32767);
        assert!(script.contains(&"b".repeat(55)));
    }

    #[test]
    fn a_run_without_the_done_marker_is_a_failure_whatever_the_exit_code() {
        struct Silent;
        impl CommandRunner for Silent {
            fn run(&self, _: &str, _: &[String]) -> io::Result<CommandOutput> {
                unreachable!()
            }
            fn run_with_input_env(
                &self,
                _: &str,
                _: &[String],
                _: &str,
                _: &[(&str, String)],
            ) -> io::Result<CommandOutput> {
                Ok(CommandOutput {
                    success: true,
                    stdout: String::from("some other output\n"),
                    stderr: String::new(),
                })
            }
        }
        assert!(remove_stale(&Silent, "powershell.exe").is_err());
    }

    #[test]
    fn every_script_prints_the_marker_last_inside_the_try() {
        let script = remove_script("", None);
        assert!(script.contains(&format!(
            "; [Console]::Out.WriteLine('{DONE_MARKER}') }} catch"
        )));
    }

    /// A rule of another program for the network's namespace is read before
    /// ours is removed, and our rule is only added when none of them covers
    /// it. Only rules with our comment are ever removed.
    #[test]
    fn the_script_leaves_other_rules_alone_and_adds_ours_only_when_free() {
        let script = write_script("latchet0", "", Ipv4Addr::new(100, 127, 255, 53), &domains());
        let foreign = script.find("$_.Comment -ne '").expect("foreign read");
        let removed = script.find("Remove-DnsClientNrptRule").expect("remove");
        let added = script.find("Add-DnsClientNrptRule").expect("add");
        assert!(foreign < removed && removed < added);
        assert!(script.contains("$names = @('.latchet.internal','latchet.internal',"));
        assert!(script.contains("$taken -notcontains $_.TrimStart('.')"));
        assert!(script.contains(
            "if ($free.Count -gt 0 -and $policy.Count -eq 0) { Add-DnsClientNrptRule -Namespace $free"
        ));
        // The removal filter is the comment of our rule and nothing else.
        let removal = remove_rules("");
        assert!(removal.contains(&format!("Where-Object Comment -eq '{RULE_COMMENT}'")));
        assert_eq!(script.matches("Remove-DnsClientNrptRule").count(), 1);
    }

    #[test]
    fn rules_of_other_programs_are_reported_from_the_script_output() {
        struct Foreign;
        impl CommandRunner for Foreign {
            fn run(&self, _: &str, _: &[String]) -> io::Result<CommandOutput> {
                unreachable!()
            }
            fn run_with_input_env(
                &self,
                _: &str,
                _: &[String],
                _: &str,
                _: &[(&str, String)],
            ) -> io::Result<CommandOutput> {
                Ok(CommandOutput {
                    success: true,
                    stdout: format!(
                        "latchet-conflict local latchet.internal\nlatchet-conflict policy\n{DONE_MARKER}\n"
                    ),
                    stderr: String::new(),
                })
            }
        }
        let rules = NrptRules::new("latchet0", "powershell.exe", Arc::new(Foreign));
        assert!(rules.conflicts().is_empty());
        rules
            .write(Ipv4Addr::new(100, 127, 255, 53), &domains())
            .expect("write");
        let found = rules.conflicts();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].place.contains("local settings"), "{found:?}");
        assert!(found[0].todo.contains("latchet.internal"), "{found:?}");
        assert!(found[1].place.contains("group policy"), "{found:?}");
    }

    #[test]
    fn no_conflict_is_reported_when_the_script_finds_none() {
        let recorder = Arc::new(Recorder::default());
        let rules = NrptRules::new("latchet0", "powershell.exe", recorder);
        rules
            .write(Ipv4Addr::new(100, 127, 255, 53), &domains())
            .expect("write");
        assert!(rules.conflicts().is_empty());
    }

    #[test]
    fn exit_mode_adds_catch_all_root_namespace_and_reverts_when_disabled() {
        let mut exit_domains = domains();
        exit_domains.all_domains = true;
        let dns = Ipv4Addr::new(100, 127, 255, 53);

        let exit_script = write_script("latchet0", "", dns, &exit_domains);
        assert!(exit_script.contains("$names = @('.',"), "{exit_script}");

        let split_script = write_script("latchet0", "", dns, &domains());
        assert!(!split_script.contains("$names = @('.',"), "{split_script}");
    }
}
