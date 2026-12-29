//! Shell completion generation (`latchet completion <shell>`).

use latchet_proto::naming;

/// Target shell for `latchet completion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum CompletionShell {
    /// Bourne Again SHell.
    Bash,
    /// Z shell.
    Zsh,
    /// Friendly Interactive SHell.
    Fish,
    /// PowerShell.
    #[value(name = "powershell")]
    PowerShell,
}

impl CompletionShell {
    fn into_clap_shell(self) -> clap_complete::Shell {
        match self {
            Self::Bash => clap_complete::Shell::Bash,
            Self::Zsh => clap_complete::Shell::Zsh,
            Self::Fish => clap_complete::Shell::Fish,
            Self::PowerShell => clap_complete::Shell::PowerShell,
        }
    }
}

/// Copies a `clap::Command` tree without hidden arguments or subcommands so
/// `clap_complete` does not emit internal flags or the hidden global `--join`.
pub(super) fn strip_hidden_args(cmd: &clap::Command) -> clap::Command {
    let mut out = clap::Command::new(cmd.get_name().to_owned())
        .visible_aliases(cmd.get_visible_aliases().map(str::to_owned));
    if let Some(about) = cmd.get_about() {
        out = out.about(about.to_string());
    }
    if let Some(version) = cmd.get_version() {
        out = out.version(version.to_owned());
    }
    for arg in cmd.get_arguments().filter(|arg| !arg.is_hide_set()) {
        // Drop conflicts referencing stripped hidden args so clap's conflict
        // lookup (used by zsh completion) does not panic on unknown ids.
        let visible_conflicts: Vec<clap::Id> = cmd
            .get_arg_conflicts_with(arg)
            .into_iter()
            .filter(|other| !other.is_hide_set())
            .map(|other| other.get_id().clone())
            .collect();
        out = out.arg(
            arg.clone()
                .conflicts_with(clap::builder::Resettable::Reset)
                .conflicts_with_all(visible_conflicts),
        );
    }
    for sub in cmd.get_subcommands().filter(|sub| !sub.is_hide_set()) {
        out = out.subcommand(strip_hidden_args(sub));
    }
    out
}

pub(super) fn render_completion(shell: CompletionShell) -> Vec<u8> {
    let mut cmd = strip_hidden_args(&super::cli_command());
    let mut buf = Vec::new();
    clap_complete::generate(
        shell.into_clap_shell(),
        &mut cmd,
        naming::BINARY_NAME,
        &mut buf,
    );
    buf
}

pub(super) fn write_completion(
    shell: CompletionShell,
    out: &mut impl std::io::Write,
) -> std::io::Result<()> {
    let bytes = render_completion(shell);
    match out.write_all(&bytes).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}
