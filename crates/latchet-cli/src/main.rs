//! The `latchet` binary: argument parsing and dispatch live in `cli`.

fn main() -> std::process::ExitCode {
    latchet_cli::cli::main()
}
