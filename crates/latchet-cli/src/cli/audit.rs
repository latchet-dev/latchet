//! Offline approval log verification subcommand (`latchet audit verify`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use latchet_proto::errors::ErrorObject;

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Check an exported approval log against the log key.
    Verify {
        /// The directory `latchet-server admin audit export --out DIR` wrote.
        dir: PathBuf,
        /// Public half of the log key, 64 lowercase hex characters.
        #[arg(long = "log-key", value_name = "HEX")]
        log_key: String,
        /// An earlier checkpoint file to check the append-only property against.
        #[arg(long, value_name = "FILE")]
        previous: Option<PathBuf>,
    },
}

pub(super) fn run_audit_command(
    json: bool,
    command: AuditCommand,
) -> Result<ExitCode, ErrorObject> {
    match command {
        AuditCommand::Verify {
            dir,
            log_key,
            previous,
        } => {
            let report = crate::audit::verify(&dir, &log_key, previous.as_deref())?;
            let hex_of = |bytes: &[u8]| -> String {
                bytes.iter().map(|byte| format!("{byte:02x}")).collect()
            };
            if json {
                let mut value = serde_json::json!({
                    "ok": true,
                    "origin": report.origin,
                    "size": report.size,
                    "root": hex_of(&report.root),
                });
                if let Some(older) = &report.previous {
                    value["previous"] = serde_json::json!({
                        "size": older.size,
                        "root": hex_of(&older.root),
                        "consistent": true,
                    });
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())
                );
            } else {
                println!("verified {} approval log entries", report.size);
                println!("origin: {}", report.origin);
                println!("root: {}", hex_of(&report.root));
                if let Some(older) = &report.previous {
                    println!(
                        "previous checkpoint: {} entries, consistent with this log",
                        older.size
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
