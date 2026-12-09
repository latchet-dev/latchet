//! A panic on request, compiled only with the `test-panic` feature, which no
//! release build enables. The lab uses it to check what a panic in the daemon
//! does: the process exits with status 101, leaves no crash dump, and the
//! service manager starts it again.
//!
//! The daemon panics in a spawned task, where a panic would otherwise end only
//! that task, as soon as a file named `test-panic` appears in its state
//! directory. The file is removed first, so the restarted daemon keeps running.

use std::path::PathBuf;
use std::time::Duration;

pub async fn watch(state_dir: PathBuf) {
    let trigger = state_dir.join("test-panic");
    loop {
        if std::fs::remove_file(&trigger).is_ok() {
            panic!("a test panic was requested through {}", trigger.display());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
