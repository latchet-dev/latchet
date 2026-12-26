//! Transient single-line progress spinner written to interactive `stderr`.
//!
//! Long-running CLI commands use [`Progress`] to show the active stage and
//! elapsed seconds without touching `stdout`, `--json` output, or redirected
//! streams. The first frame is delayed so fast operations finish without
//! flicker, and the active line is cleared automatically on completion, error,
//! or interrupt.

use std::io::{self, IsTerminal, Write};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Delay before rendering the first spinner frame so fast commands stay quiet.
pub(crate) const INITIAL_DELAY: Duration = Duration::from_millis(250);

/// Animation refresh period once the spinner is visible.
pub(crate) const TICK_INTERVAL: Duration = Duration::from_millis(100);

const UNICODE_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const ASCII_FRAMES: &[&str] = &["-", "\\", "|", "/"];

/// Tracks the currently active production `stderr` spinner so an interrupt
/// signal handler can clear the terminal line even while a blocking operation
/// (such as `curl` or a service start) is in flight on another thread.
static ACTIVE: Mutex<Option<Weak<Inner>>> = Mutex::new(None);

struct Shared {
    message: String,
    stopped: bool,
    last_width: usize,
    writer: Box<dyn Write + Send>,
}

struct Inner {
    state: Mutex<Shared>,
    wake: Condvar,
}

struct Running {
    inner: Arc<Inner>,
    handle: Option<JoinHandle<()>>,
    registered: bool,
}

/// RAII guard for a transient single-line spinner on `stderr`.
///
/// When disabled (for `--json`, non-TTY `stderr`, or `TERM=dumb`), every method
/// is a no-op and zero bytes are written.
pub struct Progress {
    running: Option<Running>,
}

impl Progress {
    /// Returns a no-op progress reporter that never writes anything.
    pub fn disabled() -> Self {
        Self { running: None }
    }

    /// Starts a progress spinner on `stderr` when interactive output is
    /// appropriate (`!json`, `stderr` is a TTY, and `TERM` is not `dumb`).
    pub fn start(json: bool, message: impl Into<String>) -> Self {
        let term = std::env::var("TERM").ok();
        if !should_enable(json, io::stderr().is_terminal(), term.as_deref()) {
            return Self::disabled();
        }
        let no_color = std::env::var("NO_COLOR").ok();
        let locale = current_locale();
        let ascii = use_ascii_frames(no_color.as_deref(), term.as_deref(), locale.as_deref());
        Self::spawn(
            Box::new(io::stderr()),
            message.into(),
            INITIAL_DELAY,
            TICK_INTERVAL,
            ascii,
            true,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_writer<W: Write + Send + 'static>(
        writer: W,
        message: impl Into<String>,
        initial_delay: Duration,
        tick_interval: Duration,
        ascii: bool,
    ) -> Self {
        Self::spawn(
            Box::new(writer),
            message.into(),
            initial_delay,
            tick_interval,
            ascii,
            false,
        )
    }

    fn spawn(
        writer: Box<dyn Write + Send>,
        message: String,
        initial_delay: Duration,
        tick_interval: Duration,
        ascii: bool,
        register_active: bool,
    ) -> Self {
        let inner = Arc::new(Inner {
            state: Mutex::new(Shared {
                message,
                stopped: false,
                last_width: 0,
                writer,
            }),
            wake: Condvar::new(),
        });
        if register_active {
            let mut slot = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
            *slot = Some(Arc::downgrade(&inner));
        }
        let thread_inner = Arc::clone(&inner);
        let frames = if ascii { ASCII_FRAMES } else { UNICODE_FRAMES };
        let handle = thread::Builder::new()
            .name(String::from("latchet-progress"))
            .spawn(move || run_loop(&thread_inner, initial_delay, tick_interval, frames))
            .ok();
        if handle.is_none() {
            if register_active {
                unregister_active(&inner);
            }
            return Self::disabled();
        }
        Self {
            running: Some(Running {
                inner,
                handle,
                registered: register_active,
            }),
        }
    }

    /// Updates the active stage label shown beside the spinner.
    pub fn set_message(&self, message: impl Into<String>) {
        let Some(running) = &self.running else {
            return;
        };
        let mut state = running
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if state.stopped {
            return;
        }
        state.message = message.into();
        running.inner.wake.notify_all();
    }

    /// Stops the spinner and clears the active `stderr` line before returning.
    pub fn finish(self) {
        drop(self);
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        let Some(mut running) = self.running.take() else {
            return;
        };
        stop_and_clear(&running.inner);
        if let Some(handle) = running.handle.take() {
            let _ = handle.join();
        }
        if running.registered {
            unregister_active(&running.inner);
        }
    }
}

/// Immediately stops and clears the active production spinner, if any.
///
/// Called from interrupt signal handlers so `stderr` is left clean even if the
/// command is blocked inside a synchronous subprocess or blocking task.
pub fn clear_active() {
    let active = {
        let mut slot = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        slot.take().and_then(|weak| weak.upgrade())
    };
    if let Some(inner) = active {
        stop_and_clear(&inner);
    }
}

fn unregister_active(inner: &Arc<Inner>) {
    let mut slot = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = slot.as_ref() {
        if existing.ptr_eq(&Arc::downgrade(inner)) {
            *slot = None;
        }
    }
}

fn stop_and_clear(inner: &Inner) {
    let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
    state.stopped = true;
    clear_line(&mut state);
    inner.wake.notify_all();
}

fn clear_line(state: &mut Shared) {
    if state.last_width == 0 {
        return;
    }
    let width = state.last_width;
    let _ = write!(state.writer, "\r{:width$}\r", "");
    let _ = state.writer.flush();
    state.last_width = 0;
}

fn run_loop(inner: &Inner, initial_delay: Duration, tick_interval: Duration, frames: &[&str]) {
    let started = Instant::now();
    let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());

    // Wait out the initial delay before drawing anything so fast operations
    // produce zero bytes and no flicker.
    loop {
        if state.stopped {
            return;
        }
        let elapsed = started.elapsed();
        if elapsed >= initial_delay {
            break;
        }
        let remaining = initial_delay - elapsed;
        let (guard, _) = inner
            .wake
            .wait_timeout(state, remaining)
            .unwrap_or_else(|e| e.into_inner());
        state = guard;
    }

    let mut frame_index = 0usize;
    loop {
        if state.stopped {
            clear_line(&mut state);
            return;
        }
        let frame = frames[frame_index % frames.len()];
        frame_index = frame_index.wrapping_add(1);
        let secs = started.elapsed().as_secs();
        let line = format!("{frame} {} ({secs}s)", state.message);
        let width = line.chars().count();
        let pad = state.last_width.saturating_sub(width);
        let _ = write!(state.writer, "\r{line}{:pad$}", "");
        let _ = state.writer.flush();
        state.last_width = width;

        let (guard, _) = inner
            .wake
            .wait_timeout(state, tick_interval)
            .unwrap_or_else(|e| e.into_inner());
        state = guard;
    }
}

/// Returns true when the spinner should be enabled for the given stream and
/// terminal environment.
pub(crate) fn should_enable(json: bool, stderr_is_terminal: bool, term: Option<&str>) -> bool {
    if json || !stderr_is_terminal {
        return false;
    }
    !term.is_some_and(|value| value.eq_ignore_ascii_case("dumb"))
}

/// Returns true when plain ASCII spinner frames should be used instead of
/// Unicode Braille frames.
pub(crate) fn use_ascii_frames(
    no_color: Option<&str>,
    term: Option<&str>,
    locale: Option<&str>,
) -> bool {
    if no_color.is_some_and(|value| !value.is_empty()) {
        return true;
    }
    if let Some(term) = term {
        let lower = term.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "vt100" | "vt102" | "vt220" | "linux" | "ansi" | "cons25"
        ) {
            return true;
        }
    }
    if let Some(locale) = locale {
        let upper = locale.to_ascii_uppercase();
        if matches!(upper.as_str(), "C" | "POSIX")
            || (!upper.contains("UTF-8") && !upper.contains("UTF8"))
        {
            return true;
        }
    }
    false
}

fn current_locale() -> Option<String> {
    for key in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Capture {
        fn text(&self) -> String {
            let bytes = self.0.lock().unwrap_or_else(|e| e.into_inner());
            String::from_utf8_lossy(&bytes).into_owned()
        }

        fn bytes(&self) -> Vec<u8> {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
    }

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn gating_requires_tty_non_json_and_non_dumb_term() {
        assert!(should_enable(false, true, Some("xterm-256color")));
        assert!(should_enable(false, true, None));
        assert!(!should_enable(true, true, Some("xterm-256color")));
        assert!(!should_enable(false, false, Some("xterm-256color")));
        assert!(!should_enable(false, true, Some("dumb")));
        assert!(!should_enable(false, true, Some("DUMB")));
    }

    #[test]
    fn ascii_frames_selected_for_no_color_and_constrained_terminals() {
        assert!(!use_ascii_frames(
            None,
            Some("xterm-256color"),
            Some("en_US.UTF-8")
        ));
        assert!(!use_ascii_frames(
            Some(""),
            Some("xterm-256color"),
            Some("C.UTF-8")
        ));
        assert!(!use_ascii_frames(None, None, None));
        assert!(use_ascii_frames(
            Some("1"),
            Some("xterm-256color"),
            Some("en_US.UTF-8")
        ));
        assert!(use_ascii_frames(None, Some("vt100"), Some("en_US.UTF-8")));
        assert!(use_ascii_frames(None, Some("linux"), Some("en_US.UTF-8")));
        assert!(use_ascii_frames(None, Some("xterm"), Some("C")));
        assert!(use_ascii_frames(None, Some("xterm"), Some("POSIX")));
        assert!(use_ascii_frames(
            None,
            Some("xterm"),
            Some("en_US.ISO-8859-1")
        ));
    }

    #[test]
    fn fast_operation_before_delay_threshold_writes_zero_bytes() {
        let capture = Capture::default();
        let progress = Progress::with_writer(
            capture.clone(),
            "Probing relays...",
            Duration::from_millis(250),
            Duration::from_millis(20),
            true,
        );
        progress.set_message("Still fast...");
        thread::sleep(Duration::from_millis(30));
        progress.finish();
        assert!(
            capture.bytes().is_empty(),
            "expected zero bytes before delay threshold, got {:?}",
            capture.text()
        );
    }

    #[test]
    fn slow_operation_renders_stage_updates_and_clears_on_drop() {
        let capture = Capture::default();
        {
            let progress = Progress::with_writer(
                capture.clone(),
                "Starting standalone node...",
                Duration::from_millis(20),
                Duration::from_millis(15),
                true,
            );
            thread::sleep(Duration::from_millis(60));
            progress.set_message("Probing relays...");
            thread::sleep(Duration::from_millis(50));
        }

        let bytes = capture.bytes();
        let text = capture.text();
        assert!(
            !bytes.contains(&0x1b),
            "spinner must not emit ANSI escape codes: {text:?}"
        );
        assert!(
            text.contains("Starting standalone node... (0s)"),
            "expected initial stage in output: {text:?}"
        );
        assert!(
            text.contains("Probing relays... (0s)"),
            "expected updated stage in output: {text:?}"
        );
        // The final write on drop must clear the line cleanly: \r<spaces>\r.
        assert!(
            text.ends_with('\r'),
            "expected trailing carriage return after clear: {text:?}"
        );
        let without_last_cr = &text[..text.len() - 1];
        let last_segment = without_last_cr
            .rsplit('\r')
            .next()
            .expect("at least one carriage return");
        assert!(
            !last_segment.is_empty() && last_segment.bytes().all(|b| b == b' '),
            "expected final clear segment to be spaces only, got {last_segment:?}"
        );
    }

    #[test]
    fn unicode_frames_render_when_ascii_is_false() {
        let capture = Capture::default();
        {
            let _progress = Progress::with_writer(
                capture.clone(),
                "Restarting daemon...",
                Duration::from_millis(15),
                Duration::from_millis(15),
                false,
            );
            thread::sleep(Duration::from_millis(50));
        }
        let text = capture.text();
        assert!(
            UNICODE_FRAMES.iter().any(|frame| text.contains(frame)),
            "expected a Unicode spinner frame in output: {text:?}"
        );
    }

    #[test]
    fn clear_active_stops_and_clears_running_spinner() {
        let capture = Capture::default();
        let progress = Progress::spawn(
            Box::new(capture.clone()),
            String::from("Fetching release checksums..."),
            Duration::from_millis(15),
            Duration::from_millis(15),
            true,
            true,
        );
        thread::sleep(Duration::from_millis(50));
        clear_active();
        let len_after_clear = capture.bytes().len();
        thread::sleep(Duration::from_millis(40));
        assert_eq!(
            capture.bytes().len(),
            len_after_clear,
            "spinner must not emit more bytes after clear_active()"
        );
        let text = capture.text();
        assert!(text.ends_with('\r'));
        let without_last_cr = &text[..text.len() - 1];
        let last_segment = without_last_cr.rsplit('\r').next().unwrap();
        assert!(!last_segment.is_empty() && last_segment.bytes().all(|b| b == b' '));
        drop(progress);
    }
}
