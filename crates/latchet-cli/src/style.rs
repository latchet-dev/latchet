// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Zero-dependency TTY styling for interactive CLI output.
//!
//! Uses standard 16-color SGR escape codes so output adapts to both light and
//! dark terminal themes. Color is decided independently for `stdout` and
//! `stderr` based on `IsTerminal` and the standard environment variables
//! `NO_COLOR`, `CLICOLOR_FORCE`, `CLICOLOR`, and `TERM`.

use std::ffi::OsStr;
use std::io::IsTerminal as _;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const BOLD_RED: &str = "\x1b[1;31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const CYAN: &str = "\x1b[36m";

/// Semantic terminal styling state for a single output stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Style {
    enabled: bool,
}

impl Style {
    /// Returns a `Style` configured for `stdout`.
    pub(crate) fn stdout() -> Self {
        Self {
            enabled: stream_color_enabled(
                std::io::stdout().is_terminal(),
                crate::sys::terminal::enable_stdout_ansi,
            ),
        }
    }

    /// Returns a `Style` configured for `stderr`.
    pub(crate) fn stderr() -> Self {
        Self {
            enabled: stream_color_enabled(
                std::io::stderr().is_terminal(),
                crate::sys::terminal::enable_stderr_ansi,
            ),
        }
    }

    /// Returns a `Style` that emits no ANSI escape sequences.
    #[cfg(test)]
    pub(crate) const fn plain() -> Self {
        Self { enabled: false }
    }

    /// Returns a `Style` that always emits ANSI escape sequences.
    #[cfg(test)]
    pub(crate) const fn styled() -> Self {
        Self { enabled: true }
    }

    /// Wraps `text` in bold emphasis.
    pub(crate) fn bold(self, text: &str) -> String {
        self.wrap(BOLD, text)
    }

    /// Wraps `text` in dim emphasis for secondary metadata.
    pub(crate) fn dim(self, text: &str) -> String {
        self.wrap(DIM, text)
    }

    /// Wraps `text` in bold red for errors, failures, and critical alerts.
    pub(crate) fn error(self, text: &str) -> String {
        self.wrap(BOLD_RED, text)
    }

    /// Wraps `text` in standard red for negative states such as offline peers.
    pub(crate) fn red(self, text: &str) -> String {
        self.wrap(RED, text)
    }

    /// Wraps `text` in yellow for warnings, notices, conflicts, and paused states.
    pub(crate) fn warn(self, text: &str) -> String {
        self.wrap(YELLOW, text)
    }

    /// Wraps `text` in green for healthy, reachable, or verified states.
    pub(crate) fn ok(self, text: &str) -> String {
        self.wrap(GREEN, text)
    }

    /// Wraps `text` in cyan for hints and informational highlights.
    pub(crate) fn info(self, text: &str) -> String {
        self.wrap(CYAN, text)
    }

    /// Left-aligns `text` to `width` visible characters and styles only `text`
    /// so ANSI escape sequences do not disturb column alignment.
    pub(crate) fn pad_left(
        self,
        text: &str,
        width: usize,
        styler: impl FnOnce(Self, &str) -> String,
    ) -> String {
        let pad = width.saturating_sub(text.chars().count());
        let styled = styler(self, text);
        if pad == 0 {
            return styled;
        }
        let mut out = String::with_capacity(styled.len() + pad);
        out.push_str(&styled);
        for _ in 0..pad {
            out.push(' ');
        }
        out
    }

    /// Right-aligns `text` to `width` visible characters and styles only `text`
    /// so ANSI escape sequences do not disturb column alignment.
    pub(crate) fn pad_right(
        self,
        text: &str,
        width: usize,
        styler: impl FnOnce(Self, &str) -> String,
    ) -> String {
        let pad = width.saturating_sub(text.chars().count());
        let styled = styler(self, text);
        if pad == 0 {
            return styled;
        }
        let mut out = String::with_capacity(styled.len() + pad);
        for _ in 0..pad {
            out.push(' ');
        }
        out.push_str(&styled);
        out
    }

    fn wrap(self, code: &str, text: &str) -> String {
        if !self.enabled || text.is_empty() {
            return text.to_owned();
        }
        let mut out = String::with_capacity(code.len() + text.len() + RESET.len());
        out.push_str(code);
        out.push_str(text);
        out.push_str(RESET);
        out
    }
}

fn stream_color_enabled(is_tty: bool, enable_ansi: impl FnOnce() -> bool) -> bool {
    let no_color = std::env::var_os("NO_COLOR");
    let clicolor_force = std::env::var_os("CLICOLOR_FORCE");
    let clicolor = std::env::var_os("CLICOLOR");
    let term = std::env::var_os("TERM");
    stream_color_enabled_with(
        is_tty,
        no_color.as_deref(),
        clicolor_force.as_deref(),
        clicolor.as_deref(),
        term.as_deref(),
        enable_ansi,
    )
}

fn stream_color_enabled_with(
    is_tty: bool,
    no_color: Option<&OsStr>,
    clicolor_force: Option<&OsStr>,
    clicolor: Option<&OsStr>,
    term: Option<&OsStr>,
    enable_ansi: impl FnOnce() -> bool,
) -> bool {
    if !color_enabled_with(is_tty, no_color, clicolor_force, clicolor, term) {
        return false;
    }
    if is_tty {
        return enable_ansi();
    }
    true
}

/// Evaluates color support from TTY state and standard environment variables.
///
/// Precedence:
/// 1. Non-empty `NO_COLOR` disables color unconditionally.
/// 2. Non-empty `CLICOLOR_FORCE` other than `"0"` enables color even when piped.
/// 3. `CLICOLOR=0` disables color.
/// 4. `TERM=dumb` disables color.
/// 5. Otherwise, color follows whether the stream is a terminal.
fn color_enabled_with(
    is_tty: bool,
    no_color: Option<&OsStr>,
    clicolor_force: Option<&OsStr>,
    clicolor: Option<&OsStr>,
    term: Option<&OsStr>,
) -> bool {
    if no_color.is_some_and(|value| !value.is_empty()) {
        return false;
    }
    if clicolor_force.is_some_and(|value| !value.is_empty() && value != OsStr::new("0")) {
        return true;
    }
    if clicolor == Some(OsStr::new("0")) {
        return false;
    }
    if term.is_some_and(|value| value.eq_ignore_ascii_case("dumb")) {
        return false;
    }
    is_tty
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(value: &str) -> Option<&OsStr> {
        Some(OsStr::new(value))
    }

    #[test]
    fn env_precedence_respects_no_color_clicolor_force_clicolor_term_and_tty() {
        // Default follows TTY state.
        assert!(color_enabled_with(true, None, None, None, None));
        assert!(!color_enabled_with(false, None, None, None, None));

        // Non-empty NO_COLOR disables color even on a TTY or with CLICOLOR_FORCE=1.
        assert!(!color_enabled_with(true, os("1"), None, None, None));
        assert!(!color_enabled_with(true, os("1"), os("1"), None, None));
        assert!(!color_enabled_with(false, os("1"), os("1"), None, None));

        // Empty NO_COLOR does not disable color per no-color.org.
        assert!(color_enabled_with(true, os(""), None, None, None));
        assert!(color_enabled_with(false, os(""), os("1"), None, None));

        // CLICOLOR_FORCE=1 enables color even when piped, CLICOLOR=0, or TERM=dumb.
        assert!(color_enabled_with(false, None, os("1"), None, None));
        assert!(color_enabled_with(
            false,
            None,
            os("1"),
            os("0"),
            os("dumb")
        ));

        // CLICOLOR_FORCE=0 or empty does not force color.
        assert!(!color_enabled_with(false, None, os("0"), None, None));
        assert!(!color_enabled_with(false, None, os(""), None, None));

        // CLICOLOR=0 disables color on a TTY; CLICOLOR=1 leaves TTY enabled.
        assert!(!color_enabled_with(true, None, None, os("0"), None));
        assert!(color_enabled_with(true, None, None, os("1"), None));
        assert!(!color_enabled_with(false, None, None, os("1"), None));

        // TERM=dumb disables color on a TTY; standard terminals stay enabled.
        assert!(!color_enabled_with(true, None, None, None, os("dumb")));
        assert!(!color_enabled_with(true, None, None, None, os("DUMB")));
        assert!(color_enabled_with(
            true,
            None,
            None,
            None,
            os("xterm-256color")
        ));
    }

    #[test]
    fn failing_ansi_enable_disables_color_on_tty_without_affecting_pipes() {
        // When virtual terminal processing cannot be enabled on a TTY, fall back to no color.
        assert!(!stream_color_enabled_with(
            true,
            None,
            None,
            None,
            None,
            || false
        ));
        assert!(!stream_color_enabled_with(
            true,
            None,
            os("1"),
            None,
            None,
            || false
        ));
        assert!(stream_color_enabled_with(
            true,
            None,
            None,
            None,
            None,
            || true
        ));

        // When color is already disabled by env or non-TTY, enable_ansi is not called.
        assert!(!stream_color_enabled_with(
            true,
            os("1"),
            None,
            None,
            None,
            || panic!("enable_ansi should not be called when NO_COLOR is set")
        ));
        assert!(!stream_color_enabled_with(
            false,
            None,
            None,
            None,
            None,
            || panic!("enable_ansi should not be called for pipes")
        ));

        // Forced color on a pipe does not require enabling a console mode.
        assert!(stream_color_enabled_with(
            false,
            None,
            os("1"),
            None,
            None,
            || panic!("enable_ansi should not be called for piped CLICOLOR_FORCE")
        ));
    }

    #[test]
    fn plain_style_emits_no_escape_sequences() {
        let style = Style::plain();
        assert_eq!(style.bold("NAME"), "NAME");
        assert_eq!(style.dim("docs:"), "docs:");
        assert_eq!(style.error("fail"), "fail");
        assert_eq!(style.red("no"), "no");
        assert_eq!(style.warn("warn"), "warn");
        assert_eq!(style.ok("ok"), "ok");
        assert_eq!(style.info("hint:"), "hint:");
    }

    #[test]
    fn styled_emits_standard_16_color_sgr_codes() {
        let style = Style::styled();
        assert_eq!(style.bold("NAME"), "\x1b[1mNAME\x1b[0m");
        assert_eq!(style.dim("docs:"), "\x1b[2mdocs:\x1b[0m");
        assert_eq!(style.error("fail"), "\x1b[1;31mfail\x1b[0m");
        assert_eq!(style.red("no"), "\x1b[31mno\x1b[0m");
        assert_eq!(style.warn("warn"), "\x1b[33mwarn\x1b[0m");
        assert_eq!(style.ok("ok"), "\x1b[32mok\x1b[0m");
        assert_eq!(style.info("hint:"), "\x1b[36mhint:\x1b[0m");
        assert_eq!(style.bold(""), "");
    }

    #[test]
    fn pad_left_and_pad_right_preserve_visible_column_alignment() {
        let plain = Style::plain();
        let styled = Style::styled();

        assert_eq!(plain.pad_left("ok", 4, Style::ok), "ok  ");
        assert_eq!(styled.pad_left("ok", 4, Style::ok), "\x1b[32mok\x1b[0m  ");
        assert_eq!(
            styled.pad_left("fail", 4, Style::error),
            "\x1b[1;31mfail\x1b[0m"
        );
        assert_eq!(
            styled.pad_left("paused", 8, Style::warn),
            "\x1b[33mpaused\x1b[0m  "
        );
        assert_eq!(
            styled.pad_left("yes", 8, Style::ok),
            "\x1b[32myes\x1b[0m     "
        );
        assert_eq!(plain.pad_right("RTT", 4, Style::bold), " RTT");
        assert_eq!(
            styled.pad_right("RTT", 4, Style::bold),
            " \x1b[1mRTT\x1b[0m"
        );
        assert_eq!(
            styled.pad_right("1234ms", 4, Style::dim),
            "\x1b[2m1234ms\x1b[0m"
        );
    }
}
