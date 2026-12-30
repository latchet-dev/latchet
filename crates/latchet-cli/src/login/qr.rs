//! Terminal QR code rendering for `latchet login --qr`.
//!
//! Encodes the authorization link with low error correction so the grid stays
//! compact on 80-column SSH terminals, surrounded by a two-module light quiet
//! zone on every side.

use qrcodegen::{DataTooLong, QrCode, QrCodeEcc};

/// Number of light border modules drawn on each side of the QR code.
const QUIET_ZONE: i32 = 2;

/// Terminal format for `latchet login --qr`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum QrFormat {
    /// Compact UTF-8 half-blocks when the terminal supports UTF-8, ASCII otherwise.
    #[default]
    Auto,
    /// Plain ASCII characters (`##` and spaces).
    Ascii,
    /// Compact UTF-8 half-blocks (two rows per line).
    Small,
    /// Large UTF-8 full blocks (two columns per module).
    Large,
}

/// Reason a link could not be rendered as a QR code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrError {
    /// The link exceeds the maximum payload a QR code can encode.
    TooLong,
}

impl std::fmt::Display for QrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong => f.write_str("link is too long to encode as a QR code"),
        }
    }
}

impl std::error::Error for QrError {}

impl From<DataTooLong> for QrError {
    fn from(_: DataTooLong) -> Self {
        Self::TooLong
    }
}

/// Encodes `data` into a QR code and renders it for a terminal in `format`.
pub fn render(data: &str, format: QrFormat) -> Result<String, QrError> {
    let qr = QrCode::encode_text(data, QrCodeEcc::Low)?;
    let resolved = match format {
        QrFormat::Auto => resolve_auto(),
        explicit => explicit,
    };
    Ok(render_matrix(&qr, resolved))
}

/// Picks `Small` when the terminal environment supports UTF-8, else `Ascii`.
fn resolve_auto() -> QrFormat {
    let var = |name: &str| std::env::var(name).ok();
    resolve_auto_with(
        std::env::consts::OS,
        var("TERM").as_deref(),
        var("LC_ALL").as_deref(),
        var("LC_CTYPE").as_deref(),
        var("LANG").as_deref(),
        var("WT_SESSION").as_deref(),
        var("TERM_PROGRAM").as_deref(),
    )
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.is_empty())
}

fn resolve_auto_with(
    os: &str,
    term: Option<&str>,
    lc_all: Option<&str>,
    lc_ctype: Option<&str>,
    lang: Option<&str>,
    wt_session: Option<&str>,
    term_program: Option<&str>,
) -> QrFormat {
    if non_empty(term).is_some_and(|value| value.eq_ignore_ascii_case("dumb")) {
        return QrFormat::Ascii;
    }
    if let Some(locale) = non_empty(lc_all)
        .or_else(|| non_empty(lc_ctype))
        .or_else(|| non_empty(lang))
    {
        let lower = locale.to_ascii_lowercase();
        if lower.contains("utf-8") || lower.contains("utf8") {
            return QrFormat::Small;
        }
        return QrFormat::Ascii;
    }
    match os {
        "macos" => QrFormat::Small,
        "windows" if non_empty(wt_session).is_some() || non_empty(term_program).is_some() => {
            QrFormat::Small
        }
        _ => QrFormat::Ascii,
    }
}

fn render_matrix(qr: &QrCode, format: QrFormat) -> String {
    match format {
        QrFormat::Small | QrFormat::Auto => render_small(qr),
        QrFormat::Large => render_large(qr),
        QrFormat::Ascii => render_ascii(qr),
    }
}

fn module_at(qr: &QrCode, x: i32, y: i32) -> bool {
    let size = qr.size();
    if x < 0 || y < 0 || x >= size || y >= size {
        false
    } else {
        qr.get_module(x, y)
    }
}

/// Renders two module rows per terminal line using UTF-8 half-block glyphs.
fn render_small(qr: &QrCode) -> String {
    let size = qr.size();
    let min = -QUIET_ZONE;
    let max = size + QUIET_ZONE;
    let mut lines = Vec::with_capacity(((max - min + 1) / 2) as usize);
    let mut y = min;
    while y < max {
        let mut line = String::with_capacity((max - min) as usize * 3);
        for x in min..max {
            let top = module_at(qr, x, y);
            let bottom = if y + 1 < max {
                module_at(qr, x, y + 1)
            } else {
                false
            };
            let ch = match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            line.push(ch);
        }
        lines.push(line);
        y += 2;
    }
    lines.join("\n")
}

/// Renders one module row per terminal line using double-width UTF-8 full blocks.
fn render_large(qr: &QrCode) -> String {
    render_full_rows(qr, "██", "  ")
}

/// Renders one module row per terminal line using plain ASCII `##` and spaces.
fn render_ascii(qr: &QrCode) -> String {
    render_full_rows(qr, "##", "  ")
}

fn render_full_rows(qr: &QrCode, dark: &str, light: &str) -> String {
    let size = qr.size();
    let min = -QUIET_ZONE;
    let max = size + QUIET_ZONE;
    let mut lines = Vec::with_capacity((max - min) as usize);
    for y in min..max {
        let mut line = String::with_capacity((max - min) as usize * dark.len());
        for x in min..max {
            line.push_str(if module_at(qr, x, y) { dark } else { light });
        }
        lines.push(line);
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{render, resolve_auto_with, QrError, QrFormat, QUIET_ZONE};
    use qrcodegen::{QrCode, QrCodeEcc};

    const SAMPLE_URL: &str = "https://app.latchet.dev/device?code=BCDF-GHJK";

    #[test]
    fn small_format_uses_utf8_half_blocks_with_two_module_quiet_zone() {
        let qr = QrCode::encode_text(SAMPLE_URL, QrCodeEcc::Low).expect("encode");
        let total = (qr.size() + 2 * QUIET_ZONE) as usize;
        let rendered = render(SAMPLE_URL, QrFormat::Small).expect("render small");
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), total.div_ceil(2));
        for line in &lines {
            assert_eq!(line.chars().count(), total);
            assert!(line.chars().all(|c| matches!(c, '█' | '▀' | '▄' | ' ')));
        }
        // Top and bottom rows of the 2-module quiet zone are all spaces.
        assert!(lines[0].chars().all(|c| c == ' '));
        assert!(lines[lines.len() - 1].chars().all(|c| c == ' '));
        // Left and right 2-module quiet zones are spaces on every row.
        for line in &lines {
            let chars: Vec<char> = line.chars().collect();
            assert_eq!(&chars[..2], &[' ', ' ']);
            assert_eq!(&chars[chars.len() - 2..], &[' ', ' ']);
        }
    }

    #[test]
    fn large_format_uses_full_blocks_with_two_module_quiet_zone() {
        let qr = QrCode::encode_text(SAMPLE_URL, QrCodeEcc::Low).expect("encode");
        let total = (qr.size() + 2 * QUIET_ZONE) as usize;
        let rendered = render(SAMPLE_URL, QrFormat::Large).expect("render large");
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), total);
        for line in &lines {
            assert_eq!(line.chars().count(), total * 2);
            assert!(line.chars().all(|c| matches!(c, '█' | ' ')));
        }
        assert!(lines[0].chars().all(|c| c == ' '));
        assert!(lines[1].chars().all(|c| c == ' '));
        assert!(lines[total - 2].chars().all(|c| c == ' '));
        assert!(lines[total - 1].chars().all(|c| c == ' '));
    }

    #[test]
    fn ascii_format_uses_hashes_and_spaces_with_two_module_quiet_zone() {
        let qr = QrCode::encode_text(SAMPLE_URL, QrCodeEcc::Low).expect("encode");
        let total = (qr.size() + 2 * QUIET_ZONE) as usize;
        let rendered = render(SAMPLE_URL, QrFormat::Ascii).expect("render ascii");
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), total);
        for line in &lines {
            assert_eq!(line.len(), total * 2);
            assert!(line.bytes().all(|b| matches!(b, b'#' | b' ')));
        }
        assert!(lines[0].bytes().all(|b| b == b' '));
        assert!(lines[1].bytes().all(|b| b == b' '));
        assert!(lines[total - 2].bytes().all(|b| b == b' '));
        assert!(lines[total - 1].bytes().all(|b| b == b' '));
        // Top-left finder pattern starts at module (0, 0) -> row 2, column 4..18 ("##############").
        assert!(lines[2].starts_with("    ##############"));
    }

    #[test]
    fn auto_format_renders_valid_small_or_ascii_output() {
        let rendered = render(SAMPLE_URL, QrFormat::Auto).expect("render auto");
        let small = render(SAMPLE_URL, QrFormat::Small).expect("render small");
        let ascii = render(SAMPLE_URL, QrFormat::Ascii).expect("render ascii");
        assert!(rendered == small || rendered == ascii);
    }

    #[test]
    fn auto_detection_chooses_small_for_utf8_and_ascii_as_fallback() {
        assert_eq!(
            resolve_auto_with(
                "linux",
                Some("xterm-256color"),
                None,
                None,
                Some("en_US.UTF-8"),
                None,
                None
            ),
            QrFormat::Small
        );
        assert_eq!(
            resolve_auto_with(
                "linux",
                Some("xterm-256color"),
                Some("C"),
                None,
                Some("en_US.UTF-8"),
                None,
                None
            ),
            QrFormat::Ascii
        );
        assert_eq!(
            resolve_auto_with(
                "linux",
                Some("dumb"),
                None,
                None,
                Some("en_US.UTF-8"),
                None,
                None
            ),
            QrFormat::Ascii
        );
        assert_eq!(
            resolve_auto_with("linux", None, None, Some("C.utf8"), None, None, None),
            QrFormat::Small
        );
        assert_eq!(
            resolve_auto_with("linux", None, None, None, None, None, None),
            QrFormat::Ascii
        );
        assert_eq!(
            resolve_auto_with("macos", None, None, None, None, None, None),
            QrFormat::Small
        );
        assert_eq!(
            resolve_auto_with("windows", None, None, None, None, Some("1"), None),
            QrFormat::Small
        );
        assert_eq!(
            resolve_auto_with("windows", None, None, None, None, None, Some("vscode")),
            QrFormat::Small
        );
        assert_eq!(
            resolve_auto_with("windows", None, None, None, None, None, None),
            QrFormat::Ascii
        );
    }

    #[test]
    fn oversized_url_returns_too_long_error() {
        let huge = format!("https://app.latchet.dev/device?code={}", "a".repeat(3000));
        assert_eq!(render(&huge, QrFormat::Small), Err(QrError::TooLong));
        assert_eq!(render(&huge, QrFormat::Ascii), Err(QrError::TooLong));
    }
}
