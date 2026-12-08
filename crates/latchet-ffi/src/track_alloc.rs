//! Allocation tracker for measuring net live Rust heap in memory probes.
//!
//! Every allocation is forwarded verbatim to [`std::alloc::System`] so native
//! allocator behaviour stays unchanged while byte deltas are sharded across
//! stack-derived slots to avoid cross-thread contention.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

/// Environment variable naming the stat file updated with live heap bytes.
const STAT_FILE_ENV: &str = "LATCHET_HEAP_STAT_FILE";
/// Interval between stat file updates while a probe process is running.
const STAT_INTERVAL: Duration = Duration::from_millis(100);
/// Power-of-two shard count to keep multi-threaded atomic updates off one cache line.
const SHARDS: usize = 64;

#[repr(align(64))]
struct Shard(AtomicIsize);

impl Shard {
    const fn new() -> Self {
        Self(AtomicIsize::new(0))
    }
}

static LIVE_SHARDS: [Shard; SHARDS] = [const { Shard::new() }; SHARDS];
static REPORTER_STARTED: OnceLock<()> = OnceLock::new();

/// System-backed global allocator that counts net live Rust heap bytes.
pub struct TrackAlloc;

#[inline]
fn shard_index() -> usize {
    let local = 0u8;
    let addr = std::ptr::addr_of!(local) as usize;
    // Shift past typical per-thread stack frames so threads map to distinct slots.
    (addr >> 13) & (SHARDS - 1)
}

#[inline]
fn record_delta(delta: isize) {
    LIVE_SHARDS[shard_index()]
        .0
        .fetch_add(delta, Ordering::Relaxed);
}

// SAFETY: Every allocation is delegated verbatim to `std::alloc::System`; only
// a relaxed atomic delta is added after success (or around dealloc).
unsafe impl GlobalAlloc for TrackAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded with the caller's layout.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_delta(layout.size() as isize);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded with the caller's layout.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_delta(layout.size() as isize);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was allocated with `System` using `layout`.
        unsafe { System.dealloc(ptr, layout) };
        record_delta(-(layout.size() as isize));
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: `ptr` was allocated with `System` using `layout`.
        let resized = unsafe { System.realloc(ptr, layout, new_size) };
        if !resized.is_null() {
            record_delta(new_size as isize - layout.size() as isize);
        }
        resized
    }
}

/// Net live bytes currently held through [`TrackAlloc`], clamped at zero.
pub fn live_bytes() -> usize {
    let total: i128 = LIVE_SHARDS
        .iter()
        .map(|shard| shard.0.load(Ordering::Relaxed) as i128)
        .sum();
    total.max(0) as usize
}

/// Formats `value` as 20 space-padded ASCII digits plus `\n` without allocating.
fn format_sample(value: usize) -> [u8; 21] {
    let mut buf = [b' '; 21];
    buf[20] = b'\n';
    let mut remaining = value;
    let mut index = 20;
    loop {
        index -= 1;
        buf[index] = b'0' + (remaining % 10) as u8;
        remaining /= 10;
        if remaining == 0 || index == 0 {
            break;
        }
    }
    buf
}

fn write_sample(file: &mut std::fs::File, value: usize) {
    let buf = format_sample(value);
    if file.seek(SeekFrom::Start(0)).is_ok() {
        let _ = file.write_all(&buf);
    }
}

/// Starts the background stat file writer once when `LATCHET_HEAP_STAT_FILE`
/// is set to a writable file path.
pub fn init_from_env() {
    let Some(path) = std::env::var_os(STAT_FILE_ENV).filter(|v| !v.is_empty()) else {
        return;
    };
    REPORTER_STARTED.get_or_init(|| {
        let Ok(mut file) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
        else {
            return;
        };
        write_sample(&mut file, live_bytes());
        let _ = std::thread::Builder::new()
            .name("latchet-heap-stat".to_owned())
            .spawn(move || loop {
                std::thread::sleep(STAT_INTERVAL);
                write_sample(&mut file, live_bytes());
            });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_formatting_is_fixed_width() {
        assert_eq!(&format_sample(0), b"                   0\n");
        assert_eq!(&format_sample(123_456), b"              123456\n");
    }

    #[test]
    fn overwrite_keeps_constant_file_length() {
        let dir = std::env::temp_dir().join(format!("latchet-track-alloc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("heap");
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("open stat file");
        write_sample(&mut file, 987_654_321);
        write_sample(&mut file, 42);
        drop(file);
        let content = std::fs::read_to_string(&path).expect("read stat file");
        assert_eq!(content, "                  42\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
