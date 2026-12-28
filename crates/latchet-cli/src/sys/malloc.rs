//! Returning freed heap memory when the daemon goes quiet.
//!
//! The daemon owns its whole process, so it may manage the C library heap; the
//! library crates never do, because the heap of a host application is not
//! theirs. After a burst of traffic glibc keeps the freed buffers in per-thread
//! pools, several megabytes that nothing will reuse until the next burst. Other
//! platforms keep nothing like that and this does nothing there.

/// Limits how many allocation pools glibc creates so freed buffers are not
/// stranded across multiple arenas after a burst. Must be called before worker
/// threads exist.
pub fn limit_arenas(count: i32) {
    imp::limit_arenas(count);
}

/// The memory of this machine in bytes, where the system says so in a file.
pub fn machine_memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let total = text
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kib: u64 = total.split_whitespace().next()?.parse().ok()?;
    Some(kib * 1024)
}

/// Gives free heap memory back to the system for a few seconds after each
/// stretch of traffic. Runs until the runtime ends.
pub async fn release_when_idle() {
    imp::release_when_idle().await;
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod imp {
    use std::os::raw::c_int;
    use std::time::Duration;

    // glibc's own symbols; no extra dependency is needed to name them.
    extern "C" {
        fn mallopt(param: c_int, value: c_int) -> c_int;
        fn malloc_trim(pad: usize) -> c_int;
    }

    /// `M_ARENA_MAX` from `<malloc.h>`.
    const M_ARENA_MAX: c_int = -8;
    /// How often the daemon checks whether it is busy while idle.
    const CHECK_IDLE: Duration = Duration::from_secs(1);
    /// Faster cadence while post-burst trimming is active, so delayed buffer
    /// releases (three to four seconds after traffic ends) are trimmed promptly.
    const CHECK_ACTIVE: Duration = Duration::from_millis(500);
    /// CPU time, in clock ticks of 10 ms, that one idle check interval must use
    /// to count as traffic. An idle node's keepalives use far less; a transfer
    /// uses a whole core.
    const BUSY_TICKS_IDLE: u64 = 3;
    /// Proportional busy threshold for [`CHECK_ACTIVE`].
    const BUSY_TICKS_ACTIVE: u64 = 2;
    /// Resident growth threshold (~2 MiB assuming 4 KiB pages) that also wakes
    /// post-burst trimming if a short burst splits few CPU ticks across checks.
    const RSS_TRIGGER_PAGES: u64 = 512;

    pub fn limit_arenas(count: i32) {
        // SAFETY: `mallopt` takes two integers and keeps no pointer. It is
        // called before worker threads exist, which is when glibc allows
        // changing the arena ceiling without racing an allocation. A refusal
        // only leaves the default in place.
        unsafe {
            mallopt(M_ARENA_MAX, count);
        }
    }

    /// User and system CPU time of this process in clock ticks, which the
    /// kernel reports at a fixed 100 per second.
    fn cpu_ticks() -> Option<u64> {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        // The command name is in parentheses and may contain spaces, so count
        // fields from its closing parenthesis: state is the third field,
        // utime the fourteenth and stime the fifteenth.
        let rest = stat.get(stat.rfind(')')? + 1..)?;
        let mut fields = rest.split_whitespace().skip(11);
        let user: u64 = fields.next()?.parse().ok()?;
        let system: u64 = fields.next()?.parse().ok()?;
        Some(user.saturating_add(system))
    }

    /// Resident set size of this process in memory pages.
    fn resident_pages() -> Option<u64> {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        statm.split_whitespace().nth(1)?.parse().ok()
    }

    /// How many quiet checks in a row, after traffic, trim the heap. Spanning
    /// six seconds at `CHECK_ACTIVE` catches both immediate stream drops and
    /// delayed pool buffer releases.
    const TRIMS_AFTER_TRAFFIC: u32 = 12;

    async fn run_trim() {
        // The trim walks every pool under its lock, so it runs off the runtime
        // threads.
        let _ = tokio::task::spawn_blocking(|| {
            // SAFETY: `malloc_trim` takes one integer, takes the pool locks
            // itself and may be called from any thread at any time. It only
            // returns memory the allocator holds free.
            unsafe {
                malloc_trim(0);
            }
        })
        .await;
    }

    pub async fn release_when_idle() {
        let mut previous = cpu_ticks();
        let mut baseline_pages = resident_pages();
        let mut trims_left = 0;
        loop {
            let (interval, threshold) = if trims_left > 0 {
                (CHECK_ACTIVE, BUSY_TICKS_ACTIVE)
            } else {
                (CHECK_IDLE, BUSY_TICKS_IDLE)
            };
            tokio::time::sleep(interval).await;
            let Some(now) = cpu_ticks() else { return };
            let busy = previous.is_some_and(|before| now.saturating_sub(before) >= threshold);
            previous = Some(now);
            let current_pages = resident_pages();
            let rss_grew = trims_left == 0
                && !busy
                && matches!(
                    (baseline_pages, current_pages),
                    (Some(base), Some(cur)) if cur > base.saturating_add(RSS_TRIGGER_PAGES)
                );
            if busy {
                trims_left = TRIMS_AFTER_TRAFFIC;
            } else if rss_grew {
                // Start trimming right away and latch the updated baseline once
                // the six-second quiet window completes so steady open streams
                // do not re-trigger trims indefinitely.
                trims_left = TRIMS_AFTER_TRAFFIC - 1;
                run_trim().await;
                baseline_pages = resident_pages();
            } else if trims_left > 0 {
                trims_left -= 1;
                run_trim().await;
                if trims_left == 0 {
                    baseline_pages = resident_pages();
                }
            } else if let (Some(base), Some(cur)) = (baseline_pages, current_pages) {
                if cur < base {
                    baseline_pages = Some(cur);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{cpu_ticks, resident_pages};

        #[test]
        fn reads_this_process_cpu_time() {
            let first = cpu_ticks().expect("/proc/self/stat is readable");
            let mut sum = 0u64;
            for value in 0..200_000_000u64 {
                sum = sum.wrapping_add(std::hint::black_box(value));
            }
            std::hint::black_box(sum);
            assert!(cpu_ticks().expect("readable again") >= first);
        }

        #[test]
        fn reads_this_process_resident_pages() {
            assert!(resident_pages().expect("/proc/self/statm is readable") > 0);
        }
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
mod imp {
    pub fn limit_arenas(_count: i32) {}
    pub async fn release_when_idle() {}
}
