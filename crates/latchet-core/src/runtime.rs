//! Configuration of the runtimes this project creates and of tasks on them.
//!
//! The daemon, the C ABI and the two language bindings each start a tokio
//! runtime. Operators and embedders can set `LATCHET_WORKER_THREADS` to tune
//! the runtime without rebuilding.

use std::future::Future;
use std::pin::Pin;

const ENV_WORKER_THREADS: &str = "LATCHET_WORKER_THREADS";

/// A task future behind one shared type.
pub(crate) type BoxedTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Boxes the future of a housekeeping task before it is spawned.
///
/// tokio compiles its task code once per future type and scheduler, about
/// three kilobytes each time. Tasks that wait on timers, control messages or
/// state changes share one copy this way. Tasks that carry packets or stream
/// data are spawned as they are, without the extra indirection.
pub(crate) fn boxed(task: impl Future<Output = ()> + Send + 'static) -> BoxedTask {
    Box::pin(task)
}

/// Worker threads of the runtime the C ABI starts for its host language.
///
/// The data plane has its own thread, so these workers only carry the
/// application side of streams and the control client. Each thread costs a
/// stack and, with most allocators, its own cache of freed memory, so two
/// workers keep idle RSS and arena retention small without limiting throughput.
pub const SDK_WORKER_THREADS: usize = 2;

/// Reads the worker thread count for a runtime this project creates.
///
/// The value of ["LATCHET_WORKER_THREADS"] overrides `default` when it parses
/// as a positive integer (surrounding whitespace is allowed). Anything else --
/// unset, empty, zero, negative or not a number -- keeps `default`, so a
/// mistyped value can only ever fall back to the measured default, never to a
/// broken runtime.
pub fn worker_threads_from_env(default: usize) -> usize {
    let Ok(text) = std::env::var(ENV_WORKER_THREADS) else {
        return default;
    };
    match text.trim().parse::<usize>() {
        // A set but unparsable value falls back to the default rather than
        // failing the process: the variable tunes a measured choice, it is not
        // a correctness knob.
        Ok(0) | Err(_) => default,
        Ok(count) => count,
    }
}

#[cfg(test)]
mod tests {
    use super::worker_threads_from_env;
    use std::sync::Mutex;

    /// Every test that touches the process environment takes this lock: the
    /// test runner runs them in parallel threads inside one process.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn with_var(value: Option<&str>, run: impl FnOnce()) {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match value {
            Some(text) => std::env::set_var("LATCHET_WORKER_THREADS", text),
            None => std::env::remove_var("LATCHET_WORKER_THREADS"),
        }
        run();
        std::env::remove_var("LATCHET_WORKER_THREADS");
    }

    #[test]
    fn without_the_variable_the_default_stands() {
        with_var(None, || {
            assert_eq!(worker_threads_from_env(7), 7);
        });
    }

    #[test]
    fn a_positive_value_overrides_the_default() {
        with_var(Some("2"), || {
            assert_eq!(worker_threads_from_env(7), 2);
        });
    }

    #[test]
    fn zero_keeps_the_default() {
        with_var(Some("0"), || {
            assert_eq!(worker_threads_from_env(7), 7);
        });
    }

    #[test]
    fn a_negative_value_keeps_the_default() {
        with_var(Some("-1"), || {
            assert_eq!(worker_threads_from_env(7), 7);
        });
    }

    #[test]
    fn text_keeps_the_default() {
        with_var(Some("two"), || {
            assert_eq!(worker_threads_from_env(7), 7);
        });
    }

    #[test]
    fn an_empty_value_keeps_the_default() {
        with_var(Some(""), || {
            assert_eq!(worker_threads_from_env(7), 7);
        });
    }

    #[test]
    fn surrounding_whitespace_is_allowed() {
        with_var(Some(" 3 "), || {
            assert_eq!(worker_threads_from_env(7), 3);
        });
    }
}
