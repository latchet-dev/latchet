//! Keep Python alive until the last asyncio result callback has returned.
//! Waking the event loop can let the main thread reach interpreter shutdown
//! while the blocking worker still owns Python temporaries.
use std::future::Future;
use std::pin::Pin;
use std::sync::RwLock;

use pyo3::prelude::*;
use pyo3_async_runtimes::generic::{ContextExt, Runtime};
use pyo3_async_runtimes::tokio::{get_current_locals, get_runtime, scope};
use pyo3_async_runtimes::TaskLocals;

static CLOSING: RwLock<bool> = RwLock::new(false);

#[pyfunction]
fn finish_callbacks(py: Python<'_>) {
    // An active callback may need the GIL to finish.
    py.detach(|| *CLOSING.write().unwrap() = true);
}

pub fn register(py: Python<'_>) -> PyResult<()> {
    py.import("atexit")?
        .call_method1("register", (wrap_pyfunction!(finish_callbacks, py)?,))?;
    Ok(())
}

pub fn ensure_running() -> PyResult<()> {
    if !CLOSING.try_read().is_ok_and(|closing| !*closing) {
        return Err(pyo3::exceptions::PyRuntimeError::new_err(
            "Python is shutting down",
        ));
    }
    Ok(())
}

pub struct Bridge;

impl Runtime for Bridge {
    type JoinError = tokio::task::JoinError;
    type JoinHandle = tokio::task::JoinHandle<()>;

    fn spawn<F: Future<Output = ()> + Send + 'static>(future: F) -> Self::JoinHandle {
        get_runtime().spawn(future)
    }

    fn spawn_blocking<F: FnOnce() + Send + 'static>(callback: F) -> Self::JoinHandle {
        get_runtime().spawn_blocking(move || {
            let closing = CLOSING.read().unwrap();
            if !*closing {
                callback();
            }
        })
    }
}

impl ContextExt for Bridge {
    fn scope<F, T>(locals: TaskLocals, future: F) -> Pin<Box<dyn Future<Output = T> + Send>>
    where
        F: Future<Output = T> + Send + 'static,
    {
        Box::pin(async move { scope(locals, future).await })
    }

    fn get_task_locals() -> Option<TaskLocals> {
        Python::attach(|py| get_current_locals(py).ok())
    }
}
