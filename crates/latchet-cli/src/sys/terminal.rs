//! Enabling virtual terminal (ANSI SGR) processing on console output streams.
//!
//! Older Windows console hosts (`cmd.exe` on Windows 10 and Windows Server) do
//! not interpret ANSI escape sequences until `ENABLE_VIRTUAL_TERMINAL_PROCESSING`
//! is set on the console handle. Other platforms handle SGR sequences natively.

/// Enables virtual terminal processing for `stdout` where required by the OS.
///
/// Returns `true` when ANSI escape sequences are supported on `stdout`, or
/// `false` if enabling virtual terminal processing failed.
pub fn enable_stdout_ansi() -> bool {
    imp::enable_stdout_ansi()
}

/// Enables virtual terminal processing for `stderr` where required by the OS.
///
/// Returns `true` when ANSI escape sequences are supported on `stderr`, or
/// `false` if enabling virtual terminal processing failed.
pub fn enable_stderr_ansi() -> bool {
    imp::enable_stderr_ansi()
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_ERROR_HANDLE, STD_HANDLE, STD_OUTPUT_HANDLE,
    };

    pub fn enable_stdout_ansi() -> bool {
        enable_handle(STD_OUTPUT_HANDLE)
    }

    pub fn enable_stderr_ansi() -> bool {
        enable_handle(STD_ERROR_HANDLE)
    }

    fn enable_handle(std_handle: STD_HANDLE) -> bool {
        // SAFETY: `GetStdHandle` takes a standard handle constant and returns
        // either a borrowed handle owned by the process, null, or
        // `INVALID_HANDLE_VALUE`. We never close the returned handle.
        let handle = unsafe { GetStdHandle(std_handle) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode: CONSOLE_MODE = 0;
        // SAFETY: `handle` is a live standard handle for this process and
        // `&mut mode` is a valid aligned out-pointer for the duration of the call.
        if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
            return false;
        }
        if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 {
            return true;
        }
        // SAFETY: `handle` is a valid console handle whose current mode was
        // just read; OR-ing `ENABLE_VIRTUAL_TERMINAL_PROCESSING` only opts in
        // to ANSI escape processing and leaves all other flags unchanged.
        unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn enable_stdout_ansi() -> bool {
        true
    }

    pub fn enable_stderr_ansi() -> bool {
        true
    }
}
