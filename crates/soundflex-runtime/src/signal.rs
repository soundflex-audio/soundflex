//! Optional cross-platform Ctrl-C / `SIGTERM` stop-flag helper.
//!
//! Library callers that manage their own shutdown lifecycle do not need to call
//! [`install_ctrl_c_handler`]; [`crate::run_datapath_loop`] accepts any `&AtomicBool`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static INSTALL_ONCE: Once = Once::new();

#[cfg(windows)]
extern "system" {
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[cfg(windows)]
unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> i32 {
    STOP_FLAG.store(true, Ordering::SeqCst);
    1
}

#[cfg(unix)]
extern "C" {
    fn signal(sig: core::ffi::c_int, handler: extern "C" fn(core::ffi::c_int)) -> usize;
    fn siginterrupt(sig: core::ffi::c_int, flag: core::ffi::c_int) -> core::ffi::c_int;
}

#[cfg(unix)]
extern "C" fn unix_signal_handler(_sig: core::ffi::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

/// Return the process-wide stop flag driven by [`install_ctrl_c_handler`].
pub fn stop_flag() -> &'static AtomicBool {
    &STOP_FLAG
}

/// Idempotently install a console Ctrl-C (`SIGINT`/`SIGTERM` on Unix) handler that sets
/// [`stop_flag()`] to `true`, and return a reference to that flag.
pub fn install_ctrl_c_handler() -> &'static AtomicBool {
    INSTALL_ONCE.call_once(|| {
        #[cfg(windows)]
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(ctrl_handler), 1);
        }
        #[cfg(unix)]
        unsafe {
            const SIGINT: core::ffi::c_int = 2;
            const SIGTERM: core::ffi::c_int = 15;
            let _ = signal(SIGINT, unix_signal_handler);
            let _ = siginterrupt(SIGINT, 1);
            let _ = signal(SIGTERM, unix_signal_handler);
            let _ = siginterrupt(SIGTERM, 1);
        }
    });
    &STOP_FLAG
}
