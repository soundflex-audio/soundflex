use crate::abi::TResult;
use std::fmt;
use std::path::PathBuf;

/// Errors returned by the `soundflex-vst3` host library.
#[derive(Debug)]
pub enum Vst3Error {
    /// Failed to locate a loadable `.vst3` binary (file or bundle `Contents/x86_64-win`).
    ModuleNotFound(PathBuf),
    /// `LoadLibraryExW` / `LoadLibraryW` failed with a Win32 error code.
    LoadLibrary { path: PathBuf, win32_error: u32 },
    /// Required exported symbol (such as `GetPluginFactory`) was missing.
    MissingExport { path: PathBuf, symbol: &'static str },
    /// Exported `InitDll()` returned false.
    InitDllFailed(PathBuf),
    /// `GetPluginFactory()` returned a null pointer.
    NullFactory(PathBuf),
    /// Requested plugin class was not found in the module factory.
    ClassNotFound(String),
    /// A VST3 COM call returned a failure `TResult`.
    ComCall {
        method: &'static str,
        code: TResult,
    },
    /// A COM call returned a null pointer despite reporting success.
    NullObject(&'static str),
    /// Invalid configuration or runtime argument.
    InvalidArgument(&'static str),
    /// Win32 GUI / windowing error.
    WindowError {
        action: &'static str,
        win32_error: u32,
    },
    /// The plugin does not expose an `IEditController` or editor `IPlugView`.
    NoEditor,
    /// The plugin editor does not support Windows `HWND` embedding.
    UnsupportedViewPlatform,
}

impl fmt::Display for Vst3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModuleNotFound(p) => write!(f, "VST3 module binary not found at {}", p.display()),
            Self::LoadLibrary { path, win32_error } => {
                write!(
                    f,
                    "LoadLibrary failed for {} (Win32 error 0x{win32_error:08X})",
                    path.display()
                )
            }
            Self::MissingExport { path, symbol } => {
                write!(f, "missing export `{symbol}` in {}", path.display())
            }
            Self::InitDllFailed(p) => write!(f, "InitDll() returned false for {}", p.display()),
            Self::NullFactory(p) => {
                write!(f, "GetPluginFactory() returned null for {}", p.display())
            }
            Self::ClassNotFound(desc) => write!(f, "VST3 class not found: {desc}"),
            Self::ComCall { method, code } => {
                write!(f, "VST3 COM call `{method}` failed (tresult=0x{:08X})", *code as u32)
            }
            Self::NullObject(what) => write!(f, "VST3 COM returned null for {what}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::WindowError {
                action,
                win32_error,
            } => write!(f, "Win32 `{action}` failed (error 0x{win32_error:08X})"),
            Self::NoEditor => write!(f, "plugin does not provide an editor view"),
            Self::UnsupportedViewPlatform => {
                write!(f, "plugin editor does not support Windows HWND")
            }
        }
    }
}

impl std::error::Error for Vst3Error {}

pub type Result<T> = std::result::Result<T, Vst3Error>;
