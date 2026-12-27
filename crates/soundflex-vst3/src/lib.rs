//! Minimal, pure-Rust Windows VST3 Host library for SoundFlex.
//!
//! Implements the Steinberg VST3 COM ABI directly in Rust with zero external crate or C++/CMake
//! dependencies:
//! - `.vst3` loader for both single-file DLLs and bundle directories (`Contents\x86_64-win\`)
//! - Full `IPluginFactory` / `IPluginFactory2` / `IPluginFactory3` enumeration (including Waves WaveShell)
//! - Single-component and split component/controller (`IConnectionPoint`) plugin hosting
//! - Real-time zero-allocation planar `f32` audio processing + [`BlockAdapter`] ring buffer
//! - Memory-backed `IBStream` preset persistence (`IComponent` + `IEditController`)
//! - Native Win32 `HWND` plugin editor window with `IPlugFrame` resize support

pub mod abi;
pub mod block_adapter;
#[cfg(windows)]
pub mod com;
#[cfg(windows)]
pub mod editor;
pub mod error;
#[cfg(windows)]
pub mod loader;
#[cfg(windows)]
pub mod plugin;

pub use block_adapter::BlockAdapter;
#[cfg(windows)]
pub use editor::EditorWindow;
pub use error::{Result, Vst3Error};
#[cfg(windows)]
pub use loader::{resolve_vst3_binary, FactoryInfo, PluginClassInfo, Vst3Module};
#[cfg(windows)]
pub use plugin::{
    AudioBusInfo, PluginParameterInfo, PluginPresetState, ProcessConfig, ProcessMode, Vst3Plugin,
};
