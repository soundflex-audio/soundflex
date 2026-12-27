//! Windows `.vst3` module loader supporting both single-file DLLs (`Foo.vst3`) and
//! VST3 bundle directories (`Foo.vst3\Contents\x86_64-win\Foo.vst3`).

use crate::abi::*;
use crate::com::{ComPtr, HostApplication};
use crate::error::{Result, Vst3Error};
use crate::plugin::Vst3Plugin;
use core::ffi::{c_char, c_void};
use core::ptr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(
        lp_lib_file_name: *const u16,
        h_file: *mut c_void,
        dw_flags: u32,
    ) -> *mut c_void;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

type InitDllFn = unsafe extern "C" fn() -> u8;
type ExitDllFn = unsafe extern "C" fn() -> u8;
type GetPluginFactoryFn = unsafe extern "C" fn() -> *mut IPluginFactory;

fn to_wide_nul(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(core::iter::once(0))
        .collect()
}

/// Resolve a `.vst3` path to the actual loadable PE DLL path.
///
/// Accepts:
/// - Single-file `.vst3` DLL (e.g. `WaveShell1-VST3 17.4_x64.vst3`)
/// - VST3 bundle directory (`Foo.vst3\Contents\x86_64-win\Foo.vst3` or first `.vst3`/`.dll` inside)
pub fn resolve_vst3_binary(path: impl AsRef<Path>) -> Result<PathBuf> {
    let p = path.as_ref();
    if !p.exists() {
        return Err(Vst3Error::ModuleNotFound(p.to_path_buf()));
    }
    if p.is_file() {
        return Ok(p.to_path_buf());
    }
    if p.is_dir() {
        #[cfg(target_arch = "x86_64")]
        let arch_dir = "x86_64-win";
        #[cfg(target_arch = "x86")]
        let arch_dir = "x86-win";
        #[cfg(target_arch = "aarch64")]
        let arch_dir = "arm64-win";

        let bin_dir = p.join("Contents").join(arch_dir);
        if bin_dir.is_dir() {
            if let Some(bundle_name) = p.file_name() {
                let candidate = bin_dir.join(bundle_name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
            if let Ok(entries) = std::fs::read_dir(&bin_dir) {
                let mut candidates: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|c| {
                        c.is_file()
                            && c.extension()
                                .and_then(|ext| ext.to_str())
                                .map(|ext| {
                                    ext.eq_ignore_ascii_case("vst3")
                                        || ext.eq_ignore_ascii_case("dll")
                                })
                                .unwrap_or(false)
                    })
                    .collect();
                candidates.sort();
                if let Some(first) = candidates.into_iter().next() {
                    return Ok(first);
                }
            }
        }
    }
    Err(Vst3Error::ModuleNotFound(p.to_path_buf()))
}

/// Metadata reported by `IPluginFactory::getFactoryInfo`.
#[derive(Clone, Debug, Default)]
pub struct FactoryInfo {
    pub vendor: String,
    pub url: String,
    pub email: String,
    pub flags: i32,
}

/// Metadata for a single class exported by a `.vst3` module factory.
#[derive(Clone, Debug)]
pub struct PluginClassInfo {
    pub index: usize,
    pub cid: TUID,
    pub cardinality: i32,
    pub category: String,
    pub name: String,
    pub sub_categories: String,
    pub vendor: String,
    pub version: String,
    pub sdk_version: String,
    pub class_flags: u32,
}

impl PluginClassInfo {
    pub fn cid_hex(&self) -> String {
        format_tuid(&self.cid)
    }

    pub fn is_audio_module(&self) -> bool {
        self.category == K_AUDIO_MODULE_CLASS
    }
}

struct LoadedModule {
    hmodule: *mut c_void,
    exit_dll: Option<ExitDllFn>,
    factory3: Option<ComPtr<IPluginFactory3>>,
    factory2: Option<ComPtr<IPluginFactory2>>,
    factory: Option<ComPtr<IPluginFactory>>,
    host_app: ComPtr<HostApplication>,
}

unsafe impl Send for LoadedModule {}

impl Drop for LoadedModule {
    fn drop(&mut self) {
        // 1. Release all COM references into the DLL first.
        self.factory3 = None;
        self.factory2 = None;
        self.factory = None;
        // 2. Call ExitDll() if exported.
        if let Some(exit_fn) = self.exit_dll {
            unsafe {
                let _ = exit_fn();
            }
        }
        // 3. Unload the DLL.
        if !self.hmodule.is_null() {
            unsafe {
                FreeLibrary(self.hmodule);
            }
            self.hmodule = ptr::null_mut();
        }
        // `self.host_app` drops last (our own host memory).
        let _ = &self.host_app;
    }
}

// Keep unused prototype removed cleanly:
#[allow(dead_code)]
fn _assert_module_send_sync() {
    fn assert_ss<T: Send + Sync>() {}
    assert_ss::<Vst3Module>();
}

/// Loaded Windows `.vst3` module holding `HMODULE` and `IPluginFactory` (1/2/3).
///
/// Wrapped in `Arc<Vst3Module>` so the DLL stays loaded for as long as any instantiated
/// [`Vst3Plugin`] remains alive, and cleanly executes `release(factory) -> ExitDll -> FreeLibrary`
/// when the final handle is dropped.
pub struct Vst3Module {
    binary_path: PathBuf,
    factory_info: FactoryInfo,
    classes: Vec<PluginClassInfo>,
    inner: Mutex<LoadedModule>,
}

// `LoadedModule` is behind a `Mutex`, and all other fields are immutable owned data.
unsafe impl Sync for Vst3Module {}

impl Vst3Module {
    /// Load a `.vst3` single-file DLL or bundle directory, call `InitDll` (if exported),
    /// obtain `GetPluginFactory`, and enumerate all exported classes.
    pub fn load(path: impl AsRef<Path>) -> Result<Arc<Self>> {
        let binary_path = resolve_vst3_binary(path)?;
        let wide = to_wide_nul(&binary_path);

        let hmodule = unsafe {
            let h = LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
            if h.is_null() {
                LoadLibraryW(wide.as_ptr())
            } else {
                h
            }
        };
        if hmodule.is_null() {
            let err = unsafe { GetLastError() };
            return Err(Vst3Error::LoadLibrary {
                path: binary_path,
                win32_error: err,
            });
        }

        // Look up optional InitDll / ExitDll and required GetPluginFactory.
        let init_dll: Option<InitDllFn> = unsafe {
            let p = GetProcAddress(hmodule, b"InitDll\0".as_ptr() as *const c_char);
            if p.is_null() {
                None
            } else {
                Some(core::mem::transmute::<*mut c_void, InitDllFn>(p))
            }
        };
        let exit_dll: Option<ExitDllFn> = unsafe {
            let p = GetProcAddress(hmodule, b"ExitDll\0".as_ptr() as *const c_char);
            if p.is_null() {
                None
            } else {
                Some(core::mem::transmute::<*mut c_void, ExitDllFn>(p))
            }
        };
        let get_factory: GetPluginFactoryFn = unsafe {
            let p = GetProcAddress(hmodule, b"GetPluginFactory\0".as_ptr() as *const c_char);
            if p.is_null() {
                FreeLibrary(hmodule);
                return Err(Vst3Error::MissingExport {
                    path: binary_path,
                    symbol: "GetPluginFactory",
                });
            }
            core::mem::transmute::<*mut c_void, GetPluginFactoryFn>(p)
        };

        if let Some(init_fn) = init_dll {
            let ok = unsafe { init_fn() };
            if ok == 0 {
                unsafe {
                    FreeLibrary(hmodule);
                }
                return Err(Vst3Error::InitDllFailed(binary_path));
            }
        }

        let factory_raw = unsafe { get_factory() };
        let Some(factory) = (unsafe { ComPtr::from_raw(factory_raw) }) else {
            if let Some(exit_fn) = exit_dll {
                unsafe {
                    let _ = exit_fn();
                }
            }
            unsafe {
                FreeLibrary(hmodule);
            }
            return Err(Vst3Error::NullFactory(binary_path));
        };

        let host_app = HostApplication::new("SoundFlex VST3 Host");
        let factory2: Option<ComPtr<IPluginFactory2>> =
            factory.query_interface(&IID_IPLUGIN_FACTORY2);
        let factory3: Option<ComPtr<IPluginFactory3>> =
            factory.query_interface(&IID_IPLUGIN_FACTORY3);

        if let Some(ref f3) = factory3 {
            unsafe {
                let vtbl = &*(*f3.as_ptr()).vtbl;
                let _ = (vtbl.set_host_context)(f3.as_ptr() as *mut c_void, host_app.as_unknown());
            }
        }

        let factory_info = read_factory_info(&factory);
        let classes = enumerate_classes(&factory, factory2.as_ref(), factory3.as_ref());

        Ok(Arc::new(Self {
            binary_path,
            factory_info,
            classes,
            inner: Mutex::new(LoadedModule {
                hmodule,
                exit_dll,
                factory3,
                factory2,
                factory: Some(factory),
                host_app,
            }),
        }))
    }

    pub fn binary_path(&self) -> &Path {
        &self.binary_path
    }

    pub fn factory_info(&self) -> &FactoryInfo {
        &self.factory_info
    }

    /// All classes exported by this `.vst3` factory.
    pub fn classes(&self) -> &[PluginClassInfo] {
        &self.classes
    }

    /// All `Audio Module Class` plugins exported by this module (e.g., all sub-plugins inside a WaveShell).
    pub fn audio_modules(&self) -> Vec<PluginClassInfo> {
        self.classes
            .iter()
            .filter(|c| c.is_audio_module())
            .cloned()
            .collect()
    }

    /// Instantiate an `Audio Module Class` plugin by its exact `TUID`.
    pub fn instantiate_by_cid(self: &Arc<Self>, cid: &TUID) -> Result<Vst3Plugin> {
        let info = self
            .classes
            .iter()
            .find(|c| &c.cid == cid)
            .cloned()
            .ok_or_else(|| Vst3Error::ClassNotFound(format_tuid(cid)))?;
        Vst3Plugin::create(Arc::clone(self), info)
    }

    /// Instantiate the `index`-th `Audio Module Class` (0-based within [`Self::audio_modules`]).
    pub fn instantiate_audio_module_index(self: &Arc<Self>, index: usize) -> Result<Vst3Plugin> {
        let audio_mods = self.audio_modules();
        let info = audio_mods.into_iter().nth(index).ok_or_else(|| {
            Vst3Error::ClassNotFound(format!("audio module index {index} out of range"))
        })?;
        Vst3Plugin::create(Arc::clone(self), info)
    }

    /// Instantiate the first `Audio Module Class` whose name contains `substr` (case-insensitive).
    pub fn instantiate_by_name(self: &Arc<Self>, substr: &str) -> Result<Vst3Plugin> {
        let needle = substr.to_ascii_lowercase();
        let info = self
            .classes
            .iter()
            .find(|c| c.is_audio_module() && c.name.to_ascii_lowercase().contains(&needle))
            .cloned()
            .ok_or_else(|| Vst3Error::ClassNotFound(format!("name matching `{substr}`")))?;
        Vst3Plugin::create(Arc::clone(self), info)
    }

    /// Internal helper used by [`Vst3Plugin`] to invoke `IPluginFactory::createInstance`.
    pub(crate) fn create_raw_instance<T>(&self, cid: &TUID, iid: &TUID) -> Result<ComPtr<T>> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| Vst3Error::ComCall {
                method: "IPluginFactory::lock",
                code: K_INTERNAL_ERROR,
            })?;
        let Some(ref factory) = guard.factory else {
            return Err(Vst3Error::NullObject("IPluginFactory"));
        };
        let mut out: *mut c_void = ptr::null_mut();
        let res = unsafe {
            let vtbl = &*(*factory.as_ptr()).vtbl;
            (vtbl.create_instance)(
                factory.as_ptr() as *mut c_void,
                cid.as_ptr() as FIDString,
                iid.as_ptr() as FIDString,
                &mut out,
            )
        };
        if res != K_RESULT_OK {
            return Err(Vst3Error::ComCall {
                method: "IPluginFactory::createInstance",
                code: res,
            });
        }
        unsafe { ComPtr::from_raw(out as *mut T) }
            .ok_or(Vst3Error::NullObject("IPluginFactory::createInstance"))
    }
}

fn read_factory_info(factory: &ComPtr<IPluginFactory>) -> FactoryInfo {
    let mut raw = PFactoryInfo::default();
    let res = unsafe {
        let vtbl = &*(*factory.as_ptr()).vtbl;
        (vtbl.get_factory_info)(factory.as_ptr() as *mut c_void, &mut raw)
    };
    if res == K_RESULT_OK {
        FactoryInfo {
            vendor: c_char_buf_to_string(&raw.vendor),
            url: c_char_buf_to_string(&raw.url),
            email: c_char_buf_to_string(&raw.email),
            flags: raw.flags,
        }
    } else {
        FactoryInfo::default()
    }
}

fn enumerate_classes(
    factory: &ComPtr<IPluginFactory>,
    factory2: Option<&ComPtr<IPluginFactory2>>,
    factory3: Option<&ComPtr<IPluginFactory3>>,
) -> Vec<PluginClassInfo> {
    let count = unsafe {
        let vtbl = &*(*factory.as_ptr()).vtbl;
        (vtbl.count_classes)(factory.as_ptr() as *mut c_void)
    };
    if count <= 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count as usize);
    for idx in 0..count {
        if let Some(f3) = factory3 {
            let mut w = PClassInfoW::default();
            let res = unsafe {
                let vtbl = &*(*f3.as_ptr()).vtbl;
                (vtbl.get_class_info_unicode)(f3.as_ptr() as *mut c_void, idx, &mut w)
            };
            if res == K_RESULT_OK {
                out.push(PluginClassInfo {
                    index: idx as usize,
                    cid: w.cid,
                    cardinality: w.cardinality,
                    category: c_char_buf_to_string(&w.category),
                    name: tchar_buf_to_string(&w.name),
                    sub_categories: c_char_buf_to_string(&w.sub_categories),
                    vendor: tchar_buf_to_string(&w.vendor),
                    version: tchar_buf_to_string(&w.version),
                    sdk_version: tchar_buf_to_string(&w.sdk_version),
                    class_flags: w.class_flags,
                });
                continue;
            }
        }
        if let Some(f2) = factory2 {
            let mut c2 = PClassInfo2::default();
            let res = unsafe {
                let vtbl = &*(*f2.as_ptr()).vtbl;
                (vtbl.get_class_info2)(f2.as_ptr() as *mut c_void, idx, &mut c2)
            };
            if res == K_RESULT_OK {
                out.push(PluginClassInfo {
                    index: idx as usize,
                    cid: c2.cid,
                    cardinality: c2.cardinality,
                    category: c_char_buf_to_string(&c2.category),
                    name: c_char_buf_to_string(&c2.name),
                    sub_categories: c_char_buf_to_string(&c2.sub_categories),
                    vendor: c_char_buf_to_string(&c2.vendor),
                    version: c_char_buf_to_string(&c2.version),
                    sdk_version: c_char_buf_to_string(&c2.sdk_version),
                    class_flags: c2.class_flags,
                });
                continue;
            }
        }
        let mut c1 = PClassInfo::default();
        let res = unsafe {
            let vtbl = &*(*factory.as_ptr()).vtbl;
            (vtbl.get_class_info)(factory.as_ptr() as *mut c_void, idx, &mut c1)
        };
        if res == K_RESULT_OK {
            out.push(PluginClassInfo {
                index: idx as usize,
                cid: c1.cid,
                cardinality: c1.cardinality,
                category: c_char_buf_to_string(&c1.category),
                name: c_char_buf_to_string(&c1.name),
                sub_categories: String::new(),
                vendor: String::new(),
                version: String::new(),
                sdk_version: String::new(),
                class_flags: 0,
            });
        }
    }
    out
}
