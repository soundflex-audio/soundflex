//! High-level VST3 plugin instance lifecycle, planar `f32` audio processing, bus negotiation,
//! parameter access, and `IBStream` preset state persistence.

use crate::abi::*;
use crate::com::{
    ComPtr, ComponentHandler, HostApplication, HostEventList, HostParameterChanges, MemoryStream,
    PendingParamEdit,
};
use crate::error::{Result, Vst3Error};
use crate::loader::{PluginClassInfo, Vst3Module};
use core::ffi::c_void;
use core::ptr;
use std::sync::Arc;

/// Processing mode passed to `IAudioProcessor::setupProcessing` and `ProcessData`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessMode {
    Realtime,
    Prefetch,
    Offline,
}

impl ProcessMode {
    pub const fn to_abi(self) -> i32 {
        match self {
            Self::Realtime => K_REALTIME,
            Self::Prefetch => K_PREFETCH,
            Self::Offline => K_OFFLINE,
        }
    }
}

/// Configuration for [`Vst3Plugin::prepare`].
#[derive(Clone, Copy, Debug)]
pub struct ProcessConfig {
    pub sample_rate: f64,
    pub max_block_size: usize,
    pub input_channels: usize,
    pub output_channels: usize,
    pub mode: ProcessMode,
}

impl ProcessConfig {
    pub const fn mono(sample_rate: f64, max_block_size: usize, mode: ProcessMode) -> Self {
        Self {
            sample_rate,
            max_block_size,
            input_channels: 1,
            output_channels: 1,
            mode,
        }
    }

    pub const fn stereo(sample_rate: f64, max_block_size: usize, mode: ProcessMode) -> Self {
        Self {
            sample_rate,
            max_block_size,
            input_channels: 2,
            output_channels: 2,
            mode,
        }
    }
}

/// Summary of an audio bus reported by `IComponent::getBusInfo`.
#[derive(Clone, Debug)]
pub struct AudioBusInfo {
    pub index: usize,
    pub name: String,
    pub channel_count: usize,
    pub is_main: bool,
    pub default_active: bool,
}

/// Metadata for a single VST3 parameter reported by `IEditController::getParameterInfo`.
#[derive(Clone, Debug)]
pub struct PluginParameterInfo {
    pub id: ParamID,
    pub title: String,
    pub short_title: String,
    pub units: String,
    pub step_count: i32,
    pub default_normalized_value: f64,
    pub unit_id: i32,
    pub flags: i32,
}

/// Raw serialized VST3 preset state (`IComponent::getState` + optional `IEditController::getState`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginPresetState {
    pub component_state: Vec<u8>,
    pub controller_state: Vec<u8>,
}

/// Active VST3 plugin instance owning component, processor, optional edit controller,
/// connection points, and pre-allocated real-time audio scratch buffers.
///
/// `Vst3Plugin` is `Send` (each mono/stereo instance can live on its own audio worker thread)
/// and `!Sync` (prevents concurrent `process()` calls on the same instance at compile time).
pub struct Vst3Plugin {
    class_info: PluginClassInfo,
    // Drop order is critical: COM interfaces drop BEFORE `_module` (`ExitDll` + `FreeLibrary`).
    ctrl_cp: Option<ComPtr<IConnectionPoint>>,
    comp_cp: Option<ComPtr<IConnectionPoint>>,
    controller: Option<ComPtr<IEditController>>,
    controller_is_separate: bool,
    processor: ComPtr<IAudioProcessor>,
    component: ComPtr<IComponent>,
    handler: ComPtr<ComponentHandler>,
    host_app: ComPtr<HostApplication>,

    is_active: bool,
    is_processing: bool,
    process_mode: ProcessMode,
    sample_rate: f64,
    max_block_size: usize,
    active_in_channels: usize,
    active_out_channels: usize,
    has_audio_in_bus: bool,
    has_audio_out_bus: bool,

    // Pre-allocated RT-safe buffers (zero heap allocations inside `process_planar`).
    in_scratch: Vec<Vec<f32>>,
    out_scratch: Vec<Vec<f32>>,
    in_ptrs: Vec<*mut f32>,
    out_ptrs: Vec<*mut f32>,
    in_params: Box<HostParameterChanges>,
    out_params: Box<HostParameterChanges>,
    in_events: Box<HostEventList>,
    out_events: Box<HostEventList>,
    pending_edits_buf: Vec<PendingParamEdit>,
    process_context: ProcessContext,

    // MUST BE LAST: keeps the `.vst3` DLL loaded until every COM object above is released.
    _module: Arc<Vst3Module>,
}

// Exclusive ownership of COM interfaces + buffers; `!Sync` prevents concurrent `process()` calls.
unsafe impl Send for Vst3Plugin {}

impl Vst3Plugin {
    pub(crate) fn create(module: Arc<Vst3Module>, class_info: PluginClassInfo) -> Result<Self> {
        let host_app = HostApplication::new("SoundFlex VST3 Host");
        let handler = ComponentHandler::new();

        let component: ComPtr<IComponent> =
            module.create_raw_instance(&class_info.cid, &IID_ICOMPONENT)?;

        let init_res = unsafe {
            let vtbl = &*(*component.as_ptr()).vtbl;
            (vtbl.base.initialize)(component.as_ptr() as *mut c_void, host_app.as_unknown())
        };
        if init_res != K_RESULT_OK {
            return Err(Vst3Error::ComCall {
                method: "IComponent::initialize",
                code: init_res,
            });
        }

        let Some(processor) = component.query_interface::<IAudioProcessor>(&IID_IAUDIO_PROCESSOR)
        else {
            unsafe {
                let vtbl = &*(*component.as_ptr()).vtbl;
                let _ = (vtbl.base.terminate)(component.as_ptr() as *mut c_void);
            }
            return Err(Vst3Error::NullObject("IAudioProcessor"));
        };

        // Single-component (IComponent implements IEditController) vs split component/controller.
        let mut controller: Option<ComPtr<IEditController>> =
            component.query_interface::<IEditController>(&IID_IEDIT_CONTROLLER);
        let mut controller_is_separate = false;

        if controller.is_none() {
            let mut ctrl_cid: TUID = [0; 16];
            let cid_res = unsafe {
                let vtbl = &*(*component.as_ptr()).vtbl;
                (vtbl.get_controller_class_id)(component.as_ptr() as *mut c_void, &mut ctrl_cid)
            };
            if cid_res == K_RESULT_OK && ctrl_cid != [0; 16] {
                if let Ok(ctrl) =
                    module.create_raw_instance::<IEditController>(&ctrl_cid, &IID_IEDIT_CONTROLLER)
                {
                    let c_init = unsafe {
                        let vtbl = &*(*ctrl.as_ptr()).vtbl;
                        (vtbl.base.initialize)(ctrl.as_ptr() as *mut c_void, host_app.as_unknown())
                    };
                    if c_init == K_RESULT_OK {
                        controller = Some(ctrl);
                        controller_is_separate = true;
                    }
                }
            }
        }

        let mut comp_cp: Option<ComPtr<IConnectionPoint>> = None;
        let mut ctrl_cp: Option<ComPtr<IConnectionPoint>> = None;

        if let Some(ref ctrl) = controller {
            unsafe {
                let vtbl = &*(*ctrl.as_ptr()).vtbl;
                let _ = (vtbl.set_component_handler)(
                    ctrl.as_ptr() as *mut c_void,
                    handler.as_ptr() as *mut IComponentHandler,
                );
            }

            if controller_is_separate {
                if let (Some(cp1), Some(cp2)) = (
                    component.query_interface::<IConnectionPoint>(&IID_ICONNECTION_POINT),
                    ctrl.query_interface::<IConnectionPoint>(&IID_ICONNECTION_POINT),
                ) {
                    unsafe {
                        let v1 = &*(*cp1.as_ptr()).vtbl;
                        let v2 = &*(*cp2.as_ptr()).vtbl;
                        let _ = (v1.connect)(cp1.as_ptr() as *mut c_void, cp2.as_ptr());
                        let _ = (v2.connect)(cp2.as_ptr() as *mut c_void, cp1.as_ptr());
                    }
                    comp_cp = Some(cp1);
                    ctrl_cp = Some(cp2);
                }
            }

            // Sync initial processor state to controller (required by Steinberg spec & JUCE/Waves).
            let stream = MemoryStream::new();
            let ib = unsafe { &*stream.as_ptr() }.as_ibstream();
            let got = unsafe {
                let vtbl = &*(*component.as_ptr()).vtbl;
                (vtbl.get_state)(component.as_ptr() as *mut c_void, ib)
            };
            if got == K_RESULT_OK {
                unsafe { &*stream.as_ptr() }.rewind();
                unsafe {
                    let vtbl = &*(*ctrl.as_ptr()).vtbl;
                    let _ = (vtbl.set_component_state)(ctrl.as_ptr() as *mut c_void, ib);
                }
            }
        }

        Ok(Self {
            class_info,
            ctrl_cp,
            comp_cp,
            controller,
            controller_is_separate,
            processor,
            component,
            handler,
            host_app,
            is_active: false,
            is_processing: false,
            process_mode: ProcessMode::Realtime,
            sample_rate: 48_000.0,
            max_block_size: 0,
            active_in_channels: 0,
            active_out_channels: 0,
            has_audio_in_bus: false,
            has_audio_out_bus: false,
            in_scratch: Vec::new(),
            out_scratch: Vec::new(),
            in_ptrs: Vec::new(),
            out_ptrs: Vec::new(),
            in_params: HostParameterChanges::with_capacity(64),
            out_params: HostParameterChanges::with_capacity(64),
            in_events: HostEventList::with_capacity(64),
            out_events: HostEventList::with_capacity(64),
            pending_edits_buf: Vec::with_capacity(64),
            process_context: ProcessContext {
                state: K_PLAYING | K_CONT_TIME_VALID | K_TEMPO_VALID | K_TIME_SIG_VALID,
                sample_rate: 48_000.0,
                tempo: 120.0,
                time_sig_numerator: 4,
                time_sig_denominator: 4,
                ..Default::default()
            },
            _module: module,
        })
    }

    pub fn class_info(&self) -> &PluginClassInfo {
        &self.class_info
    }

    pub fn is_single_component(&self) -> bool {
        self.controller.is_some() && !self.controller_is_separate
    }

    pub fn has_controller(&self) -> bool {
        self.controller.is_some()
    }

    pub fn negotiated_input_channels(&self) -> usize {
        self.active_in_channels
    }

    pub fn negotiated_output_channels(&self) -> usize {
        self.active_out_channels
    }

    pub fn input_bus_infos(&self) -> Vec<AudioBusInfo> {
        self.read_audio_buses(K_INPUT)
    }

    pub fn output_bus_infos(&self) -> Vec<AudioBusInfo> {
        self.read_audio_buses(K_OUTPUT)
    }

    fn read_audio_buses(&self, dir: i32) -> Vec<AudioBusInfo> {
        let count = unsafe {
            let vtbl = &*(*self.component.as_ptr()).vtbl;
            (vtbl.get_bus_count)(self.component.as_ptr() as *mut c_void, K_AUDIO, dir)
        };
        if count <= 0 {
            return Vec::new();
        }
        let mut buses = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let mut raw = BusInfo::default();
            let res = unsafe {
                let vtbl = &*(*self.component.as_ptr()).vtbl;
                (vtbl.get_bus_info)(
                    self.component.as_ptr() as *mut c_void,
                    K_AUDIO,
                    dir,
                    idx,
                    &mut raw,
                )
            };
            if res == K_RESULT_OK {
                buses.push(AudioBusInfo {
                    index: idx as usize,
                    name: tchar_buf_to_string(&raw.name),
                    channel_count: raw.channel_count.max(0) as usize,
                    is_main: raw.bus_type == K_MAIN,
                    default_active: (raw.flags & 1) != 0,
                });
            }
        }
        buses
    }

    /// Negotiate bus arrangements (supports Mono `kSpeakerM = 1<<19`, Stereo, and multichannel),
    /// activate main audio buses, call `setupProcessing`, `setActive(true)`, and `setProcessing(true)`.
    pub fn prepare(&mut self, config: ProcessConfig) -> Result<()> {
        if config.sample_rate <= 0.0 || !config.sample_rate.is_finite() {
            return Err(Vst3Error::InvalidArgument("sample_rate must be positive finite"));
        }
        if config.max_block_size == 0 {
            return Err(Vst3Error::InvalidArgument("max_block_size must be >= 1"));
        }

        // Deactivate first if already active (VST3 requires setupProcessing while inactive).
        self.stop();

        // Check 32-bit float sample support (warn/fail only if explicitly rejected with non-OK/non-NotImpl).
        let can_f32 = unsafe {
            let vtbl = &*(*self.processor.as_ptr()).vtbl;
            (vtbl.can_process_sample_size)(self.processor.as_ptr() as *mut c_void, K_SAMPLE_32)
        };
        if can_f32 != K_RESULT_OK && can_f32 != K_NOT_IMPLEMENTED {
            return Err(Vst3Error::ComCall {
                method: "IAudioProcessor::canProcessSampleSize(kSample32)",
                code: can_f32,
            });
        }

        let in_buses = self.input_bus_infos();
        let out_buses = self.output_bus_infos();
        self.has_audio_in_bus = !in_buses.is_empty();
        self.has_audio_out_bus = !out_buses.is_empty();

        // Negotiate speaker arrangement BEFORE setupProcessing/setActive(true).
        // Important for mono CPU savings (many stereo/mono plugins halve DSP load in mono).
        let mut in_arrs: Vec<SpeakerArrangement> = in_buses
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if i == 0 && config.input_channels > 0 {
                    speaker_arrangement_for_channels(config.input_channels)
                } else {
                    speaker_arrangement_for_channels(b.channel_count)
                }
            })
            .collect();
        let mut out_arrs: Vec<SpeakerArrangement> = out_buses
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if i == 0 && config.output_channels > 0 {
                    speaker_arrangement_for_channels(config.output_channels)
                } else {
                    speaker_arrangement_for_channels(b.channel_count)
                }
            })
            .collect();

        if !in_arrs.is_empty() || !out_arrs.is_empty() {
            unsafe {
                let vtbl = &*(*self.processor.as_ptr()).vtbl;
                let _ = (vtbl.set_bus_arrangements)(
                    self.processor.as_ptr() as *mut c_void,
                    if in_arrs.is_empty() {
                        ptr::null_mut()
                    } else {
                        in_arrs.as_mut_ptr()
                    },
                    in_arrs.len() as i32,
                    if out_arrs.is_empty() {
                        ptr::null_mut()
                    } else {
                        out_arrs.as_mut_ptr()
                    },
                    out_arrs.len() as i32,
                );
            }
        }

        // Re-query negotiated channel counts via getBusArrangement / getBusInfo.
        let in_buses_after = self.input_bus_infos();
        let out_buses_after = self.output_bus_infos();

        self.active_in_channels = if self.has_audio_in_bus {
            self.query_bus_channel_count(K_INPUT, 0)
                .or_else(|| in_buses_after.first().map(|b| b.channel_count))
                .unwrap_or(config.input_channels)
        } else {
            0
        };
        self.active_out_channels = if self.has_audio_out_bus {
            self.query_bus_channel_count(K_OUTPUT, 0)
                .or_else(|| out_buses_after.first().map(|b| b.channel_count))
                .unwrap_or(config.output_channels)
        } else {
            0
        };

        // Activate main audio bus 0 for input & output, deactivate aux buses.
        for (i, _) in in_buses_after.iter().enumerate() {
            let enable: TBool = if i == 0 { 1 } else { 0 };
            unsafe {
                let vtbl = &*(*self.component.as_ptr()).vtbl;
                let _ = (vtbl.activate_bus)(
                    self.component.as_ptr() as *mut c_void,
                    K_AUDIO,
                    K_INPUT,
                    i as i32,
                    enable,
                );
            }
        }
        for (i, _) in out_buses_after.iter().enumerate() {
            let enable: TBool = if i == 0 { 1 } else { 0 };
            unsafe {
                let vtbl = &*(*self.component.as_ptr()).vtbl;
                let _ = (vtbl.activate_bus)(
                    self.component.as_ptr() as *mut c_void,
                    K_AUDIO,
                    K_OUTPUT,
                    i as i32,
                    enable,
                );
            }
        }

        // setupProcessing
        let mut setup = ProcessSetup {
            process_mode: config.mode.to_abi(),
            symbolic_sample_size: K_SAMPLE_32,
            max_samples_per_block: config.max_block_size as i32,
            sample_rate: config.sample_rate,
        };
        let setup_res = unsafe {
            let vtbl = &*(*self.processor.as_ptr()).vtbl;
            (vtbl.setup_processing)(self.processor.as_ptr() as *mut c_void, &mut setup)
        };
        if setup_res != K_RESULT_OK {
            return Err(Vst3Error::ComCall {
                method: "IAudioProcessor::setupProcessing",
                code: setup_res,
            });
        }

        // setActive(true)
        let act_res = unsafe {
            let vtbl = &*(*self.component.as_ptr()).vtbl;
            (vtbl.set_active)(self.component.as_ptr() as *mut c_void, 1)
        };
        if act_res != K_RESULT_OK {
            return Err(Vst3Error::ComCall {
                method: "IComponent::setActive(true)",
                code: act_res,
            });
        }
        self.is_active = true;

        // setProcessing(true) (kNotImplemented is allowed by VST3 spec for plugins that omit it).
        let proc_res = unsafe {
            let vtbl = &*(*self.processor.as_ptr()).vtbl;
            (vtbl.set_processing)(self.processor.as_ptr() as *mut c_void, 1)
        };
        if proc_res != K_RESULT_OK && proc_res != K_NOT_IMPLEMENTED {
            self.stop();
            return Err(Vst3Error::ComCall {
                method: "IAudioProcessor::setProcessing(true)",
                code: proc_res,
            });
        }
        self.is_processing = proc_res == K_RESULT_OK;

        self.process_mode = config.mode;
        self.sample_rate = config.sample_rate;
        self.max_block_size = config.max_block_size;
        self.process_context.sample_rate = config.sample_rate;
        self.process_context.project_time_samples = 0;
        self.process_context.continous_time_samples = 0;

        // Pre-allocate planar scratch buffers so `process_planar` performs zero heap allocations.
        self.in_scratch = (0..self.active_in_channels)
            .map(|_| vec![0.0f32; config.max_block_size])
            .collect();
        self.out_scratch = (0..self.active_out_channels)
            .map(|_| vec![0.0f32; config.max_block_size])
            .collect();
        self.in_ptrs = vec![ptr::null_mut(); self.active_in_channels];
        self.out_ptrs = vec![ptr::null_mut(); self.active_out_channels];

        Ok(())
    }

    fn query_bus_channel_count(&self, dir: i32, index: i32) -> Option<usize> {
        let mut arr: SpeakerArrangement = 0;
        let res = unsafe {
            let vtbl = &*(*self.processor.as_ptr()).vtbl;
            (vtbl.get_bus_arrangement)(self.processor.as_ptr() as *mut c_void, dir, index, &mut arr)
        };
        if res == K_RESULT_OK && arr != 0 {
            Some(arr.count_ones() as usize)
        } else {
            None
        }
    }

    /// Stop processing and deactivate component (`setProcessing(false)` -> `setActive(false)`).
    pub fn stop(&mut self) {
        if self.is_processing {
            unsafe {
                let vtbl = &*(*self.processor.as_ptr()).vtbl;
                let _ = (vtbl.set_processing)(self.processor.as_ptr() as *mut c_void, 0);
            }
            self.is_processing = false;
        }
        if self.is_active {
            unsafe {
                let vtbl = &*(*self.component.as_ptr()).vtbl;
                let _ = (vtbl.set_active)(self.component.as_ptr() as *mut c_void, 0);
            }
            self.is_active = false;
        }
    }

    /// Plugin's own reported algorithmic latency in samples (`IAudioProcessor::getLatencySamples`).
    pub fn latency_samples(&self) -> u32 {
        unsafe {
            let vtbl = &*(*self.processor.as_ptr()).vtbl;
            (vtbl.get_latency_samples)(self.processor.as_ptr() as *mut c_void)
        }
    }

    /// Plugin's reported tail length in samples (`IAudioProcessor::getTailSamples`).
    pub fn tail_samples(&self) -> u32 {
        unsafe {
            let vtbl = &*(*self.processor.as_ptr()).vtbl;
            (vtbl.get_tail_samples)(self.processor.as_ptr() as *mut c_void)
        }
    }

    /// Process a planar `f32` block of `num_samples` (`<= max_block_size`) with zero heap
    /// allocations.
    ///
    /// Preserves all finite `f32` outputs bit-transparently (no hard-clipping) and replaces
    /// non-finite (`NaN`/`Inf`) samples inline with `0.0` at the output boundary.
    pub fn process_planar(
        &mut self,
        inputs: &[&[f32]],
        outputs: &mut [&mut [f32]],
        num_samples: usize,
    ) -> Result<()> {
        if !self.is_active {
            return Err(Vst3Error::InvalidArgument(
                "Vst3Plugin::process_planar called before prepare()",
            ));
        }
        if num_samples > self.max_block_size {
            return Err(Vst3Error::InvalidArgument(
                "num_samples exceeds prepared max_block_size",
            ));
        }
        for ch in inputs {
            if ch.len() < num_samples {
                return Err(Vst3Error::InvalidArgument("input slice shorter than num_samples"));
            }
        }
        for ch in outputs.iter() {
            if ch.len() < num_samples {
                return Err(Vst3Error::InvalidArgument("output slice shorter than num_samples"));
            }
        }
        if num_samples == 0 {
            return Ok(());
        }

        // Copy caller's immutable input slices into pre-allocated mutable scratch buffers so
        // Rust aliasing guarantees hold even if a plugin writes to input pointers.
        for (ch_idx, scratch) in self.in_scratch.iter_mut().enumerate() {
            if let Some(src) = inputs.get(ch_idx) {
                scratch[..num_samples].copy_from_slice(&src[..num_samples]);
            } else {
                scratch[..num_samples].fill(0.0);
            }
            self.in_ptrs[ch_idx] = scratch.as_mut_ptr();
        }
        for (ch_idx, scratch) in self.out_scratch.iter_mut().enumerate() {
            scratch[..num_samples].fill(0.0);
            self.out_ptrs[ch_idx] = scratch.as_mut_ptr();
        }

        // Forward any pending parameter edits queued from the GUI thread without blocking.
        self.in_params.clear();
        self.out_params.clear();
        self.in_events.clear();
        self.out_events.clear();
        self.pending_edits_buf.clear();
        unsafe { &*self.handler.as_ptr() }.try_drain_edits(&mut self.pending_edits_buf);
        for edit in self.pending_edits_buf.drain(..) {
            self.in_params.push_change(edit.id, 0, edit.value);
        }

        let mut in_bus = AudioBusBuffers {
            num_channels: self.active_in_channels as i32,
            silence_flags: 0,
            buffers: AudioBusBuffersPtr {
                channel_buffers_32: if self.in_ptrs.is_empty() {
                    ptr::null_mut()
                } else {
                    self.in_ptrs.as_mut_ptr()
                },
            },
        };
        let mut out_bus = AudioBusBuffers {
            num_channels: self.active_out_channels as i32,
            silence_flags: 0,
            buffers: AudioBusBuffersPtr {
                channel_buffers_32: if self.out_ptrs.is_empty() {
                    ptr::null_mut()
                } else {
                    self.out_ptrs.as_mut_ptr()
                },
            },
        };

        let mut data = ProcessData {
            process_mode: self.process_mode.to_abi(),
            symbolic_sample_size: K_SAMPLE_32,
            num_samples: num_samples as i32,
            num_inputs: if self.has_audio_in_bus { 1 } else { 0 },
            num_outputs: if self.has_audio_out_bus { 1 } else { 0 },
            inputs: if self.has_audio_in_bus {
                &mut in_bus
            } else {
                ptr::null_mut()
            },
            outputs: if self.has_audio_out_bus {
                &mut out_bus
            } else {
                ptr::null_mut()
            },
            input_parameter_changes: self.in_params.as_raw(),
            output_parameter_changes: self.out_params.as_raw(),
            input_events: self.in_events.as_raw(),
            output_events: self.out_events.as_raw(),
            process_context: &mut self.process_context,
        };

        let res = unsafe {
            let vtbl = &*(*self.processor.as_ptr()).vtbl;
            (vtbl.process)(self.processor.as_ptr() as *mut c_void, &mut data)
        };

        self.process_context.project_time_samples = self
            .process_context
            .project_time_samples
            .wrapping_add(num_samples as i64);
        self.process_context.continous_time_samples = self
            .process_context
            .continous_time_samples
            .wrapping_add(num_samples as i64);

        if res != K_RESULT_OK {
            return Err(Vst3Error::ComCall {
                method: "IAudioProcessor::process",
                code: res,
            });
        }

        // Copy outputs bit-transparently with inline non-finite guard only (no hard-clipping).
        for (ch_idx, dst) in outputs.iter_mut().enumerate() {
            if let Some(src) = self.out_scratch.get(ch_idx) {
                for (out_s, &s) in dst[..num_samples].iter_mut().zip(&src[..num_samples]) {
                    *out_s = if s.is_finite() { s } else { 0.0 };
                }
            } else {
                dst[..num_samples].fill(0.0);
            }
        }

        Ok(())
    }

    /// Save both `IComponent::getState` and `IEditController::getState` via memory-backed `IBStream`.
    ///
    /// Empty or `kNotImplemented` controller state is treated as non-fatal (empty `controller_state`).
    pub fn save_state(&self) -> Result<PluginPresetState> {
        let comp_stream = MemoryStream::new();
        let comp_ib = unsafe { &*comp_stream.as_ptr() }.as_ibstream();
        let res = unsafe {
            let vtbl = &*(*self.component.as_ptr()).vtbl;
            (vtbl.get_state)(self.component.as_ptr() as *mut c_void, comp_ib)
        };
        if res != K_RESULT_OK && res != K_NOT_IMPLEMENTED {
            return Err(Vst3Error::ComCall {
                method: "IComponent::getState",
                code: res,
            });
        }
        let component_state = unsafe { &*comp_stream.as_ptr() }.snapshot_bytes();

        let mut controller_state = Vec::new();
        if let Some(ref ctrl) = self.controller {
            let ctrl_stream = MemoryStream::new();
            let ctrl_ib = unsafe { &*ctrl_stream.as_ptr() }.as_ibstream();
            let cres = unsafe {
                let vtbl = &*(*ctrl.as_ptr()).vtbl;
                (vtbl.get_state)(ctrl.as_ptr() as *mut c_void, ctrl_ib)
            };
            if cres == K_RESULT_OK {
                controller_state = unsafe { &*ctrl_stream.as_ptr() }.snapshot_bytes();
            }
        }

        Ok(PluginPresetState {
            component_state,
            controller_state,
        })
    }

    /// Restore preset state in Steinberg-mandated order:
    /// `IComponent::setState(comp)` -> rewind -> `IEditController::setComponentState(comp)`
    /// -> optional `IEditController::setState(ctrl)`.
    pub fn load_state(&mut self, state: &PluginPresetState) -> Result<()> {
        if !state.component_state.is_empty() {
            let comp_stream = MemoryStream::from_bytes(state.component_state.clone());
            let comp_ib = unsafe { &*comp_stream.as_ptr() }.as_ibstream();
            let res = unsafe {
                let vtbl = &*(*self.component.as_ptr()).vtbl;
                (vtbl.set_state)(self.component.as_ptr() as *mut c_void, comp_ib)
            };
            if res != K_RESULT_OK && res != K_NOT_IMPLEMENTED {
                return Err(Vst3Error::ComCall {
                    method: "IComponent::setState",
                    code: res,
                });
            }
            if let Some(ref ctrl) = self.controller {
                unsafe { &*comp_stream.as_ptr() }.rewind();
                let sync_res = unsafe {
                    let vtbl = &*(*ctrl.as_ptr()).vtbl;
                    (vtbl.set_component_state)(ctrl.as_ptr() as *mut c_void, comp_ib)
                };
                if sync_res != K_RESULT_OK && sync_res != K_NOT_IMPLEMENTED {
                    return Err(Vst3Error::ComCall {
                        method: "IEditController::setComponentState",
                        code: sync_res,
                    });
                }
            }
        }

        if !state.controller_state.is_empty() {
            if let Some(ref ctrl) = self.controller {
                let ctrl_stream = MemoryStream::from_bytes(state.controller_state.clone());
                let ctrl_ib = unsafe { &*ctrl_stream.as_ptr() }.as_ibstream();
                let cres = unsafe {
                    let vtbl = &*(*ctrl.as_ptr()).vtbl;
                    (vtbl.set_state)(ctrl.as_ptr() as *mut c_void, ctrl_ib)
                };
                if cres != K_RESULT_OK && cres != K_NOT_IMPLEMENTED {
                    return Err(Vst3Error::ComCall {
                        method: "IEditController::setState",
                        code: cres,
                    });
                }
            }
        }

        Ok(())
    }

    pub fn parameter_count(&self) -> usize {
        let Some(ref ctrl) = self.controller else {
            return 0;
        };
        let n = unsafe {
            let vtbl = &*(*ctrl.as_ptr()).vtbl;
            (vtbl.get_parameter_count)(ctrl.as_ptr() as *mut c_void)
        };
        n.max(0) as usize
    }

    pub fn parameter_info(&self, index: usize) -> Option<PluginParameterInfo> {
        let ctrl = self.controller.as_ref()?;
        let mut raw = ParameterInfo::default();
        let res = unsafe {
            let vtbl = &*(*ctrl.as_ptr()).vtbl;
            (vtbl.get_parameter_info)(ctrl.as_ptr() as *mut c_void, index as i32, &mut raw)
        };
        if res == K_RESULT_OK {
            Some(PluginParameterInfo {
                id: raw.id,
                title: tchar_buf_to_string(&raw.title),
                short_title: tchar_buf_to_string(&raw.short_title),
                units: tchar_buf_to_string(&raw.units),
                step_count: raw.step_count,
                default_normalized_value: raw.default_normalized_value,
                unit_id: raw.unit_id,
                flags: raw.flags,
            })
        } else {
            None
        }
    }

    pub fn get_parameter(&self, id: ParamID) -> Option<f64> {
        let ctrl = self.controller.as_ref()?;
        let v = unsafe {
            let vtbl = &*(*ctrl.as_ptr()).vtbl;
            (vtbl.get_param_normalized)(ctrl.as_ptr() as *mut c_void, id)
        };
        Some(v)
    }

    /// Set a normalized parameter (`0.0..=1.0`) on the controller and queue it for the next
    /// audio processing block.
    pub fn set_parameter(&mut self, id: ParamID, value_normalized: f64) -> Result<()> {
        if let Some(ref ctrl) = self.controller {
            let res = unsafe {
                let vtbl = &*(*ctrl.as_ptr()).vtbl;
                (vtbl.set_param_normalized)(ctrl.as_ptr() as *mut c_void, id, value_normalized)
            };
            if res != K_RESULT_OK && res != K_NOT_IMPLEMENTED {
                return Err(Vst3Error::ComCall {
                    method: "IEditController::setParamNormalized",
                    code: res,
                });
            }
        }
        // Also queue into ComponentHandler so next `process_planar` passes it via `IParameterChanges`.
        unsafe {
            let h = self.handler.as_ptr() as *mut IComponentHandler;
            let vtbl = &*(*h).vtbl;
            let _ = (vtbl.perform_edit)(h as *mut c_void, id, value_normalized);
        }
        Ok(())
    }

    /// Create the plugin's native editor `IPlugView` (`IEditController::createView("editor")`).
    pub fn create_editor_view(&self) -> Result<ComPtr<IPlugView>> {
        let Some(ref ctrl) = self.controller else {
            return Err(Vst3Error::NoEditor);
        };
        let raw = unsafe {
            let vtbl = &*(*ctrl.as_ptr()).vtbl;
            (vtbl.create_view)(
                ctrl.as_ptr() as *mut c_void,
                VIEW_TYPE_EDITOR.as_ptr() as FIDString,
            )
        };
        unsafe { ComPtr::from_raw(raw) }.ok_or(Vst3Error::NoEditor)
    }

    /// Drain any `restartComponent` bitmask flags reported by the plugin since the last check.
    pub fn take_restart_flags(&self) -> u32 {
        unsafe { &*self.handler.as_ptr() }.take_restart_flags()
    }
}

impl Drop for Vst3Plugin {
    fn drop(&mut self) {
        self.stop();

        if let (Some(ref cp1), Some(ref cp2)) = (&self.comp_cp, &self.ctrl_cp) {
            unsafe {
                let v1 = &*(*cp1.as_ptr()).vtbl;
                let v2 = &*(*cp2.as_ptr()).vtbl;
                let _ = (v1.disconnect)(cp1.as_ptr() as *mut c_void, cp2.as_ptr());
                let _ = (v2.disconnect)(cp2.as_ptr() as *mut c_void, cp1.as_ptr());
            }
        }

        if let Some(ref ctrl) = self.controller {
            unsafe {
                let vtbl = &*(*ctrl.as_ptr()).vtbl;
                let _ = (vtbl.set_component_handler)(ctrl.as_ptr() as *mut c_void, ptr::null_mut());
                if self.controller_is_separate {
                    let _ = (vtbl.base.terminate)(ctrl.as_ptr() as *mut c_void);
                }
            }
        }

        unsafe {
            let vtbl = &*(*self.component.as_ptr()).vtbl;
            let _ = (vtbl.base.terminate)(self.component.as_ptr() as *mut c_void);
        }

        let _ = &self.host_app;
    }
}
