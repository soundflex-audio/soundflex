//! Exact Steinberg VST3 COM ABI definitions for Windows (`COM_COMPATIBLE = 1`).
//!
//! All interface vtables use single-inheritance `#[repr(C)]` layout with `extern "system"`
//! (`__stdcall` / Win64) calling convention, matching the official Steinberg VST3 SDK headers.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals, dead_code)]

use core::ffi::{c_char, c_void};

// ============================================================================
// Primitive VST3 types & Windows COM HRESULT codes (`COM_COMPATIBLE = 1`)
// ============================================================================

pub type TBool = u8;
pub type TChar = u16;
pub type FIDString = *const c_char;
pub type TResult = i32;
pub type TUID = [u8; 16];
pub type ParamID = u32;
pub type ParamValue = f64;
pub type SpeakerArrangement = u64;
pub type String128 = [TChar; 128];

pub const K_RESULT_OK: TResult = 0x0000_0000u32 as i32;
pub const K_RESULT_TRUE: TResult = K_RESULT_OK;
pub const K_RESULT_FALSE: TResult = 0x0000_0001u32 as i32;
pub const K_NO_INTERFACE: TResult = 0x8000_4002u32 as i32;
pub const K_NOT_IMPLEMENTED: TResult = 0x8000_4001u32 as i32;
pub const K_INVALID_ARGUMENT: TResult = 0x8007_0057u32 as i32;
pub const K_INTERNAL_ERROR: TResult = 0x8000_4005u32 as i32;
pub const K_NOT_INITIALIZED: TResult = 0x8000_FFFFu32 as i32;
pub const K_OUT_OF_MEMORY: TResult = 0x8007_000Eu32 as i32;

/// Convert Steinberg's 4-word `INLINE_UID(l1, l2, l3, l4)` into Windows COM little-endian `TUID`.
///
/// Matches `COM_COMPATIBLE = 1` in Steinberg `pluginterfaces/base/funknown.h`:
/// - `l1` -> `Data1` (little-endian `u32`)
/// - `l2 >> 16` -> `Data2` (little-endian `u16`)
/// - `l2 & 0xFFFF` -> `Data3` (little-endian `u16`)
/// - `l3`, `l4` -> `Data4[0..8]` (big-endian bytes)
pub const fn com_uid(l1: u32, l2: u32, l3: u32, l4: u32) -> TUID {
    [
        (l1 & 0xFF) as u8,
        ((l1 >> 8) & 0xFF) as u8,
        ((l1 >> 16) & 0xFF) as u8,
        ((l1 >> 24) & 0xFF) as u8,
        ((l2 >> 16) & 0xFF) as u8,
        ((l2 >> 24) & 0xFF) as u8,
        (l2 & 0xFF) as u8,
        ((l2 >> 8) & 0xFF) as u8,
        ((l3 >> 24) & 0xFF) as u8,
        ((l3 >> 16) & 0xFF) as u8,
        ((l3 >> 8) & 0xFF) as u8,
        (l3 & 0xFF) as u8,
        ((l4 >> 24) & 0xFF) as u8,
        ((l4 >> 16) & 0xFF) as u8,
        ((l4 >> 8) & 0xFF) as u8,
        (l4 & 0xFF) as u8,
    ]
}

/// Format a 16-byte `TUID` as uppercase hex (32 chars).
pub fn format_tuid(uid: &TUID) -> String {
    let mut s = String::with_capacity(32);
    for b in uid {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02X}");
    }
    s
}

// ============================================================================
// Official Steinberg VST3 Interface IDs (Windows COM_COMPATIBLE byte order)
// ============================================================================

pub const IID_FUNKNOWN: TUID = com_uid(0x0000_0000, 0x0000_0000, 0xC000_0000, 0x0000_0046);
pub const IID_IPLUGIN_BASE: TUID = com_uid(0x2288_8DDB, 0x156E_45AE, 0x8358_B348, 0x0819_0625);
pub const IID_IPLUGIN_FACTORY: TUID = com_uid(0x7A4D_811C, 0x5211_4A1F, 0xAED9_D2EE, 0x0B43_BF9F);
pub const IID_IPLUGIN_FACTORY2: TUID = com_uid(0x0007_B650, 0xF24B_4C0B, 0xA464_EDB9, 0xF00B_2ABB);
pub const IID_IPLUGIN_FACTORY3: TUID = com_uid(0x4555_A2AB, 0xC123_4E57, 0x9B12_2910, 0x3687_8931);
pub const IID_IBSTREAM: TUID = com_uid(0xC3BF_6EA2, 0x3099_4752, 0x9B6B_F990, 0x1EE3_3E9B);
pub const IID_ICOMPONENT: TUID = com_uid(0xE831_FF31, 0xF2D5_4301, 0x928E_BBEE, 0x2569_7802);
pub const IID_IAUDIO_PROCESSOR: TUID = com_uid(0x4204_3F99, 0xB7DA_453C, 0xA569_E79D, 0x9AAE_C33D);
pub const IID_IEDIT_CONTROLLER: TUID = com_uid(0xDCD7_BBE3, 0x7742_448D, 0xA874_AACC, 0x979C_759E);
pub const IID_ICOMPONENT_HANDLER: TUID = com_uid(0x93A0_BEA3, 0x0BD0_45DB, 0x8E89_0B0C, 0xC1E4_6AC6);
pub const IID_ICONNECTION_POINT: TUID = com_uid(0x70A4_156F, 0x6E6E_4026, 0x9891_48BF, 0xAA60_D8D1);
pub const IID_IPLUG_VIEW: TUID = com_uid(0x5BC3_2507, 0xD060_49EA, 0xA615_1B52, 0x2B75_5B29);
pub const IID_IPLUG_FRAME: TUID = com_uid(0x367F_AF01, 0xAFA9_4693, 0x8D4D_A2A0, 0xED08_82A3);
pub const IID_IPARAMETER_CHANGES: TUID = com_uid(0xA477_9663, 0x0BB6_4A56, 0xB443_84A8, 0x466F_EB9D);
pub const IID_IPARAM_VALUE_QUEUE: TUID = com_uid(0x0126_3A18, 0xED07_4F6F, 0x98C9_D356, 0x4686_F9BA);
pub const IID_IHOST_APPLICATION: TUID = com_uid(0x58E5_95CC, 0xDB2D_4969, 0x8B6A_AF8C, 0x36A6_64E5);
pub const IID_IEVENT_LIST: TUID = com_uid(0x3A2C_4214, 0x3463_49FE, 0xB2C4_F397, 0xB969_5A44);
pub const IID_IMESSAGE: TUID = com_uid(0x936F_033B, 0xC6C0_47DB, 0xBB08_82F8, 0x13C1_E613);
pub const IID_IATTRIBUTE_LIST: TUID = com_uid(0x1E5F_0AEB, 0xCC7F_4533, 0xA254_4011, 0x38AD_5EE4);

// ============================================================================
// Constants & Enums
// ============================================================================

pub const K_AUDIO_MODULE_CLASS: &str = "Audio Module Class";

// MediaType
pub const K_AUDIO: i32 = 0;
pub const K_EVENT: i32 = 1;

// BusDirection
pub const K_INPUT: i32 = 0;
pub const K_OUTPUT: i32 = 1;

// BusType
pub const K_MAIN: i32 = 0;
pub const K_AUX: i32 = 1;

// ProcessModes
pub const K_REALTIME: i32 = 0;
pub const K_PREFETCH: i32 = 1;
pub const K_OFFLINE: i32 = 2;

// SymbolicSampleSizes
pub const K_SAMPLE_32: i32 = 0;
pub const K_SAMPLE_64: i32 = 1;

// IBStream SeekMode
pub const K_IB_SEEK_SET: i32 = 0;
pub const K_IB_SEEK_CUR: i32 = 1;
pub const K_IB_SEEK_END: i32 = 2;

// Speaker arrangements
pub const K_SPEAKER_EMPTY: SpeakerArrangement = 0;
pub const K_SPEAKER_L: SpeakerArrangement = 1 << 0;
pub const K_SPEAKER_R: SpeakerArrangement = 1 << 1;
pub const K_SPEAKER_M: SpeakerArrangement = 1 << 19;
pub const K_ARR_MONO: SpeakerArrangement = K_SPEAKER_M;
pub const K_ARR_STEREO: SpeakerArrangement = K_SPEAKER_L | K_SPEAKER_R;

/// Standard speaker arrangement for a given channel count (1=Mono, 2=Stereo, N=(1<<N)-1).
pub const fn speaker_arrangement_for_channels(channels: usize) -> SpeakerArrangement {
    match channels {
        0 => K_SPEAKER_EMPTY,
        1 => K_ARR_MONO,
        2 => K_ARR_STEREO,
        n if n < 64 => (1u64 << n) - 1,
        _ => u64::MAX,
    }
}

// ProcessContext::StatesAndFlags
pub const K_PLAYING: u32 = 1 << 1;
pub const K_SYSTEM_TIME_VALID: u32 = 1 << 8;
pub const K_CONT_TIME_VALID: u32 = 1 << 17;
pub const K_TEMPO_VALID: u32 = 1 << 10;
pub const K_TIME_SIG_VALID: u32 = 1 << 13;

// View strings (NUL-terminated ASCII)
pub const VIEW_TYPE_EDITOR: &[u8] = b"editor\0";
pub const PLATFORM_TYPE_HWND: &[u8] = b"HWND\0";

// ============================================================================
// Data Structures
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PFactoryInfo {
    pub vendor: [c_char; 64],
    pub url: [c_char; 256],
    pub email: [c_char; 128],
    pub flags: i32,
}

impl Default for PFactoryInfo {
    fn default() -> Self {
        Self {
            vendor: [0; 64],
            url: [0; 256],
            email: [0; 128],
            flags: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PClassInfo {
    pub cid: TUID,
    pub cardinality: i32,
    pub category: [c_char; 32],
    pub name: [c_char; 64],
}

impl Default for PClassInfo {
    fn default() -> Self {
        Self {
            cid: [0; 16],
            cardinality: 0,
            category: [0; 32],
            name: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PClassInfo2 {
    pub cid: TUID,
    pub cardinality: i32,
    pub category: [c_char; 32],
    pub name: [c_char; 64],
    pub class_flags: u32,
    pub sub_categories: [c_char; 128],
    pub vendor: [c_char; 64],
    pub version: [c_char; 64],
    pub sdk_version: [c_char; 64],
}

impl Default for PClassInfo2 {
    fn default() -> Self {
        Self {
            cid: [0; 16],
            cardinality: 0,
            category: [0; 32],
            name: [0; 64],
            class_flags: 0,
            sub_categories: [0; 128],
            vendor: [0; 64],
            version: [0; 64],
            sdk_version: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PClassInfoW {
    pub cid: TUID,
    pub cardinality: i32,
    pub category: [c_char; 32],
    pub name: [TChar; 64],
    pub class_flags: u32,
    pub sub_categories: [c_char; 128],
    pub vendor: [TChar; 64],
    pub version: [TChar; 64],
    pub sdk_version: [TChar; 64],
}

impl Default for PClassInfoW {
    fn default() -> Self {
        Self {
            cid: [0; 16],
            cardinality: 0,
            category: [0; 32],
            name: [0; 64],
            class_flags: 0,
            sub_categories: [0; 128],
            vendor: [0; 64],
            version: [0; 64],
            sdk_version: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BusInfo {
    pub media_type: i32,
    pub direction: i32,
    pub channel_count: i32,
    pub name: String128,
    pub bus_type: i32,
    pub flags: u32,
}

impl Default for BusInfo {
    fn default() -> Self {
        Self {
            media_type: 0,
            direction: 0,
            channel_count: 0,
            name: [0; 128],
            bus_type: 0,
            flags: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RoutingInfo {
    pub media_type: i32,
    pub bus_index: i32,
    pub channel: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ParameterInfo {
    pub id: ParamID,
    pub title: String128,
    pub short_title: String128,
    pub units: String128,
    pub step_count: i32,
    pub default_normalized_value: ParamValue,
    pub unit_id: i32,
    pub flags: i32,
}

impl Default for ParameterInfo {
    fn default() -> Self {
        Self {
            id: 0,
            title: [0; 128],
            short_title: [0; 128],
            units: [0; 128],
            step_count: 0,
            default_normalized_value: 0.0,
            unit_id: 0,
            flags: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ProcessSetup {
    pub process_mode: i32,
    pub symbolic_sample_size: i32,
    pub max_samples_per_block: i32,
    pub sample_rate: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union AudioBusBuffersPtr {
    pub channel_buffers_32: *mut *mut f32,
    pub channel_buffers_64: *mut *mut f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AudioBusBuffers {
    pub num_channels: i32,
    pub silence_flags: u64,
    pub buffers: AudioBusBuffersPtr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Chord {
    pub key_note: u8,
    pub root_note: u8,
    pub chord_mask: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FrameRate {
    pub frames_per_second: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ProcessContext {
    pub state: u32,
    pub sample_rate: f64,
    pub project_time_samples: i64,
    pub system_time: i64,
    pub continous_time_samples: i64,
    pub project_time_music: f64,
    pub bar_position_music: f64,
    pub cycle_start_music: f64,
    pub cycle_end_music: f64,
    pub tempo: f64,
    pub time_sig_numerator: i32,
    pub time_sig_denominator: i32,
    pub chord: Chord,
    pub smpte_offset_subframes: i32,
    pub frame_rate: FrameRate,
    pub samples_to_next_clock: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessData {
    pub process_mode: i32,
    pub symbolic_sample_size: i32,
    pub num_samples: i32,
    pub num_inputs: i32,
    pub num_outputs: i32,
    pub inputs: *mut AudioBusBuffers,
    pub outputs: *mut AudioBusBuffers,
    pub input_parameter_changes: *mut IParameterChanges,
    pub output_parameter_changes: *mut IParameterChanges,
    pub input_events: *mut IEventList,
    pub output_events: *mut IEventList,
    pub process_context: *mut ProcessContext,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ViewRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl ViewRect {
    pub const fn width(&self) -> i32 {
        self.right - self.left
    }

    pub const fn height(&self) -> i32 {
        self.bottom - self.top
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NoteOnEvent {
    pub channel: i16,
    pub pitch: i16,
    pub tuning: f32,
    pub velocity: f32,
    pub length: i32,
    pub note_id: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NoteOffEvent {
    pub channel: i16,
    pub pitch: i16,
    pub velocity: f32,
    pub note_id: i32,
    pub tuning: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DataEvent {
    pub size: u32,
    pub data_type: u32,
    pub bytes: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NoteExpressionTextEvent {
    pub type_id: u32,
    pub note_id: i32,
    pub text_len: u32,
    pub text: *const TChar,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union EventData {
    pub note_on: NoteOnEvent,
    pub note_off: NoteOffEvent,
    pub data: DataEvent,
    pub note_expression_text: NoteExpressionTextEvent,
    pub raw: [u8; 24],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub bus_index: i32,
    pub sample_offset: i32,
    pub ppq_position: f64,
    pub flags: u16,
    pub event_type: u16,
    pub data: EventData,
}

// ============================================================================
// COM Interface Structs & Vtables
// ============================================================================

#[repr(C)]
pub struct FUnknownVtbl {
    pub query_interface:
        unsafe extern "system" fn(this: *mut c_void, iid: *const TUID, obj: *mut *mut c_void) -> TResult,
    pub add_ref: unsafe extern "system" fn(this: *mut c_void) -> u32,
    pub release: unsafe extern "system" fn(this: *mut c_void) -> u32,
}

#[repr(C)]
pub struct FUnknown {
    pub vtbl: *const FUnknownVtbl,
}

#[repr(C)]
pub struct IPluginBaseVtbl {
    pub base: FUnknownVtbl,
    pub initialize:
        unsafe extern "system" fn(this: *mut c_void, context: *mut FUnknown) -> TResult,
    pub terminate: unsafe extern "system" fn(this: *mut c_void) -> TResult,
}

#[repr(C)]
pub struct IPluginBase {
    pub vtbl: *const IPluginBaseVtbl,
}

#[repr(C)]
pub struct IPluginFactoryVtbl {
    pub base: FUnknownVtbl,
    pub get_factory_info:
        unsafe extern "system" fn(this: *mut c_void, info: *mut PFactoryInfo) -> TResult,
    pub count_classes: unsafe extern "system" fn(this: *mut c_void) -> i32,
    pub get_class_info:
        unsafe extern "system" fn(this: *mut c_void, index: i32, info: *mut PClassInfo) -> TResult,
    pub create_instance: unsafe extern "system" fn(
        this: *mut c_void,
        cid: FIDString,
        iid: FIDString,
        obj: *mut *mut c_void,
    ) -> TResult,
}

#[repr(C)]
pub struct IPluginFactory {
    pub vtbl: *const IPluginFactoryVtbl,
}

#[repr(C)]
pub struct IPluginFactory2Vtbl {
    pub base: IPluginFactoryVtbl,
    pub get_class_info2:
        unsafe extern "system" fn(this: *mut c_void, index: i32, info: *mut PClassInfo2) -> TResult,
}

#[repr(C)]
pub struct IPluginFactory2 {
    pub vtbl: *const IPluginFactory2Vtbl,
}

#[repr(C)]
pub struct IPluginFactory3Vtbl {
    pub base: IPluginFactory2Vtbl,
    pub get_class_info_unicode:
        unsafe extern "system" fn(this: *mut c_void, index: i32, info: *mut PClassInfoW) -> TResult,
    pub set_host_context:
        unsafe extern "system" fn(this: *mut c_void, context: *mut FUnknown) -> TResult,
}

#[repr(C)]
pub struct IPluginFactory3 {
    pub vtbl: *const IPluginFactory3Vtbl,
}

#[repr(C)]
pub struct IBStreamVtbl {
    pub base: FUnknownVtbl,
    pub read: unsafe extern "system" fn(
        this: *mut c_void,
        buffer: *mut c_void,
        num_bytes: i32,
        num_bytes_read: *mut i32,
    ) -> TResult,
    pub write: unsafe extern "system" fn(
        this: *mut c_void,
        buffer: *const c_void,
        num_bytes: i32,
        num_bytes_written: *mut i32,
    ) -> TResult,
    pub seek: unsafe extern "system" fn(
        this: *mut c_void,
        pos: i64,
        mode: i32,
        result: *mut i64,
    ) -> TResult,
    pub tell: unsafe extern "system" fn(this: *mut c_void, pos: *mut i64) -> TResult,
}

#[repr(C)]
pub struct IBStream {
    pub vtbl: *const IBStreamVtbl,
}

#[repr(C)]
pub struct IComponentVtbl {
    pub base: IPluginBaseVtbl,
    pub get_controller_class_id:
        unsafe extern "system" fn(this: *mut c_void, class_id: *mut TUID) -> TResult,
    pub set_io_mode: unsafe extern "system" fn(this: *mut c_void, mode: i32) -> TResult,
    pub get_bus_count:
        unsafe extern "system" fn(this: *mut c_void, media_type: i32, dir: i32) -> i32,
    pub get_bus_info: unsafe extern "system" fn(
        this: *mut c_void,
        media_type: i32,
        dir: i32,
        index: i32,
        bus: *mut BusInfo,
    ) -> TResult,
    pub get_routing_info: unsafe extern "system" fn(
        this: *mut c_void,
        in_info: *mut RoutingInfo,
        out_info: *mut RoutingInfo,
    ) -> TResult,
    pub activate_bus: unsafe extern "system" fn(
        this: *mut c_void,
        media_type: i32,
        dir: i32,
        index: i32,
        state: TBool,
    ) -> TResult,
    pub set_active: unsafe extern "system" fn(this: *mut c_void, state: TBool) -> TResult,
    pub set_state: unsafe extern "system" fn(this: *mut c_void, state: *mut IBStream) -> TResult,
    pub get_state: unsafe extern "system" fn(this: *mut c_void, state: *mut IBStream) -> TResult,
}

#[repr(C)]
pub struct IComponent {
    pub vtbl: *const IComponentVtbl,
}

#[repr(C)]
pub struct IAudioProcessorVtbl {
    pub base: FUnknownVtbl,
    pub set_bus_arrangements: unsafe extern "system" fn(
        this: *mut c_void,
        inputs: *mut SpeakerArrangement,
        num_ins: i32,
        outputs: *mut SpeakerArrangement,
        num_outs: i32,
    ) -> TResult,
    pub get_bus_arrangement: unsafe extern "system" fn(
        this: *mut c_void,
        dir: i32,
        index: i32,
        arr: *mut SpeakerArrangement,
    ) -> TResult,
    pub can_process_sample_size:
        unsafe extern "system" fn(this: *mut c_void, symbolic_sample_size: i32) -> TResult,
    pub get_latency_samples: unsafe extern "system" fn(this: *mut c_void) -> u32,
    pub setup_processing:
        unsafe extern "system" fn(this: *mut c_void, setup: *mut ProcessSetup) -> TResult,
    pub set_processing: unsafe extern "system" fn(this: *mut c_void, state: TBool) -> TResult,
    pub process: unsafe extern "system" fn(this: *mut c_void, data: *mut ProcessData) -> TResult,
    pub get_tail_samples: unsafe extern "system" fn(this: *mut c_void) -> u32,
}

#[repr(C)]
pub struct IAudioProcessor {
    pub vtbl: *const IAudioProcessorVtbl,
}

#[repr(C)]
pub struct IEditControllerVtbl {
    pub base: IPluginBaseVtbl,
    pub set_component_state:
        unsafe extern "system" fn(this: *mut c_void, state: *mut IBStream) -> TResult,
    pub set_state: unsafe extern "system" fn(this: *mut c_void, state: *mut IBStream) -> TResult,
    pub get_state: unsafe extern "system" fn(this: *mut c_void, state: *mut IBStream) -> TResult,
    pub get_parameter_count: unsafe extern "system" fn(this: *mut c_void) -> i32,
    pub get_parameter_info: unsafe extern "system" fn(
        this: *mut c_void,
        param_index: i32,
        info: *mut ParameterInfo,
    ) -> TResult,
    pub get_param_string_by_value: unsafe extern "system" fn(
        this: *mut c_void,
        id: ParamID,
        value_normalized: ParamValue,
        string: *mut String128,
    ) -> TResult,
    pub get_param_value_by_string: unsafe extern "system" fn(
        this: *mut c_void,
        id: ParamID,
        string: *const TChar,
        value_normalized: *mut ParamValue,
    ) -> TResult,
    pub normalized_param_to_plain: unsafe extern "system" fn(
        this: *mut c_void,
        id: ParamID,
        value_normalized: ParamValue,
    ) -> ParamValue,
    pub plain_param_to_normalized: unsafe extern "system" fn(
        this: *mut c_void,
        id: ParamID,
        plain_value: ParamValue,
    ) -> ParamValue,
    pub get_param_normalized:
        unsafe extern "system" fn(this: *mut c_void, id: ParamID) -> ParamValue,
    pub set_param_normalized: unsafe extern "system" fn(
        this: *mut c_void,
        id: ParamID,
        value: ParamValue,
    ) -> TResult,
    pub set_component_handler: unsafe extern "system" fn(
        this: *mut c_void,
        handler: *mut IComponentHandler,
    ) -> TResult,
    pub create_view:
        unsafe extern "system" fn(this: *mut c_void, name: FIDString) -> *mut IPlugView,
}

#[repr(C)]
pub struct IEditController {
    pub vtbl: *const IEditControllerVtbl,
}

#[repr(C)]
pub struct IComponentHandlerVtbl {
    pub base: FUnknownVtbl,
    pub begin_edit: unsafe extern "system" fn(this: *mut c_void, id: ParamID) -> TResult,
    pub perform_edit: unsafe extern "system" fn(
        this: *mut c_void,
        id: ParamID,
        value_normalized: ParamValue,
    ) -> TResult,
    pub end_edit: unsafe extern "system" fn(this: *mut c_void, id: ParamID) -> TResult,
    pub restart_component: unsafe extern "system" fn(this: *mut c_void, flags: i32) -> TResult,
}

#[repr(C)]
pub struct IComponentHandler {
    pub vtbl: *const IComponentHandlerVtbl,
}

#[repr(C)]
pub struct IConnectionPointVtbl {
    pub base: FUnknownVtbl,
    pub connect:
        unsafe extern "system" fn(this: *mut c_void, other: *mut IConnectionPoint) -> TResult,
    pub disconnect:
        unsafe extern "system" fn(this: *mut c_void, other: *mut IConnectionPoint) -> TResult,
    pub notify: unsafe extern "system" fn(this: *mut c_void, message: *mut IMessage) -> TResult,
}

#[repr(C)]
pub struct IConnectionPoint {
    pub vtbl: *const IConnectionPointVtbl,
}

#[repr(C)]
pub struct IPlugViewVtbl {
    pub base: FUnknownVtbl,
    pub is_platform_type_supported:
        unsafe extern "system" fn(this: *mut c_void, platform_type: FIDString) -> TResult,
    pub attached: unsafe extern "system" fn(
        this: *mut c_void,
        parent: *mut c_void,
        platform_type: FIDString,
    ) -> TResult,
    pub removed: unsafe extern "system" fn(this: *mut c_void) -> TResult,
    pub on_wheel: unsafe extern "system" fn(this: *mut c_void, distance: f32) -> TResult,
    pub on_key_down: unsafe extern "system" fn(
        this: *mut c_void,
        key: TChar,
        key_code: i16,
        modifiers: i16,
    ) -> TResult,
    pub on_key_up: unsafe extern "system" fn(
        this: *mut c_void,
        key: TChar,
        key_code: i16,
        modifiers: i16,
    ) -> TResult,
    pub get_size: unsafe extern "system" fn(this: *mut c_void, size: *mut ViewRect) -> TResult,
    pub on_size: unsafe extern "system" fn(this: *mut c_void, new_size: *mut ViewRect) -> TResult,
    pub on_focus: unsafe extern "system" fn(this: *mut c_void, state: TBool) -> TResult,
    pub set_frame:
        unsafe extern "system" fn(this: *mut c_void, frame: *mut IPlugFrame) -> TResult,
    pub can_resize: unsafe extern "system" fn(this: *mut c_void) -> TResult,
    pub check_size_constraint:
        unsafe extern "system" fn(this: *mut c_void, rect: *mut ViewRect) -> TResult,
}

#[repr(C)]
pub struct IPlugView {
    pub vtbl: *const IPlugViewVtbl,
}

#[repr(C)]
pub struct IPlugFrameVtbl {
    pub base: FUnknownVtbl,
    pub resize_view: unsafe extern "system" fn(
        this: *mut c_void,
        view: *mut IPlugView,
        new_size: *mut ViewRect,
    ) -> TResult,
}

#[repr(C)]
pub struct IPlugFrame {
    pub vtbl: *const IPlugFrameVtbl,
}

#[repr(C)]
pub struct IParamValueQueueVtbl {
    pub base: FUnknownVtbl,
    pub get_parameter_id: unsafe extern "system" fn(this: *mut c_void) -> ParamID,
    pub get_point_count: unsafe extern "system" fn(this: *mut c_void) -> i32,
    pub get_point: unsafe extern "system" fn(
        this: *mut c_void,
        index: i32,
        sample_offset: *mut i32,
        value: *mut ParamValue,
    ) -> TResult,
    pub add_point: unsafe extern "system" fn(
        this: *mut c_void,
        sample_offset: i32,
        value: ParamValue,
        index: *mut i32,
    ) -> TResult,
}

#[repr(C)]
pub struct IParamValueQueue {
    pub vtbl: *const IParamValueQueueVtbl,
}

#[repr(C)]
pub struct IParameterChangesVtbl {
    pub base: FUnknownVtbl,
    pub get_parameter_count: unsafe extern "system" fn(this: *mut c_void) -> i32,
    pub get_parameter_data:
        unsafe extern "system" fn(this: *mut c_void, index: i32) -> *mut IParamValueQueue,
    pub add_parameter_data: unsafe extern "system" fn(
        this: *mut c_void,
        id: *const ParamID,
        index: *mut i32,
    ) -> *mut IParamValueQueue,
}

#[repr(C)]
pub struct IParameterChanges {
    pub vtbl: *const IParameterChangesVtbl,
}

#[repr(C)]
pub struct IHostApplicationVtbl {
    pub base: FUnknownVtbl,
    pub get_name: unsafe extern "system" fn(this: *mut c_void, name: *mut String128) -> TResult,
    pub create_instance: unsafe extern "system" fn(
        this: *mut c_void,
        cid: *mut TUID,
        iid: *mut TUID,
        obj: *mut *mut c_void,
    ) -> TResult,
}

#[repr(C)]
pub struct IHostApplication {
    pub vtbl: *const IHostApplicationVtbl,
}

#[repr(C)]
pub struct IEventListVtbl {
    pub base: FUnknownVtbl,
    pub get_event_count: unsafe extern "system" fn(this: *mut c_void) -> i32,
    pub get_event:
        unsafe extern "system" fn(this: *mut c_void, index: i32, e: *mut Event) -> TResult,
    pub add_event: unsafe extern "system" fn(this: *mut c_void, e: *mut Event) -> TResult,
}

#[repr(C)]
pub struct IEventList {
    pub vtbl: *const IEventListVtbl,
}

#[repr(C)]
pub struct IAttributeListVtbl {
    pub base: FUnknownVtbl,
    pub set_int:
        unsafe extern "system" fn(this: *mut c_void, id: FIDString, value: i64) -> TResult,
    pub get_int:
        unsafe extern "system" fn(this: *mut c_void, id: FIDString, value: *mut i64) -> TResult,
    pub set_float:
        unsafe extern "system" fn(this: *mut c_void, id: FIDString, value: f64) -> TResult,
    pub get_float:
        unsafe extern "system" fn(this: *mut c_void, id: FIDString, value: *mut f64) -> TResult,
    pub set_string: unsafe extern "system" fn(
        this: *mut c_void,
        id: FIDString,
        string: *const TChar,
    ) -> TResult,
    pub get_string: unsafe extern "system" fn(
        this: *mut c_void,
        id: FIDString,
        string: *mut TChar,
        size_in_bytes: u32,
    ) -> TResult,
    pub set_binary: unsafe extern "system" fn(
        this: *mut c_void,
        id: FIDString,
        data: *const c_void,
        size_in_bytes: u32,
    ) -> TResult,
    pub get_binary: unsafe extern "system" fn(
        this: *mut c_void,
        id: FIDString,
        data: *mut *const c_void,
        size_in_bytes: *mut u32,
    ) -> TResult,
}

#[repr(C)]
pub struct IAttributeList {
    pub vtbl: *const IAttributeListVtbl,
}

#[repr(C)]
pub struct IMessageVtbl {
    pub base: FUnknownVtbl,
    pub get_message_id: unsafe extern "system" fn(this: *mut c_void) -> FIDString,
    pub set_message_id: unsafe extern "system" fn(this: *mut c_void, id: FIDString),
    pub get_attributes: unsafe extern "system" fn(this: *mut c_void) -> *mut IAttributeList,
}

#[repr(C)]
pub struct IMessage {
    pub vtbl: *const IMessageVtbl,
}

// ============================================================================
// String helpers (C char buffers & UTF-16 TChar buffers)
// ============================================================================

pub fn c_char_buf_to_string(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn tchar_buf_to_string(buf: &[TChar]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn write_str_to_string128(s: &str, dst: &mut String128) {
    dst.fill(0);
    for (i, u) in s.encode_utf16().take(127).enumerate() {
        dst[i] = u;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn com_uid_matches_windows_little_endian_guid() {
        // IUnknown: {00000000-0000-0000-C000-000000000046}
        assert_eq!(
            IID_FUNKNOWN,
            [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46]
        );
        // IPluginFactory: {7A4D811C-5211-4A1F-AED9-D2EE0B43BF9F}
        assert_eq!(
            IID_IPLUGIN_FACTORY,
            [
                0x1C, 0x81, 0x4D, 0x7A, // Data1 LE
                0x11, 0x52, // Data2 LE
                0x1F, 0x4A, // Data3 LE
                0xAE, 0xD9, 0xD2, 0xEE, 0x0B, 0x43, 0xBF, 0x9F, // Data4 BE
            ]
        );
        // IBStream: {C3BF6EA2-3099-4752-9B6B-F9901EE33E9B}
        assert_eq!(
            IID_IBSTREAM,
            [
                0xA2, 0x6E, 0xBF, 0xC3, 0x99, 0x30, 0x52, 0x47, 0x9B, 0x6B, 0xF9, 0x90, 0x1E,
                0xE3, 0x3E, 0x9B,
            ]
        );
    }

    #[test]
    fn struct_abi_sizes_match_msvc_x64() {
        assert_eq!(size_of::<PFactoryInfo>(), 452);
        assert_eq!(size_of::<PClassInfo>(), 116);
        assert_eq!(size_of::<PClassInfo2>(), 440);
        assert_eq!(size_of::<PClassInfoW>(), 696);
        assert_eq!(size_of::<ProcessSetup>(), 24);
        assert_eq!(size_of::<AudioBusBuffers>(), 24);
        assert_eq!(size_of::<ProcessContext>(), 112);
        assert_eq!(align_of::<ProcessContext>(), 8);
        assert_eq!(size_of::<ViewRect>(), 16);
        assert_eq!(size_of::<Event>(), 48);
    }
}
