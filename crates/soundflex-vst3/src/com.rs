//! Host-side COM object implementations (`IBStream`, `IHostApplication`, `IMessage`,
//! `IAttributeList`, `IComponentHandler`, `IParameterChanges`, `IParamValueQueue`, `IEventList`).
//!
//! All COM objects are heap-allocated via `Box::into_raw`, use atomic reference counting, and
//! free themselves cleanly when `release()` transitions the refcount from `1` to `0`.

use crate::abi::*;
use core::ffi::{c_char, c_void};
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::sync::Mutex;

// ============================================================================
// Owned COM smart pointer wrapper for host-created or plugin-returned interfaces
// ============================================================================

/// Safe RAII wrapper around a raw COM interface pointer that owns one reference count.
pub struct ComPtr<T> {
    ptr: *mut T,
}

impl<T> ComPtr<T> {
    /// Wrap a raw COM pointer that already carries an owned reference count.
    ///
    /// # Safety
    /// `ptr` must be null or point to a valid COM object whose first field is a `FUnknownVtbl`-compatible vtable.
    pub unsafe fn from_raw(ptr: *mut T) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }

    pub fn as_ptr(&self) -> *mut T {
        self.ptr
    }

    pub fn as_unknown(&self) -> *mut FUnknown {
        self.ptr as *mut FUnknown
    }

    /// Query another interface on the underlying COM object.
    pub fn query_interface<U>(&self, iid: &TUID) -> Option<ComPtr<U>> {
        unsafe {
            let unk = self.ptr as *mut FUnknown;
            let mut out: *mut c_void = ptr::null_mut();
            let res = ((*(*unk).vtbl).query_interface)(unk as *mut c_void, iid as *const TUID, &mut out);
            if res == K_RESULT_OK && !out.is_null() {
                ComPtr::from_raw(out as *mut U)
            } else {
                None
            }
        }
    }
}

impl<T> Clone for ComPtr<T> {
    fn clone(&self) -> Self {
        unsafe {
            let unk = self.ptr as *mut FUnknown;
            ((*(*unk).vtbl).add_ref)(unk as *mut c_void);
        }
        Self { ptr: self.ptr }
    }
}

impl<T> Drop for ComPtr<T> {
    fn drop(&mut self) {
        unsafe {
            let unk = self.ptr as *mut FUnknown;
            ((*(*unk).vtbl).release)(unk as *mut c_void);
        }
    }
}

// ============================================================================
// MemoryStream (IBStream)
// ============================================================================

#[repr(C)]
pub struct MemoryStream {
    vtbl: *const IBStreamVtbl,
    refs: AtomicU32,
    inner: Mutex<MemoryStreamInner>,
}

struct MemoryStreamInner {
    data: Vec<u8>,
    pos: usize,
}

static MEMORY_STREAM_VTBL: IBStreamVtbl = IBStreamVtbl {
    base: FUnknownVtbl {
        query_interface: memory_stream_qi,
        add_ref: memory_stream_add_ref,
        release: memory_stream_release,
    },
    read: memory_stream_read,
    write: memory_stream_write,
    seek: memory_stream_seek,
    tell: memory_stream_tell,
};

impl MemoryStream {
    pub fn new() -> ComPtr<MemoryStream> {
        Self::from_bytes(Vec::new())
    }

    pub fn from_bytes(data: Vec<u8>) -> ComPtr<MemoryStream> {
        let raw = Box::into_raw(Box::new(Self {
            vtbl: &MEMORY_STREAM_VTBL,
            refs: AtomicU32::new(1),
            inner: Mutex::new(MemoryStreamInner { data, pos: 0 }),
        }));
        unsafe { ComPtr::from_raw(raw).unwrap() }
    }

    pub fn as_ibstream(&self) -> *mut IBStream {
        self as *const Self as *mut IBStream
    }

    pub fn rewind(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.pos = 0;
        }
    }

    pub fn snapshot_bytes(&self) -> Vec<u8> {
        self.inner
            .lock()
            .map(|g| g.data.clone())
            .unwrap_or_default()
    }
}

unsafe extern "system" fn memory_stream_qi(
    this: *mut c_void,
    iid: *const TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let id = *iid;
    if id == IID_FUNKNOWN || id == IID_IBSTREAM {
        memory_stream_add_ref(this);
        *obj = this;
        K_RESULT_OK
    } else {
        *obj = ptr::null_mut();
        K_NO_INTERFACE
    }
}

unsafe extern "system" fn memory_stream_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const MemoryStream);
    me.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn memory_stream_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const MemoryStream);
    let prev = me.refs.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        core::sync::atomic::fence(Ordering::Acquire);
        drop(Box::from_raw(this as *mut MemoryStream));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn memory_stream_read(
    this: *mut c_void,
    buffer: *mut c_void,
    num_bytes: i32,
    num_bytes_read: *mut i32,
) -> TResult {
    if num_bytes < 0 || (num_bytes > 0 && buffer.is_null()) {
        return K_INVALID_ARGUMENT;
    }
    let me = &*(this as *const MemoryStream);
    let mut g = match me.inner.lock() {
        Ok(g) => g,
        Err(_) => return K_INTERNAL_ERROR,
    };
    let want = num_bytes as usize;
    let avail = g.data.len().saturating_sub(g.pos);
    let to_read = want.min(avail);
    if to_read > 0 {
        ptr::copy_nonoverlapping(g.data.as_ptr().add(g.pos), buffer as *mut u8, to_read);
        g.pos += to_read;
    }
    if !num_bytes_read.is_null() {
        *num_bytes_read = to_read as i32;
    }
    K_RESULT_OK
}

unsafe extern "system" fn memory_stream_write(
    this: *mut c_void,
    buffer: *const c_void,
    num_bytes: i32,
    num_bytes_written: *mut i32,
) -> TResult {
    if num_bytes < 0 || (num_bytes > 0 && buffer.is_null()) {
        return K_INVALID_ARGUMENT;
    }
    let me = &*(this as *const MemoryStream);
    let mut g = match me.inner.lock() {
        Ok(g) => g,
        Err(_) => return K_INTERNAL_ERROR,
    };
    let n = num_bytes as usize;
    let end = match g.pos.checked_add(n) {
        Some(e) => e,
        None => return K_OUT_OF_MEMORY,
    };
    if end > g.data.len() {
        g.data.resize(end, 0);
    }
    if n > 0 {
        ptr::copy_nonoverlapping(buffer as *const u8, g.data.as_mut_ptr().add(g.pos), n);
        g.pos = end;
    }
    if !num_bytes_written.is_null() {
        *num_bytes_written = n as i32;
    }
    K_RESULT_OK
}

unsafe extern "system" fn memory_stream_seek(
    this: *mut c_void,
    pos: i64,
    mode: i32,
    result: *mut i64,
) -> TResult {
    let me = &*(this as *const MemoryStream);
    let mut g = match me.inner.lock() {
        Ok(g) => g,
        Err(_) => return K_INTERNAL_ERROR,
    };
    let base: i64 = match mode {
        K_IB_SEEK_SET => 0,
        K_IB_SEEK_CUR => g.pos as i64,
        K_IB_SEEK_END => g.data.len() as i64,
        _ => return K_INVALID_ARGUMENT,
    };
    let target = match base.checked_add(pos) {
        Some(t) if t >= 0 => t as usize,
        _ => return K_INVALID_ARGUMENT,
    };
    g.pos = target;
    if !result.is_null() {
        *result = g.pos as i64;
    }
    K_RESULT_OK
}

unsafe extern "system" fn memory_stream_tell(this: *mut c_void, pos: *mut i64) -> TResult {
    if pos.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let me = &*(this as *const MemoryStream);
    let g = match me.inner.lock() {
        Ok(g) => g,
        Err(_) => return K_INTERNAL_ERROR,
    };
    *pos = g.pos as i64;
    K_RESULT_OK
}

// ============================================================================
// HostAttributeList (IAttributeList) & HostMessage (IMessage)
// ============================================================================

enum AttrValue {
    Int(i64),
    Float(f64),
    String(Vec<TChar>), // NUL-terminated UTF-16
    Binary(Vec<u8>),
}

#[repr(C)]
pub struct HostAttributeList {
    vtbl: *const IAttributeListVtbl,
    refs: AtomicU32,
    entries: Mutex<HashMap<String, AttrValue>>,
}

static ATTR_LIST_VTBL: IAttributeListVtbl = IAttributeListVtbl {
    base: FUnknownVtbl {
        query_interface: attr_list_qi,
        add_ref: attr_list_add_ref,
        release: attr_list_release,
    },
    set_int: attr_list_set_int,
    get_int: attr_list_get_int,
    set_float: attr_list_set_float,
    get_float: attr_list_get_float,
    set_string: attr_list_set_string,
    get_string: attr_list_get_string,
    set_binary: attr_list_set_binary,
    get_binary: attr_list_get_binary,
};

impl HostAttributeList {
    pub fn new() -> ComPtr<HostAttributeList> {
        let raw = Box::into_raw(Box::new(Self {
            vtbl: &ATTR_LIST_VTBL,
            refs: AtomicU32::new(1),
            entries: Mutex::new(HashMap::new()),
        }));
        unsafe { ComPtr::from_raw(raw).unwrap() }
    }
}

unsafe fn attr_key(id: FIDString) -> Option<String> {
    if id.is_null() {
        return None;
    }
    Some(CStr::from_ptr(id).to_string_lossy().into_owned())
}

unsafe extern "system" fn attr_list_qi(
    this: *mut c_void,
    iid: *const TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let id = *iid;
    if id == IID_FUNKNOWN || id == IID_IATTRIBUTE_LIST {
        attr_list_add_ref(this);
        *obj = this;
        K_RESULT_OK
    } else {
        *obj = ptr::null_mut();
        K_NO_INTERFACE
    }
}

unsafe extern "system" fn attr_list_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostAttributeList);
    me.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn attr_list_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostAttributeList);
    let prev = me.refs.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        core::sync::atomic::fence(Ordering::Acquire);
        drop(Box::from_raw(this as *mut HostAttributeList));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn attr_list_set_int(
    this: *mut c_void,
    id: FIDString,
    value: i64,
) -> TResult {
    let Some(k) = attr_key(id) else {
        return K_INVALID_ARGUMENT;
    };
    let me = &*(this as *const HostAttributeList);
    if let Ok(mut m) = me.entries.lock() {
        m.insert(k, AttrValue::Int(value));
        K_RESULT_OK
    } else {
        K_INTERNAL_ERROR
    }
}

unsafe extern "system" fn attr_list_get_int(
    this: *mut c_void,
    id: FIDString,
    value: *mut i64,
) -> TResult {
    if value.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let Some(k) = attr_key(id) else {
        return K_INVALID_ARGUMENT;
    };
    let me = &*(this as *const HostAttributeList);
    if let Ok(m) = me.entries.lock() {
        if let Some(AttrValue::Int(v)) = m.get(&k) {
            *value = *v;
            return K_RESULT_OK;
        }
    }
    K_RESULT_FALSE
}

unsafe extern "system" fn attr_list_set_float(
    this: *mut c_void,
    id: FIDString,
    value: f64,
) -> TResult {
    let Some(k) = attr_key(id) else {
        return K_INVALID_ARGUMENT;
    };
    let me = &*(this as *const HostAttributeList);
    if let Ok(mut m) = me.entries.lock() {
        m.insert(k, AttrValue::Float(value));
        K_RESULT_OK
    } else {
        K_INTERNAL_ERROR
    }
}

unsafe extern "system" fn attr_list_get_float(
    this: *mut c_void,
    id: FIDString,
    value: *mut f64,
) -> TResult {
    if value.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let Some(k) = attr_key(id) else {
        return K_INVALID_ARGUMENT;
    };
    let me = &*(this as *const HostAttributeList);
    if let Ok(m) = me.entries.lock() {
        if let Some(AttrValue::Float(v)) = m.get(&k) {
            *value = *v;
            return K_RESULT_OK;
        }
    }
    K_RESULT_FALSE
}

unsafe extern "system" fn attr_list_set_string(
    this: *mut c_void,
    id: FIDString,
    string: *const TChar,
) -> TResult {
    if string.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let Some(k) = attr_key(id) else {
        return K_INVALID_ARGUMENT;
    };
    let mut buf = Vec::new();
    let mut i = 0usize;
    loop {
        let ch = *string.add(i);
        buf.push(ch);
        if ch == 0 {
            break;
        }
        i += 1;
    }
    let me = &*(this as *const HostAttributeList);
    if let Ok(mut m) = me.entries.lock() {
        m.insert(k, AttrValue::String(buf));
        K_RESULT_OK
    } else {
        K_INTERNAL_ERROR
    }
}

unsafe extern "system" fn attr_list_get_string(
    this: *mut c_void,
    id: FIDString,
    string: *mut TChar,
    size_in_bytes: u32,
) -> TResult {
    if string.is_null() || size_in_bytes < 2 {
        return K_INVALID_ARGUMENT;
    }
    let Some(k) = attr_key(id) else {
        return K_INVALID_ARGUMENT;
    };
    let me = &*(this as *const HostAttributeList);
    if let Ok(m) = me.entries.lock() {
        if let Some(AttrValue::String(v)) = m.get(&k) {
            let max_units = (size_in_bytes as usize) / 2;
            let n = v.len().min(max_units);
            if n > 0 {
                ptr::copy_nonoverlapping(v.as_ptr(), string, n);
                *string.add(n - 1) = 0;
            }
            return K_RESULT_OK;
        }
    }
    K_RESULT_FALSE
}

unsafe extern "system" fn attr_list_set_binary(
    this: *mut c_void,
    id: FIDString,
    data: *const c_void,
    size_in_bytes: u32,
) -> TResult {
    if size_in_bytes > 0 && data.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let Some(k) = attr_key(id) else {
        return K_INVALID_ARGUMENT;
    };
    let bytes = if size_in_bytes == 0 {
        Vec::new()
    } else {
        core::slice::from_raw_parts(data as *const u8, size_in_bytes as usize).to_vec()
    };
    let me = &*(this as *const HostAttributeList);
    if let Ok(mut m) = me.entries.lock() {
        m.insert(k, AttrValue::Binary(bytes));
        K_RESULT_OK
    } else {
        K_INTERNAL_ERROR
    }
}

unsafe extern "system" fn attr_list_get_binary(
    this: *mut c_void,
    id: FIDString,
    data: *mut *const c_void,
    size_in_bytes: *mut u32,
) -> TResult {
    if data.is_null() || size_in_bytes.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let Some(k) = attr_key(id) else {
        return K_INVALID_ARGUMENT;
    };
    let me = &*(this as *const HostAttributeList);
    if let Ok(m) = me.entries.lock() {
        if let Some(AttrValue::Binary(v)) = m.get(&k) {
            *data = v.as_ptr() as *const c_void;
            *size_in_bytes = v.len() as u32;
            return K_RESULT_OK;
        }
    }
    *data = ptr::null();
    *size_in_bytes = 0;
    K_RESULT_FALSE
}

#[repr(C)]
pub struct HostMessage {
    vtbl: *const IMessageVtbl,
    refs: AtomicU32,
    message_id: Mutex<CString>,
    attributes: ComPtr<HostAttributeList>,
}

static MESSAGE_VTBL: IMessageVtbl = IMessageVtbl {
    base: FUnknownVtbl {
        query_interface: message_qi,
        add_ref: message_add_ref,
        release: message_release,
    },
    get_message_id: message_get_id,
    set_message_id: message_set_id,
    get_attributes: message_get_attributes,
};

impl HostMessage {
    pub fn new() -> ComPtr<HostMessage> {
        let raw = Box::into_raw(Box::new(Self {
            vtbl: &MESSAGE_VTBL,
            refs: AtomicU32::new(1),
            message_id: Mutex::new(CString::new("").unwrap()),
            attributes: HostAttributeList::new(),
        }));
        unsafe { ComPtr::from_raw(raw).unwrap() }
    }
}

unsafe extern "system" fn message_qi(
    this: *mut c_void,
    iid: *const TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let id = *iid;
    if id == IID_FUNKNOWN || id == IID_IMESSAGE {
        message_add_ref(this);
        *obj = this;
        K_RESULT_OK
    } else {
        *obj = ptr::null_mut();
        K_NO_INTERFACE
    }
}

unsafe extern "system" fn message_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostMessage);
    me.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn message_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostMessage);
    let prev = me.refs.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        core::sync::atomic::fence(Ordering::Acquire);
        drop(Box::from_raw(this as *mut HostMessage));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn message_get_id(this: *mut c_void) -> FIDString {
    let me = &*(this as *const HostMessage);
    if let Ok(g) = me.message_id.lock() {
        // Pointer remains valid as long as message_id is not replaced concurrently.
        g.as_ptr()
    } else {
        b"\0".as_ptr() as *const c_char
    }
}

unsafe extern "system" fn message_set_id(this: *mut c_void, id: FIDString) {
    if id.is_null() {
        return;
    }
    let me = &*(this as *const HostMessage);
    if let Ok(mut g) = me.message_id.lock() {
        let bytes = CStr::from_ptr(id).to_bytes();
        if let Ok(cs) = CString::new(bytes) {
            *g = cs;
        }
    }
}

unsafe extern "system" fn message_get_attributes(this: *mut c_void) -> *mut IAttributeList {
    let me = &*(this as *const HostMessage);
    me.attributes.as_ptr() as *mut IAttributeList
}

// ============================================================================
// HostApplication (IHostApplication)
// ============================================================================

#[repr(C)]
pub struct HostApplication {
    vtbl: *const IHostApplicationVtbl,
    refs: AtomicU32,
    name: String,
}

static HOST_APP_VTBL: IHostApplicationVtbl = IHostApplicationVtbl {
    base: FUnknownVtbl {
        query_interface: host_app_qi,
        add_ref: host_app_add_ref,
        release: host_app_release,
    },
    get_name: host_app_get_name,
    create_instance: host_app_create_instance,
};

impl HostApplication {
    pub fn new(name: impl Into<String>) -> ComPtr<HostApplication> {
        let raw = Box::into_raw(Box::new(Self {
            vtbl: &HOST_APP_VTBL,
            refs: AtomicU32::new(1),
            name: name.into(),
        }));
        unsafe { ComPtr::from_raw(raw).unwrap() }
    }
}

unsafe extern "system" fn host_app_qi(
    this: *mut c_void,
    iid: *const TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let id = *iid;
    if id == IID_FUNKNOWN || id == IID_IHOST_APPLICATION {
        host_app_add_ref(this);
        *obj = this;
        K_RESULT_OK
    } else {
        *obj = ptr::null_mut();
        K_NO_INTERFACE
    }
}

unsafe extern "system" fn host_app_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostApplication);
    me.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn host_app_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostApplication);
    let prev = me.refs.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        core::sync::atomic::fence(Ordering::Acquire);
        drop(Box::from_raw(this as *mut HostApplication));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn host_app_get_name(this: *mut c_void, name: *mut String128) -> TResult {
    if name.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let me = &*(this as *const HostApplication);
    write_str_to_string128(&me.name, &mut *name);
    K_RESULT_OK
}

unsafe extern "system" fn host_app_create_instance(
    _this: *mut c_void,
    cid: *mut TUID,
    iid: *mut TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if cid.is_null() || iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let c = *cid;
    let i = *iid;
    if c == IID_IMESSAGE && (i == IID_IMESSAGE || i == IID_FUNKNOWN) {
        let msg = HostMessage::new();
        let raw = msg.as_ptr() as *mut c_void;
        core::mem::forget(msg);
        *obj = raw;
        return K_RESULT_OK;
    }
    if c == IID_IATTRIBUTE_LIST && (i == IID_IATTRIBUTE_LIST || i == IID_FUNKNOWN) {
        let al = HostAttributeList::new();
        let raw = al.as_ptr() as *mut c_void;
        core::mem::forget(al);
        *obj = raw;
        return K_RESULT_OK;
    }
    *obj = ptr::null_mut();
    K_NOT_IMPLEMENTED
}

// ============================================================================
// ComponentHandler (IComponentHandler)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PendingParamEdit {
    pub id: ParamID,
    pub value: ParamValue,
}

#[repr(C)]
pub struct ComponentHandler {
    vtbl: *const IComponentHandlerVtbl,
    refs: AtomicU32,
    pending_edits: Mutex<Vec<PendingParamEdit>>,
    restart_flags: AtomicU32,
}

static COMPONENT_HANDLER_VTBL: IComponentHandlerVtbl = IComponentHandlerVtbl {
    base: FUnknownVtbl {
        query_interface: comp_handler_qi,
        add_ref: comp_handler_add_ref,
        release: comp_handler_release,
    },
    begin_edit: comp_handler_begin_edit,
    perform_edit: comp_handler_perform_edit,
    end_edit: comp_handler_end_edit,
    restart_component: comp_handler_restart_component,
};

impl ComponentHandler {
    pub fn new() -> ComPtr<ComponentHandler> {
        let raw = Box::into_raw(Box::new(Self {
            vtbl: &COMPONENT_HANDLER_VTBL,
            refs: AtomicU32::new(1),
            pending_edits: Mutex::new(Vec::with_capacity(64)),
            restart_flags: AtomicU32::new(0),
        }));
        unsafe { ComPtr::from_raw(raw).unwrap() }
    }

    /// Drain parameter edits reported from the plugin's UI controller (`performEdit`).
    pub fn drain_edits(&self, dst: &mut Vec<PendingParamEdit>) {
        if let Ok(mut q) = self.pending_edits.lock() {
            dst.append(&mut q);
        }
    }

    /// Non-blocking drain for real-time audio callbacks (never blocks if UI holds the lock).
    pub fn try_drain_edits(&self, dst: &mut Vec<PendingParamEdit>) {
        if let Ok(mut q) = self.pending_edits.try_lock() {
            for item in q.drain(..) {
                if dst.len() < dst.capacity() {
                    dst.push(item);
                }
            }
        }
    }

    /// Atomically take and clear any `restartComponent` flags raised by the plugin.
    pub fn take_restart_flags(&self) -> u32 {
        self.restart_flags.swap(0, Ordering::AcqRel)
    }
}

unsafe extern "system" fn comp_handler_qi(
    this: *mut c_void,
    iid: *const TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let id = *iid;
    if id == IID_FUNKNOWN || id == IID_ICOMPONENT_HANDLER {
        comp_handler_add_ref(this);
        *obj = this;
        K_RESULT_OK
    } else {
        *obj = ptr::null_mut();
        K_NO_INTERFACE
    }
}

unsafe extern "system" fn comp_handler_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const ComponentHandler);
    me.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn comp_handler_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const ComponentHandler);
    let prev = me.refs.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        core::sync::atomic::fence(Ordering::Acquire);
        drop(Box::from_raw(this as *mut ComponentHandler));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn comp_handler_begin_edit(_this: *mut c_void, _id: ParamID) -> TResult {
    K_RESULT_OK
}

unsafe extern "system" fn comp_handler_perform_edit(
    this: *mut c_void,
    id: ParamID,
    value_normalized: ParamValue,
) -> TResult {
    let me = &*(this as *const ComponentHandler);
    if let Ok(mut q) = me.pending_edits.lock() {
        q.push(PendingParamEdit {
            id,
            value: value_normalized,
        });
    }
    K_RESULT_OK
}

unsafe extern "system" fn comp_handler_end_edit(_this: *mut c_void, _id: ParamID) -> TResult {
    K_RESULT_OK
}

unsafe extern "system" fn comp_handler_restart_component(this: *mut c_void, flags: i32) -> TResult {
    let me = &*(this as *const ComponentHandler);
    me.restart_flags.fetch_or(flags as u32, Ordering::AcqRel);
    K_RESULT_OK
}

// ============================================================================
// ParamValueQueue (IParamValueQueue) & ParameterChanges (IParameterChanges)
// ============================================================================

#[repr(C)]
pub struct HostParamValueQueue {
    vtbl: *const IParamValueQueueVtbl,
    refs: AtomicU32,
    param_id: ParamID,
    points: Vec<(i32, ParamValue)>,
}

static PARAM_QUEUE_VTBL: IParamValueQueueVtbl = IParamValueQueueVtbl {
    base: FUnknownVtbl {
        query_interface: param_queue_qi,
        add_ref: param_queue_add_ref,
        release: param_queue_release,
    },
    get_parameter_id: param_queue_get_id,
    get_point_count: param_queue_get_point_count,
    get_point: param_queue_get_point,
    add_point: param_queue_add_point,
};

impl HostParamValueQueue {
    fn new_boxed(param_id: ParamID) -> Box<Self> {
        Box::new(Self {
            vtbl: &PARAM_QUEUE_VTBL,
            refs: AtomicU32::new(1),
            param_id,
            points: Vec::with_capacity(8),
        })
    }

    fn reset(&mut self, param_id: ParamID) {
        self.param_id = param_id;
        self.points.clear();
    }
}

unsafe extern "system" fn param_queue_qi(
    this: *mut c_void,
    iid: *const TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let id = *iid;
    if id == IID_FUNKNOWN || id == IID_IPARAM_VALUE_QUEUE {
        param_queue_add_ref(this);
        *obj = this;
        K_RESULT_OK
    } else {
        *obj = ptr::null_mut();
        K_NO_INTERFACE
    }
}

unsafe extern "system" fn param_queue_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostParamValueQueue);
    me.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn param_queue_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostParamValueQueue);
    let prev = me.refs.fetch_sub(1, Ordering::Release);
    prev.saturating_sub(1)
}

unsafe extern "system" fn param_queue_get_id(this: *mut c_void) -> ParamID {
    let me = &*(this as *const HostParamValueQueue);
    me.param_id
}

unsafe extern "system" fn param_queue_get_point_count(this: *mut c_void) -> i32 {
    let me = &*(this as *const HostParamValueQueue);
    me.points.len() as i32
}

unsafe extern "system" fn param_queue_get_point(
    this: *mut c_void,
    index: i32,
    sample_offset: *mut i32,
    value: *mut ParamValue,
) -> TResult {
    if index < 0 || sample_offset.is_null() || value.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let me = &*(this as *const HostParamValueQueue);
    if let Some(&(off, val)) = me.points.get(index as usize) {
        *sample_offset = off;
        *value = val;
        K_RESULT_OK
    } else {
        K_INVALID_ARGUMENT
    }
}

unsafe extern "system" fn param_queue_add_point(
    this: *mut c_void,
    sample_offset: i32,
    value: ParamValue,
    index: *mut i32,
) -> TResult {
    let me = &mut *(this as *mut HostParamValueQueue);
    if me.points.len() < me.points.capacity() {
        let idx = me.points.len() as i32;
        me.points.push((sample_offset, value));
        if !index.is_null() {
            *index = idx;
        }
        K_RESULT_OK
    } else {
        // Overwrite last point rather than allocating on the audio thread.
        if let Some(last) = me.points.last_mut() {
            *last = (sample_offset, value);
            if !index.is_null() {
                *index = (me.points.len() - 1) as i32;
            }
            K_RESULT_OK
        } else {
            K_OUT_OF_MEMORY
        }
    }
}

/// Reusable, pre-allocated `IParameterChanges` container (zero heap allocations during `process`).
#[repr(C)]
pub struct HostParameterChanges {
    vtbl: *const IParameterChangesVtbl,
    refs: AtomicU32,
    queues: Vec<Box<HostParamValueQueue>>,
    active_count: usize,
}

static PARAM_CHANGES_VTBL: IParameterChangesVtbl = IParameterChangesVtbl {
    base: FUnknownVtbl {
        query_interface: param_changes_qi,
        add_ref: param_changes_add_ref,
        release: param_changes_release,
    },
    get_parameter_count: param_changes_get_count,
    get_parameter_data: param_changes_get_data,
    add_parameter_data: param_changes_add_data,
};

impl HostParameterChanges {
    pub fn with_capacity(max_params: usize) -> Box<Self> {
        let mut queues = Vec::with_capacity(max_params);
        for _ in 0..max_params {
            queues.push(HostParamValueQueue::new_boxed(0));
        }
        Box::new(Self {
            vtbl: &PARAM_CHANGES_VTBL,
            refs: AtomicU32::new(1),
            queues,
            active_count: 0,
        })
    }

    pub fn clear(&mut self) {
        self.active_count = 0;
    }

    pub fn push_change(&mut self, id: ParamID, sample_offset: i32, value: ParamValue) {
        for q in self.queues.iter_mut().take(self.active_count) {
            if q.param_id == id {
                if q.points.len() < q.points.capacity() {
                    q.points.push((sample_offset, value));
                } else if let Some(last) = q.points.last_mut() {
                    *last = (sample_offset, value);
                }
                return;
            }
        }
        if self.active_count < self.queues.len() {
            let q = &mut self.queues[self.active_count];
            q.reset(id);
            q.points.push((sample_offset, value));
            self.active_count += 1;
        }
    }

    pub fn as_raw(&mut self) -> *mut IParameterChanges {
        self as *mut Self as *mut IParameterChanges
    }
}

unsafe extern "system" fn param_changes_qi(
    this: *mut c_void,
    iid: *const TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let id = *iid;
    if id == IID_FUNKNOWN || id == IID_IPARAMETER_CHANGES {
        param_changes_add_ref(this);
        *obj = this;
        K_RESULT_OK
    } else {
        *obj = ptr::null_mut();
        K_NO_INTERFACE
    }
}

unsafe extern "system" fn param_changes_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostParameterChanges);
    me.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn param_changes_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostParameterChanges);
    let prev = me.refs.fetch_sub(1, Ordering::Release);
    prev.saturating_sub(1)
}

unsafe extern "system" fn param_changes_get_count(this: *mut c_void) -> i32 {
    let me = &*(this as *const HostParameterChanges);
    me.active_count as i32
}

unsafe extern "system" fn param_changes_get_data(
    this: *mut c_void,
    index: i32,
) -> *mut IParamValueQueue {
    if index < 0 {
        return ptr::null_mut();
    }
    let me = &mut *(this as *mut HostParameterChanges);
    let idx = index as usize;
    if idx < me.active_count {
        me.queues[idx].as_mut() as *mut HostParamValueQueue as *mut IParamValueQueue
    } else {
        ptr::null_mut()
    }
}

unsafe extern "system" fn param_changes_add_data(
    this: *mut c_void,
    id: *const ParamID,
    index: *mut i32,
) -> *mut IParamValueQueue {
    if id.is_null() {
        return ptr::null_mut();
    }
    let me = &mut *(this as *mut HostParameterChanges);
    let target_id = *id;
    for idx in 0..me.active_count {
        if me.queues[idx].param_id == target_id {
            if !index.is_null() {
                *index = idx as i32;
            }
            return me.queues[idx].as_mut() as *mut HostParamValueQueue as *mut IParamValueQueue;
        }
    }
    if me.active_count < me.queues.len() {
        let idx = me.active_count;
        me.queues[idx].reset(target_id);
        me.active_count += 1;
        if !index.is_null() {
            *index = idx as i32;
        }
        me.queues[idx].as_mut() as *mut HostParamValueQueue as *mut IParamValueQueue
    } else {
        ptr::null_mut()
    }
}

// ============================================================================
// HostEventList (IEventList)
// ============================================================================

#[repr(C)]
pub struct HostEventList {
    vtbl: *const IEventListVtbl,
    refs: AtomicU32,
    events: Vec<Event>,
}

static EVENT_LIST_VTBL: IEventListVtbl = IEventListVtbl {
    base: FUnknownVtbl {
        query_interface: event_list_qi,
        add_ref: event_list_add_ref,
        release: event_list_release,
    },
    get_event_count: event_list_get_count,
    get_event: event_list_get_event,
    add_event: event_list_add_event,
};

impl HostEventList {
    pub fn with_capacity(cap: usize) -> Box<Self> {
        Box::new(Self {
            vtbl: &EVENT_LIST_VTBL,
            refs: AtomicU32::new(1),
            events: Vec::with_capacity(cap),
        })
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }

    pub fn as_raw(&mut self) -> *mut IEventList {
        self as *mut Self as *mut IEventList
    }
}

unsafe extern "system" fn event_list_qi(
    this: *mut c_void,
    iid: *const TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let id = *iid;
    if id == IID_FUNKNOWN || id == IID_IEVENT_LIST {
        event_list_add_ref(this);
        *obj = this;
        K_RESULT_OK
    } else {
        *obj = ptr::null_mut();
        K_NO_INTERFACE
    }
}

unsafe extern "system" fn event_list_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostEventList);
    me.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn event_list_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostEventList);
    let prev = me.refs.fetch_sub(1, Ordering::Release);
    prev.saturating_sub(1)
}

unsafe extern "system" fn event_list_get_count(this: *mut c_void) -> i32 {
    let me = &*(this as *const HostEventList);
    me.events.len() as i32
}

unsafe extern "system" fn event_list_get_event(
    this: *mut c_void,
    index: i32,
    e: *mut Event,
) -> TResult {
    if index < 0 || e.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let me = &*(this as *const HostEventList);
    if let Some(&ev) = me.events.get(index as usize) {
        *e = ev;
        K_RESULT_OK
    } else {
        K_INVALID_ARGUMENT
    }
}

unsafe extern "system" fn event_list_add_event(this: *mut c_void, e: *mut Event) -> TResult {
    if e.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let me = &mut *(this as *mut HostEventList);
    if me.events.len() < me.events.capacity() {
        me.events.push(*e);
        K_RESULT_OK
    } else {
        K_OUT_OF_MEMORY
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_stream_roundtrip_seek_tell() {
        let stream = MemoryStream::new();
        let ib = unsafe { &*stream.as_ptr() }.as_ibstream();

        let payload = b"SoundFlex-VST3-Preset-State-0123456789";
        let mut written = 0i32;
        unsafe {
            let vtbl = &*(*ib).vtbl;
            assert_eq!(
                (vtbl.write)(
                    ib as *mut c_void,
                    payload.as_ptr() as *const c_void,
                    payload.len() as i32,
                    &mut written
                ),
                K_RESULT_OK
            );
            assert_eq!(written as usize, payload.len());

            let mut pos = -1i64;
            assert_eq!((vtbl.tell)(ib as *mut c_void, &mut pos), K_RESULT_OK);
            assert_eq!(pos as usize, payload.len());

            // Seek back to start
            let mut seek_res = -1i64;
            assert_eq!(
                (vtbl.seek)(ib as *mut c_void, 0, K_IB_SEEK_SET, &mut seek_res),
                K_RESULT_OK
            );
            assert_eq!(seek_res, 0);

            // Read first 9 bytes ("SoundFlex")
            let mut head = [0u8; 9];
            let mut nread = 0i32;
            assert_eq!(
                (vtbl.read)(ib as *mut c_void, head.as_mut_ptr() as *mut c_void, 9, &mut nread),
                K_RESULT_OK
            );
            assert_eq!(nread, 9);
            assert_eq!(&head, b"SoundFlex");

            // Seek from end (-10)
            assert_eq!(
                (vtbl.seek)(ib as *mut c_void, -10, K_IB_SEEK_END, &mut seek_res),
                K_RESULT_OK
            );
            let mut tail = [0u8; 16];
            assert_eq!(
                (vtbl.read)(
                    ib as *mut c_void,
                    tail.as_mut_ptr() as *mut c_void,
                    16,
                    &mut nread
                ),
                K_RESULT_OK
            );
            assert_eq!(nread, 10);
            assert_eq!(&tail[..10], b"0123456789");
        }
        assert_eq!(unsafe { &*stream.as_ptr() }.snapshot_bytes(), payload);
    }

    #[test]
    fn host_application_creates_message_and_attributes() {
        let host = HostApplication::new("SoundFlex");
        let raw = host.as_ptr() as *mut IHostApplication;
        unsafe {
            let vtbl = &*(*raw).vtbl;
            let mut name_buf: String128 = [0; 128];
            assert_eq!((vtbl.get_name)(raw as *mut c_void, &mut name_buf), K_RESULT_OK);
            assert_eq!(tchar_buf_to_string(&name_buf), "SoundFlex");

            let mut cid = IID_IMESSAGE;
            let mut iid = IID_IMESSAGE;
            let mut msg_ptr: *mut c_void = ptr::null_mut();
            assert_eq!(
                (vtbl.create_instance)(raw as *mut c_void, &mut cid, &mut iid, &mut msg_ptr),
                K_RESULT_OK
            );
            let msg = ComPtr::<IMessage>::from_raw(msg_ptr as *mut IMessage).unwrap();
            let mvtbl = &*(*msg.as_ptr()).vtbl;
            (mvtbl.set_message_id)(msg.as_ptr() as *mut c_void, b"Sync\0".as_ptr() as *const c_char);
            let got_id = CStr::from_ptr((mvtbl.get_message_id)(msg.as_ptr() as *mut c_void))
                .to_str()
                .unwrap();
            assert_eq!(got_id, "Sync");

            let attrs = (mvtbl.get_attributes)(msg.as_ptr() as *mut c_void);
            assert!(!attrs.is_null());
            let avtbl = &*(*attrs).vtbl;
            let key = b"gain\0".as_ptr() as *const c_char;
            assert_eq!((avtbl.set_int)(attrs as *mut c_void, key, 42), K_RESULT_OK);
            let mut out_val = 0i64;
            assert_eq!(
                (avtbl.get_int)(attrs as *mut c_void, key, &mut out_val),
                K_RESULT_OK
            );
            assert_eq!(out_val, 42);
        }
    }

    #[test]
    fn parameter_changes_and_component_handler_work_without_alloc() {
        let handler = ComponentHandler::new();
        let raw_h = handler.as_ptr() as *mut IComponentHandler;
        unsafe {
            let hvtbl = &*(*raw_h).vtbl;
            assert_eq!((hvtbl.begin_edit)(raw_h as *mut c_void, 7), K_RESULT_OK);
            assert_eq!((hvtbl.perform_edit)(raw_h as *mut c_void, 7, 0.75), K_RESULT_OK);
            assert_eq!((hvtbl.end_edit)(raw_h as *mut c_void, 7), K_RESULT_OK);
            assert_eq!((hvtbl.restart_component)(raw_h as *mut c_void, 0x04), K_RESULT_OK);
        }
        let mut edits = Vec::new();
        unsafe { &*handler.as_ptr() }.drain_edits(&mut edits);
        assert_eq!(edits, vec![PendingParamEdit { id: 7, value: 0.75 }]);
        assert_eq!(unsafe { &*handler.as_ptr() }.take_restart_flags(), 0x04);

        let mut changes = HostParameterChanges::with_capacity(8);
        changes.push_change(7, 0, 0.75);
        changes.push_change(7, 64, 0.5);
        let raw_pc = changes.as_raw();
        unsafe {
            let pvtbl = &*(*raw_pc).vtbl;
            assert_eq!((pvtbl.get_parameter_count)(raw_pc as *mut c_void), 1);
            let q = (pvtbl.get_parameter_data)(raw_pc as *mut c_void, 0);
            assert!(!q.is_null());
            let qvtbl = &*(*q).vtbl;
            assert_eq!((qvtbl.get_parameter_id)(q as *mut c_void), 7);
            assert_eq!((qvtbl.get_point_count)(q as *mut c_void), 2);
            let mut off = 0i32;
            let mut val = 0.0f64;
            assert_eq!((qvtbl.get_point)(q as *mut c_void, 1, &mut off, &mut val), K_RESULT_OK);
            assert_eq!(off, 64);
            assert_eq!(val, 0.5);
        }
        changes.clear();
        unsafe {
            let pvtbl = &*(*changes.as_raw()).vtbl;
            assert_eq!((pvtbl.get_parameter_count)(changes.as_raw() as *mut c_void), 0);
        }
    }
}
