//! Native Win32 `HWND` plugin editor window and host-side `IPlugFrame` COM implementation.
//!
//! Initializes STA OLE/COM (`OleInitialize`) for modern Direct2D / DirectComposition / JUCE 8
//! plugin UIs, creates a visible top-level Win32 window, attaches `IPlugView` via `"HWND"`,
//! handles `IPlugFrame::resizeView`, pumps Win32 messages, and detaches cleanly before
//! destroying the `HWND` on `WM_CLOSE`.

use crate::abi::*;
use crate::com::ComPtr;
use crate::error::{Result, Vst3Error};
use crate::plugin::Vst3Plugin;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use std::sync::Once;

const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_MINIMIZEBOX: u32 = 0x0002_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const CW_USEDEFAULT: i32 = 0x8000_0000u32 as i32;
const SW_SHOW: i32 = 5;
const GWLP_USERDATA: i32 = -21;
const WM_SIZE: u32 = 0x0005;
const WM_CLOSE: u32 = 0x0010;
const WM_DESTROY: u32 = 0x0002;
const WM_QUIT: u32 = 0x0012;
const PM_REMOVE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const IDC_ARROW: usize = 32512;
const COLOR_WINDOW: usize = 5;

const S_OK: i32 = 0;
const S_FALSE: i32 = 1;

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: *mut c_void,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

type WndProc =
    unsafe extern "system" fn(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: WndProc,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut c_void,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: *mut c_void,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    fn GetLastError() -> u32;
}

#[link(name = "ole32")]
extern "system" {
    fn OleInitialize(pv_reserved: *mut c_void) -> i32;
    fn OleUninitialize();
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn LoadCursorW(h_instance: *mut c_void, lp_cursor_name: *const u16) -> *mut c_void;
    fn AdjustWindowRectEx(lp_rect: *mut Rect, dw_style: u32, b_menu: i32, dw_ex_style: u32) -> i32;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: *mut c_void,
        h_menu: *mut c_void,
        h_instance: *mut c_void,
        lp_param: *mut c_void,
    ) -> *mut c_void;
    fn ShowWindow(h_wnd: *mut c_void, n_cmd_show: i32) -> i32;
    fn UpdateWindow(h_wnd: *mut c_void) -> i32;
    fn DestroyWindow(h_wnd: *mut c_void) -> i32;
    fn SetWindowPos(
        h_wnd: *mut c_void,
        h_wnd_insert_after: *mut c_void,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        u_flags: u32,
    ) -> i32;
    fn GetWindowLongPtrW(h_wnd: *mut c_void, n_index: i32) -> isize;
    fn SetWindowLongPtrW(h_wnd: *mut c_void, n_index: i32, dw_new_long: isize) -> isize;
    fn GetClientRect(h_wnd: *mut c_void, lp_rect: *mut Rect) -> i32;
    fn DefWindowProcW(h_wnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn GetMessageW(
        lp_msg: *mut Msg,
        h_wnd: *mut c_void,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
    ) -> i32;
    fn PeekMessageW(
        lp_msg: *mut Msg,
        h_wnd: *mut c_void,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
        w_remove_msg: u32,
    ) -> i32;
    fn TranslateMessage(lp_msg: *const Msg) -> i32;
    fn DispatchMessageW(lp_msg: *const Msg) -> isize;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// RAII guard for STA OLE/COM initialization on the GUI thread.
struct OleStaGuard {
    should_uninit: bool,
}

impl OleStaGuard {
    fn acquire() -> Self {
        let hr = unsafe { OleInitialize(ptr::null_mut()) };
        Self {
            should_uninit: hr == S_OK || hr == S_FALSE,
        }
    }
}

impl Drop for OleStaGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                OleUninitialize();
            }
        }
    }
}

// ============================================================================
// HostPlugFrame (IPlugFrame)
// ============================================================================

#[repr(C)]
pub struct HostPlugFrame {
    vtbl: *const IPlugFrameVtbl,
    refs: AtomicU32,
    hwnd: AtomicPtr<c_void>,
    style: AtomicU32,
    resizing: AtomicBool,
}

static PLUG_FRAME_VTBL: IPlugFrameVtbl = IPlugFrameVtbl {
    base: FUnknownVtbl {
        query_interface: plug_frame_qi,
        add_ref: plug_frame_add_ref,
        release: plug_frame_release,
    },
    resize_view: plug_frame_resize_view,
};

impl HostPlugFrame {
    pub fn new(hwnd: *mut c_void, style: u32) -> ComPtr<HostPlugFrame> {
        let raw = Box::into_raw(Box::new(Self {
            vtbl: &PLUG_FRAME_VTBL,
            refs: AtomicU32::new(1),
            hwnd: AtomicPtr::new(hwnd),
            style: AtomicU32::new(style),
            resizing: AtomicBool::new(false),
        }));
        unsafe { ComPtr::from_raw(raw).unwrap() }
    }

    pub fn set_hwnd(&self, hwnd: *mut c_void) {
        self.hwnd.store(hwnd, Ordering::Release);
    }

    pub fn as_iplugframe(&self) -> *mut IPlugFrame {
        self as *const Self as *mut IPlugFrame
    }
}

unsafe extern "system" fn plug_frame_qi(
    this: *mut c_void,
    iid: *const TUID,
    obj: *mut *mut c_void,
) -> TResult {
    if iid.is_null() || obj.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let id = *iid;
    if id == IID_FUNKNOWN || id == IID_IPLUG_FRAME {
        plug_frame_add_ref(this);
        *obj = this;
        K_RESULT_OK
    } else {
        *obj = ptr::null_mut();
        K_NO_INTERFACE
    }
}

unsafe extern "system" fn plug_frame_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostPlugFrame);
    me.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn plug_frame_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const HostPlugFrame);
    let prev = me.refs.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        core::sync::atomic::fence(Ordering::Acquire);
        drop(Box::from_raw(this as *mut HostPlugFrame));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn plug_frame_resize_view(
    this: *mut c_void,
    view: *mut IPlugView,
    new_size: *mut ViewRect,
) -> TResult {
    if new_size.is_null() {
        return K_INVALID_ARGUMENT;
    }
    let me = &*(this as *const HostPlugFrame);
    let hwnd = me.hwnd.load(Ordering::Acquire);
    let rect = *new_size;
    let w = rect.width().max(100);
    let h = rect.height().max(60);

    if !hwnd.is_null() && !me.resizing.swap(true, Ordering::AcqRel) {
        let mut wr = Rect {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
        let style = me.style.load(Ordering::Acquire);
        AdjustWindowRectEx(&mut wr, style, 0, 0);
        SetWindowPos(
            hwnd,
            ptr::null_mut(),
            0,
            0,
            wr.right - wr.left,
            wr.bottom - wr.top,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
        if !view.is_null() {
            let mut vr = ViewRect {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
            let vtbl = &*(*view).vtbl;
            let _ = (vtbl.on_size)(view as *mut c_void, &mut vr);
        }
        me.resizing.store(false, Ordering::Release);
    }
    K_RESULT_OK
}

// ============================================================================
// Native Win32 Editor Window
// ============================================================================

const WINDOW_CLASS_NAME: &str = "SoundFlexVst3EditorWindowClass";
static REGISTER_CLASS_ONCE: Once = Once::new();

struct WindowUserState {
    view: *mut IPlugView,
    frame: *const HostPlugFrame,
    attached: bool,
    closed: bool,
}

unsafe extern "system" fn editor_wnd_proc(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowUserState;
    if !state_ptr.is_null() {
        let state = &mut *state_ptr;
        match msg {
            WM_SIZE => {
                if state.attached && !state.view.is_null() {
                    let in_host_resize = if !state.frame.is_null() {
                        (*state.frame).resizing.load(Ordering::Acquire)
                    } else {
                        false
                    };
                    if !in_host_resize {
                        let mut cr = Rect {
                            left: 0,
                            top: 0,
                            right: 0,
                            bottom: 0,
                        };
                        if GetClientRect(hwnd, &mut cr) != 0 {
                            let mut vr = ViewRect {
                                left: 0,
                                top: 0,
                                right: cr.right - cr.left,
                                bottom: cr.bottom - cr.top,
                            };
                            let vtbl = &*(*state.view).vtbl;
                            let _ = (vtbl.on_size)(state.view as *mut c_void, &mut vr);
                        }
                    }
                }
                return 0;
            }
            WM_CLOSE => {
                // Detach IPlugView BEFORE destroying HWND (mandatory for JUCE/D2D/Waves).
                if state.attached && !state.view.is_null() {
                    let vtbl = &*(*state.view).vtbl;
                    let _ = (vtbl.set_frame)(state.view as *mut c_void, ptr::null_mut());
                    let _ = (vtbl.removed)(state.view as *mut c_void);
                    state.attached = false;
                }
                if !state.frame.is_null() {
                    (*state.frame).set_hwnd(ptr::null_mut());
                }
                state.closed = true;
                DestroyWindow(hwnd);
                return 0;
            }
            WM_DESTROY => {
                state.closed = true;
                return 0;
            }
            _ => {}
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn ensure_window_class_registered() {
    REGISTER_CLASS_ONCE.call_once(|| unsafe {
        let hinst = GetModuleHandleW(ptr::null());
        let class_w = to_wide_nul(WINDOW_CLASS_NAME);
        let wc = WndClassExW {
            cb_size: core::mem::size_of::<WndClassExW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfn_wnd_proc: editor_wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: hinst,
            h_icon: ptr::null_mut(),
            h_cursor: LoadCursorW(ptr::null_mut(), IDC_ARROW as *const u16),
            hbr_background: (COLOR_WINDOW + 1) as *mut c_void,
            lpsz_menu_name: ptr::null(),
            lpsz_class_name: class_w.as_ptr(),
            h_icon_sm: ptr::null_mut(),
        };
        let _ = RegisterClassExW(&wc);
    });
}

/// Top-level Win32 `HWND` window hosting a plugin's `IPlugView`.
///
/// Must be created and pumped on the UI thread (STA COM initialized automatically).
pub struct EditorWindow {
    hwnd: *mut c_void,
    view: ComPtr<IPlugView>,
    frame: ComPtr<HostPlugFrame>,
    user_state: Box<WindowUserState>,
    _ole: OleStaGuard,
}

impl EditorWindow {
    /// Open a native Win32 editor window for `plugin` with the given window title.
    pub fn open(plugin: &Vst3Plugin, title: &str) -> Result<Self> {
        let ole = OleStaGuard::acquire();
        let view = plugin.create_editor_view()?;

        let supported = unsafe {
            let vtbl = &*(*view.as_ptr()).vtbl;
            (vtbl.is_platform_type_supported)(
                view.as_ptr() as *mut c_void,
                PLATFORM_TYPE_HWND.as_ptr() as FIDString,
            )
        };
        if supported != K_RESULT_OK {
            return Err(Vst3Error::UnsupportedViewPlatform);
        }

        let can_resize = unsafe {
            let vtbl = &*(*view.as_ptr()).vtbl;
            (vtbl.can_resize)(view.as_ptr() as *mut c_void) == K_RESULT_OK
        };

        let style = if can_resize {
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS
        } else {
            WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN | WS_CLIPSIBLINGS
        };

        let frame = HostPlugFrame::new(ptr::null_mut(), style);
        unsafe {
            let vtbl = &*(*view.as_ptr()).vtbl;
            let _ = (vtbl.set_frame)(
                view.as_ptr() as *mut c_void,
                (&*frame.as_ptr()).as_iplugframe(),
            );
        }

        let mut vr = ViewRect::default();
        let got_size = unsafe {
            let vtbl = &*(*view.as_ptr()).vtbl;
            (vtbl.get_size)(view.as_ptr() as *mut c_void, &mut vr)
        };
        let (client_w, client_h) = if got_size == K_RESULT_OK && vr.width() > 0 && vr.height() > 0
        {
            (vr.width(), vr.height())
        } else {
            (800, 600)
        };

        let mut wr = Rect {
            left: 0,
            top: 0,
            right: client_w,
            bottom: client_h,
        };
        unsafe {
            AdjustWindowRectEx(&mut wr, style, 0, 0);
        }

        ensure_window_class_registered();
        let class_w = to_wide_nul(WINDOW_CLASS_NAME);
        let safe_title = title.replace('\u{00B7}', "-");
        let title_w = to_wide_nul(&safe_title);
        let hinst = unsafe { GetModuleHandleW(ptr::null()) };

        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_w.as_ptr(),
                title_w.as_ptr(),
                style,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                wr.right - wr.left,
                wr.bottom - wr.top,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                ptr::null_mut(),
            )
        };
        if hwnd.is_null() {
            let err = unsafe { GetLastError() };
            unsafe {
                let vtbl = &*(*view.as_ptr()).vtbl;
                let _ = (vtbl.set_frame)(view.as_ptr() as *mut c_void, ptr::null_mut());
            }
            return Err(Vst3Error::WindowError {
                action: "CreateWindowExW",
                win32_error: err,
            });
        }

        unsafe { &*frame.as_ptr() }.set_hwnd(hwnd);

        let mut user_state = Box::new(WindowUserState {
            view: view.as_ptr(),
            frame: frame.as_ptr(),
            attached: false,
            closed: false,
        });
        unsafe {
            SetWindowLongPtrW(
                hwnd,
                GWLP_USERDATA,
                (user_state.as_mut() as *mut WindowUserState) as isize,
            );
        }

        let attach_res = unsafe {
            let vtbl = &*(*view.as_ptr()).vtbl;
            (vtbl.attached)(
                view.as_ptr() as *mut c_void,
                hwnd,
                PLATFORM_TYPE_HWND.as_ptr() as FIDString,
            )
        };
        if attach_res != K_RESULT_OK {
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let vtbl = &*(*view.as_ptr()).vtbl;
                let _ = (vtbl.set_frame)(view.as_ptr() as *mut c_void, ptr::null_mut());
                DestroyWindow(hwnd);
            }
            return Err(Vst3Error::ComCall {
                method: "IPlugView::attached(HWND)",
                code: attach_res,
            });
        }
        user_state.attached = true;

        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
        }

        Ok(Self {
            hwnd,
            view,
            frame,
            user_state,
            _ole: ole,
        })
    }

    pub fn hwnd(&self) -> *mut c_void {
        self.hwnd
    }

    pub fn is_open(&self) -> bool {
        !self.user_state.closed
    }

    /// Process all pending Win32 messages without blocking. Returns `true` while window stays open.
    pub fn pump_events(&mut self) -> bool {
        let mut msg = Msg {
            hwnd: ptr::null_mut(),
            message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt: Point { x: 0, y: 0 },
        };
        unsafe {
            while PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                if msg.message == WM_QUIT {
                    self.user_state.closed = true;
                    return false;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        !self.user_state.closed
    }

    /// Block on the Win32 message loop until the user closes the editor window.
    pub fn run_until_closed(&mut self) {
        let mut msg = Msg {
            hwnd: ptr::null_mut(),
            message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt: Point { x: 0, y: 0 },
        };
        while !self.user_state.closed {
            let ret = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
            if ret <= 0 {
                self.user_state.closed = true;
                break;
            }
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

impl Drop for EditorWindow {
    fn drop(&mut self) {
        if self.user_state.attached {
            unsafe {
                let vtbl = &*(*self.view.as_ptr()).vtbl;
                let _ = (vtbl.set_frame)(self.view.as_ptr() as *mut c_void, ptr::null_mut());
                let _ = (vtbl.removed)(self.view.as_ptr() as *mut c_void);
            }
            self.user_state.attached = false;
        }
        unsafe { &*self.frame.as_ptr() }.set_hwnd(ptr::null_mut());
        if !self.hwnd.is_null() && !self.user_state.closed {
            unsafe {
                SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                DestroyWindow(self.hwnd);
            }
            self.user_state.closed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_plug_frame_com_query_and_resize_without_hwnd() {
        let frame = HostPlugFrame::new(ptr::null_mut(), WS_OVERLAPPEDWINDOW);
        let qi_frame = frame.query_interface::<IPlugFrame>(&IID_IPLUG_FRAME);
        assert!(qi_frame.is_some());
        let qi_unk = frame.query_interface::<FUnknown>(&IID_FUNKNOWN);
        assert!(qi_unk.is_some());
        assert!(frame.query_interface::<IBStream>(&IID_IBSTREAM).is_none());

        let mut rect = ViewRect {
            left: 0,
            top: 0,
            right: 640,
            bottom: 480,
        };
        let raw = unsafe { &*frame.as_ptr() }.as_iplugframe();
        let res = unsafe {
            let vtbl = &*(*raw).vtbl;
            (vtbl.resize_view)(raw as *mut c_void, ptr::null_mut(), &mut rect)
        };
        assert_eq!(res, K_RESULT_OK);
    }
}
