use std::ptr::null_mut;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::SetProcessShutdownParameters;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::registry::wide;

static AT_END: OnceLock<fn()> = OnceLock::new();

pub fn is_ending() -> bool {
    unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) != 0 }
}

pub fn watch(at_end: fn()) {
    if AT_END.set(at_end).is_err() {
        return;
    }
    std::thread::spawn(|| unsafe {
        SetProcessShutdownParameters(0x180, 0);
        let name = wide("UacSniSpooferGuard");
        let instance = GetModuleHandleW(null_mut());
        let class = WNDCLASSW { lpfnWndProc: Some(received), hInstance: instance, lpszClassName: name.as_ptr(), ..Default::default() };
        RegisterClassW(&class);
        let window = CreateWindowExW(0, name.as_ptr(), name.as_ptr(), WS_OVERLAPPED, 0, 0, 0, 0, null_mut(), null_mut(), instance, null_mut());
        if window.is_null() {
            return;
        }
        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            DispatchMessageW(&message);
        }
    });
}

unsafe extern "system" fn received(window: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match message {
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            // 0 means that the shutdown was called off.
            if w != 0 {
                if let Some(at_end) = AT_END.get() {
                    at_end();
                }
            }
            0
        }
        WM_CLOSE => 0,
        _ => unsafe { DefWindowProcW(window, message, w, l) },
    }
}
