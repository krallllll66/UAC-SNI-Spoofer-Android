pub mod filter;
pub mod look;
pub mod net;
pub mod outside;
pub mod owner;
pub mod pipe;
pub mod process;
pub mod tunnel;
pub mod wintun;

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, OSVERSIONINFOW};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

pub fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

pub unsafe fn from_wide(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut size = 0;
    while *text.add(size) != 0 {
        size += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(text, size))
}

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

pub fn awake_ms() -> u64 {
    let mut time = 0;
    unsafe { QueryUnbiasedInterruptTime(&mut time) };
    time / 10_000
}

pub fn system_folder() -> PathBuf {
    let mut path = [0u16; 300];
    let size = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    PathBuf::from(OsString::from_wide(&path[..size.min(path.len())]))
}

pub fn windows_version() -> String {
    type Version = unsafe extern "system" fn(*mut OSVERSIONINFOW) -> i32;
    let Some(function) = system_function("ntdll.dll", c"RtlGetVersion") else { return "?".into() };
    unsafe {
        let mut version: OSVERSIONINFOW = std::mem::zeroed();
        version.dwOSVersionInfoSize = size_of::<OSVERSIONINFOW>() as u32;
        std::mem::transmute::<unsafe extern "system" fn() -> isize, Version>(function)(&mut version);
        format!("{}.{}.{}", version.dwMajorVersion, version.dwMinorVersion, version.dwBuildNumber)
    }
}

pub struct Handle(pub HANDLE);

unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub fn new(handle: HANDLE) -> io::Result<Handle> {
        if handle.is_null() { Err(io::Error::last_os_error()) } else { Ok(Handle(handle)) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

pub fn system_function(library: &str, name: &std::ffi::CStr) -> Option<unsafe extern "system" fn() -> isize> {
    unsafe {
        let library: HMODULE = LoadLibraryExW(wide(library).as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if library.is_null() {
            return None;
        }
        GetProcAddress(library, name.as_ptr().cast())
    }
}