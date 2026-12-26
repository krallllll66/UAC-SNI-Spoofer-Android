use std::ffi::OsString;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::Mutex;

use windows_sys::core::PCWSTR;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, LUID, WAIT_OBJECT_0};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation, LUID_AND_ATTRIBUTES, SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject, INFINITE,
    PROCESS_NAME_NATIVE, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

use super::{last_error, Handle};

pub fn is_administrator() -> bool {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let token = Handle(token);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = 0;
        let done = GetTokenInformation(token.0, TokenElevation, (&mut elevation as *mut TOKEN_ELEVATION).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut size);
        done != 0 && elevation.TokenIsElevated != 0
    }
}

pub struct Privilege {
    token: Handle,
    before: TOKEN_PRIVILEGES,
}

impl Privilege {
    pub unsafe fn enable(name: PCWSTR) -> Result<Privilege, u32> {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
            return Err(last_error());
        }
        let token = Handle(token);
        let mut id = LUID { LowPart: 0, HighPart: 0 };
        if LookupPrivilegeValueW(std::ptr::null(), name, &mut id) == 0 {
            return Err(last_error());
        }
        let wanted = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: id, Attributes: SE_PRIVILEGE_ENABLED }] };
        let mut before = TOKEN_PRIVILEGES { PrivilegeCount: 0, ..wanted };
        let mut size = 0;
        let done = AdjustTokenPrivileges(token.0, 0, &wanted, size_of::<TOKEN_PRIVILEGES>() as u32, &mut before, &mut size);
        match (done, last_error()) {
            (0, code) => Err(code),
            (_, 0) => Ok(Privilege { token, before }),
            (_, code) => Err(code),
        }
    }
}

impl Drop for Privilege {
    fn drop(&mut self) {
        if self.before.PrivilegeCount > 0 {
            unsafe { AdjustTokenPrivileges(self.token.0, 0, &self.before, 0, std::ptr::null_mut(), std::ptr::null_mut()) };
        }
    }
}

static SWITCHING: Mutex<()> = Mutex::new(());

pub struct Process(Handle);

impl Process {
    pub fn open(id: u32) -> io::Result<Process> {
        let open = || Handle::new(unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, id) }).map(Process);
        match open() {
            Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                let _one = SWITCHING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let _right = unsafe { Privilege::enable(SE_DEBUG_NAME) }.map_err(|code| io::Error::from_raw_os_error(code as i32))?;
                open()
            }
            result => result,
        }
    }

    pub fn wait(&self) {
        unsafe { WaitForSingleObject(self.0 .0, INFINITE) };
    }

    pub fn has_ended(&self) -> bool {
        unsafe { WaitForSingleObject(self.0 .0, 0) == WAIT_OBJECT_0 }
    }

    fn image(&self, form: u32) -> Option<OsString> {
        let mut path = vec![0u16; 32_768];
        let mut size = path.len() as u32;
        let done = unsafe { QueryFullProcessImageNameW(self.0 .0, form, path.as_mut_ptr(), &mut size) };
        (done != 0).then(|| OsString::from_wide(&path[..size as usize]))
    }

    pub fn path(&self) -> Option<PathBuf> {
        self.image(PROCESS_NAME_WIN32).map(PathBuf::from)
    }

    pub fn native_path(&self) -> Option<String> {
        self.image(PROCESS_NAME_NATIVE).map(|path| path.to_string_lossy().into_owned())
    }
}

pub fn end_now(code: u32) -> ! {
    unsafe { TerminateProcess(GetCurrentProcess(), code) };
    std::process::abort()
}