use std::ptr::null;
use std::sync::{Mutex, MutexGuard};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Threading::*;

use crate::registry::wide;

static HERE: Mutex<()> = Mutex::new(());

pub struct Turn {
    mutex: HANDLE,
    _here: MutexGuard<'static, ()>,
}

impl Turn {
    pub fn take(name: &str) -> Turn {
        let here = HERE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mutex = unsafe { CreateMutexW(null(), 0, wide(&format!("Local\\UacSniSpooferProxy{name}")).as_ptr()) };
        if !mutex.is_null() {
            unsafe { WaitForSingleObject(mutex, 10_000) };
        }
        Turn { mutex, _here: here }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if !self.mutex.is_null() {
            unsafe {
                ReleaseMutex(self.mutex);
                CloseHandle(self.mutex);
            }
        }
    }
}

pub struct Presence(HANDLE);

impl Presence {
    pub fn show(name: &str) -> Presence {
        Presence(unsafe { CreateMutexW(null(), 0, Self::sign(name).as_ptr()) })
    }

    pub fn is_known(name: &str) -> bool {
        let sign = unsafe { OpenMutexW(PROCESS_SYNCHRONIZE, 0, Self::sign(name).as_ptr()) };
        if sign.is_null() {
            return false;
        }
        unsafe { CloseHandle(sign) };
        true
    }

    fn sign(name: &str) -> Vec<u16> {
        wide(&format!("Local\\UacSniSpooferGuard{name}"))
    }
}

impl Drop for Presence {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}
