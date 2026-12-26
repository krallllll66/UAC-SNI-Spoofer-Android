use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    pub fn create(path: &str) -> io::Result<Key> {
        let mut key: HKEY = null_mut();
        let path = wide(path);
        check(unsafe {
            RegCreateKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, null(), REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, null(), &mut key, null_mut())
        })?;
        Ok(Key(key))
    }

    pub fn open(path: &str) -> io::Result<Option<Key>> {
        let mut key: HKEY = null_mut();
        let path = wide(path);
        match unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_ALL_ACCESS, &mut key) } {
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => check(code).map(|()| Some(Key(key))),
        }
    }

    pub fn set_text(&self, name: &str, value: &str) -> io::Result<()> {
        let data: Vec<u8> = wide(value).iter().flat_map(|unit| unit.to_le_bytes()).collect();
        self.set_raw(name, REG_SZ, &data)
    }

    pub fn set_number(&self, name: &str, value: u32) -> io::Result<()> {
        self.set_raw(name, REG_DWORD, &value.to_le_bytes())
    }

    pub fn set_raw(&self, name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
        check(unsafe { RegSetValueExW(self.0, wide(name).as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) })
    }

    pub fn number(&self, name: &str) -> io::Result<Option<u32>> {
        Ok(self.raw(name)?.filter(|(kind, _)| *kind == REG_DWORD).and_then(|(_, data)| data.try_into().ok()).map(u32::from_le_bytes))
    }

    pub fn text(&self, name: &str) -> io::Result<Option<String>> {
        let Some((kind, data)) = self.raw(name)? else { return Ok(None) };
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return Ok(None);
        }
        let units = data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).take_while(|&unit| unit != 0);
        Ok(Some(String::from_utf16_lossy(&units.collect::<Vec<_>>())))
    }

    pub fn raw(&self, name: &str) -> io::Result<Option<(u32, Vec<u8>)>> {
        let name = wide(name);
        let mut data = vec![0u8; 1024];
        loop {
            let (mut kind, mut size) = (0u32, data.len() as u32);
            match unsafe { RegQueryValueExW(self.0, name.as_ptr(), null(), &mut kind, data.as_mut_ptr(), &mut size) } {
                ERROR_SUCCESS => {
                    data.truncate(size as usize);
                    return Ok(Some((kind, data)));
                }
                ERROR_MORE_DATA => data.resize(size as usize + 64, 0),
                ERROR_FILE_NOT_FOUND => return Ok(None),
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
    }

    pub fn remove(&self, name: &str) -> io::Result<()> {
        match unsafe { RegDeleteValueW(self.0, wide(name).as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    pub fn value_names(&self) -> io::Result<Vec<String>> {
        // 16,383 characters are the limit of Windows.
        list(16_384, |index, name, size| unsafe {
            RegEnumValueW(self.0, index, name, size, null(), null_mut(), null_mut(), null_mut())
        })
    }

    pub fn children(&self) -> io::Result<Vec<String>> {
        list(256, |index, name, size| unsafe {
            RegEnumKeyExW(self.0, index, name, size, null(), null_mut(), null_mut(), null_mut())
        })
    }

    pub fn flush(&self) -> io::Result<()> {
        check(unsafe { RegFlushKey(self.0) })
    }
}

pub struct Watch {
    key: Key,
    event: HANDLE,
}

impl Watch {
    pub fn of(path: &str) -> io::Result<Watch> {
        let key = Key::create(path)?;
        let event = unsafe { CreateEventW(null(), 0, 0, null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Watch { key, event })
    }

    pub fn arm(&self) -> io::Result<()> {
        let what = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET;
        check(unsafe { RegNotifyChangeKeyValue(self.key.0, 1, what, self.event, 1) })
    }

    pub fn wait(&self) {
        unsafe { WaitForSingleObject(self.event, INFINITE) };
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.event) };
    }
}

fn list(longest: usize, next: impl Fn(u32, *mut u16, &mut u32) -> u32) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    let mut name = vec![0u16; longest];
    loop {
        let mut size = longest as u32;
        match next(names.len() as u32, name.as_mut_ptr(), &mut size) {
            ERROR_NO_MORE_ITEMS => return Ok(names),
            code => check(code)?,
        }
        names.push(String::from_utf16_lossy(&name[..size as usize]));
    }
}

pub fn remove_tree(path: &str) -> io::Result<()> {
    match unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(path).as_ptr()) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        code => check(code),
    }
}
