use std::io;
use std::sync::Arc;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use super::{last_error, wide, Handle};
use crate::protocol::MAX_LINE;

#[derive(Clone)]
pub struct Pipe(Arc<Handle>);

pub struct Lines {
    pipe: Pipe,
    held: Vec<u8>,
}

pub fn is_name(name: &str) -> bool {
    (8..=100).contains(&name.len()) && name.bytes().all(|sign| sign.is_ascii_alphanumeric() || b"._-".contains(&sign))
}

fn path(name: &str) -> Vec<u16> {
    wide(format!(r"\\.\pipe\{name}"))
}

impl Pipe {
    pub fn open(name: &str) -> io::Result<Pipe> {
        let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
        let handle = unsafe { CreateFileW(path(name).as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, flags, std::ptr::null_mut()) };
        if handle == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(Pipe(Arc::new(Handle(handle)))) }
    }

    pub fn create(name: &str) -> io::Result<Pipe> {
        let open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE;
        let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let handle = unsafe { CreateNamedPipeW(path(name).as_ptr(), open, mode, 1, 65_536, 65_536, 0, std::ptr::null()) };
        if handle == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) } else { Ok(Pipe(Arc::new(Handle(handle)))) }
    }

    pub fn accept(&self, limit: Duration) -> io::Result<()> {
        match self.wait(Some(limit), |overlapped| unsafe { ConnectNamedPipe(self.0 .0, overlapped) }) {
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) => Ok(()),
            result => result.map(|_| ()),
        }
    }

    pub fn server(&self) -> Option<u32> {
        let mut id = 0;
        (unsafe { GetNamedPipeServerProcessId(self.0 .0, &mut id) } != 0).then_some(id)
    }

    pub fn client(&self) -> Option<u32> {
        let mut id = 0;
        (unsafe { GetNamedPipeClientProcessId(self.0 .0, &mut id) } != 0).then_some(id)
    }

    fn wait(&self, limit: Option<Duration>, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<u32> {
        let event = Handle::new(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })?;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event.0;
        let mut count = 0;
        if start(&mut overlapped) == 0 {
            let error = last_error();
            if error != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(error as i32));
            }
            let limit = limit.map_or(INFINITE, |limit| limit.as_millis() as u32);
            if unsafe { WaitForSingleObject(event.0, limit) } != WAIT_OBJECT_0 {
                unsafe { CancelIoEx(self.0 .0, &overlapped) };
            }
        }
        if unsafe { GetOverlappedResult(self.0 .0, &overlapped, &mut count, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(count)
    }

    pub fn write(&self, data: &[u8], limit: Duration) -> io::Result<()> {
        let mut rest = data;
        while !rest.is_empty() {
            let size = rest.len().min(65_536) as u32;
            let written = self.wait(Some(limit), |overlapped| unsafe {
                WriteFile(self.0 .0, rest.as_ptr(), size, std::ptr::null_mut(), overlapped)
            })?;
            rest = &rest[written as usize..];
        }
        Ok(())
    }

    fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let (start, size) = (buffer.as_mut_ptr(), buffer.len() as u32);
        match self.wait(None, |overlapped| unsafe { ReadFile(self.0 .0, start, size, std::ptr::null_mut(), overlapped) }) {
            Err(error) if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
            result => result.map(|count| count as usize),
        }
    }

    pub fn cancel(&self) {
        unsafe { CancelIoEx(self.0 .0, std::ptr::null()) };
    }

    pub fn lines(&self) -> Lines {
        Lines { pipe: self.clone(), held: Vec::new() }
    }
}

impl Lines {
    pub fn next_line(&mut self) -> Option<String> {
        let mut searched = 0;
        loop {
            if let Some(end) = self.held[searched..].iter().position(|&byte| byte == b'\n') {
                let line: Vec<u8> = self.held.drain(..searched + end + 1).collect();
                return Some(String::from_utf8_lossy(&line).trim_end().to_owned());
            }
            searched = self.held.len();
            if searched > MAX_LINE {
                return None;
            }
            let mut buffer = [0; 16_384];
            match self.pipe.read(&mut buffer) {
                Ok(count) if count > 0 => self.held.extend(&buffer[..count]),
                _ => return None,
            }
        }
    }
}