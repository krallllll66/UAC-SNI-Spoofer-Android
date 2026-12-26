use std::ffi::OsString;
use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Threading::*;

pub struct Process(HANDLE);

// A process handle may be used from any thread.
unsafe impl Send for Process {}

impl Drop for Process {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

impl Process {
    pub fn open(id: u32, access: u32) -> io::Result<Process> {
        let handle = unsafe { OpenProcess(access, 0, id) };
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Process(handle))
        }
    }

    pub fn wait(&self) {
        unsafe { WaitForSingleObject(self.0, INFINITE) };
    }

    fn is_from(&self, folder: &Path) -> bool {
        self.image().and_then(|path| path.canonicalize().ok()).is_some_and(|path| path.starts_with(folder))
    }

    fn end(&self) -> bool {
        unsafe { TerminateProcess(self.0, 1) != 0 }
    }

    fn image(&self) -> Option<PathBuf> {
        let mut path = vec![0u16; 32_768];
        let mut size = path.len() as u32;
        let done = unsafe { QueryFullProcessImageNameW(self.0, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut size) };
        (done != 0).then(|| PathBuf::from(OsString::from_wide(&path[..size as usize])))
    }
}

pub struct Engines {
    job: HANDLE,
    folder: PathBuf,
    earlier: Vec<Process>,
}

unsafe impl Send for Engines {}

impl Engines {
    pub fn of(app: u32, folder: &Path, again: bool) -> io::Result<Engines> {
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut engines = Engines { job, folder: folder.canonicalize()?, earlier: Vec::new() };
        // Browsers build jobs of their own and may leave this one.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        let process = Process::open(app, PROCESS_SET_QUOTA | PROCESS_TERMINATE)?;
        unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if AssignProcessToJobObject(job, process.0) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if again {
            engines.earlier = running(&engines.folder);
        }
        Ok(engines)
    }

    pub fn end(&self) -> usize {
        let mut ended = self.earlier.iter().filter(|process| process.end()).count();
        // Tor starts its own helper, so one look may not be enough.
        for round in 0..5 {
            let mut found = 0;
            for id in self.ids() {
                let Ok(process) = Process::open(id, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE) else { continue };
                if process.is_from(&self.folder) && process.end() {
                    found += 1;
                }
            }
            ended += found;
            if found == 0 && round > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        ended
    }

    fn ids(&self) -> Vec<u32> {
        let mut block = vec![0usize; 1 + 1024];
        let done = unsafe {
            QueryInformationJobObject(
                self.job,
                JobObjectBasicProcessIdList,
                block.as_mut_ptr().cast(),
                size_of_val(&block[..]) as u32,
                null_mut(),
            )
        };
        if done == 0 {
            return Vec::new();
        }
        let list = unsafe { &*block.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
        block[1..].iter().take(list.NumberOfProcessIdsInList as usize).map(|&id| id as u32).collect()
    }
}

impl Drop for Engines {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.job) };
    }
}

pub fn end_left_overs(folder: &Path) {
    let Ok(folder) = folder.canonicalize() else { return };
    let ended: Vec<Process> = running(&folder).into_iter().filter(Process::end).collect();
    // Their ports are free once they are gone.
    for process in &ended {
        unsafe { WaitForSingleObject(process.0, 2_000) };
    }
}

fn running(folder: &Path) -> Vec<Process> {
    let mut engines = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return engines;
        }
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry);
        while more != 0 {
            let end = entry.szExeFile.iter().position(|&unit| unit == 0).unwrap_or(0);
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_lowercase();
            // The guard of the earlier run may still be tidying up.
            if name.starts_with("uac-") && name != "uac-guard.exe" {
                let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
                if let Ok(process) = Process::open(entry.th32ProcessID, access) {
                    if process.is_from(folder) {
                        engines.push(process);
                    }
                }
            }
            more = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    engines
}