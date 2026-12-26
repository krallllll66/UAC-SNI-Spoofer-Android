use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, HANDLE, HMODULE, WAIT_FAILED, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE};
use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_SHARE_READ, VOLUME_NAME_DOS};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE};

use super::{from_wide, last_error, wide, Handle};
use crate::protocol::Failure;
use crate::relay::{Batch, Inlet, Link};

pub const SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

const RING: u32 = 8 * 1024 * 1024;

type AdapterHandle = *mut core::ffi::c_void;
type SessionHandle = *mut core::ffi::c_void;
type Logger = unsafe extern "system" fn(level: i32, time: u64, text: *const u16);

#[derive(Clone, Copy)]
struct Calls {
    create: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> AdapterHandle,
    close: unsafe extern "system" fn(AdapterHandle),
    luid: unsafe extern "system" fn(AdapterHandle, *mut u64),
    start: unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle,
    end: unsafe extern "system" fn(SessionHandle),
    event: unsafe extern "system" fn(SessionHandle) -> HANDLE,
    receive: unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(SessionHandle, *const u8),
    allocate: unsafe extern "system" fn(SessionHandle, u32) -> *mut u8,
    send: unsafe extern "system" fn(SessionHandle, *const u8),
    version: unsafe extern "system" fn() -> u32,
    delete: unsafe extern "system" fn() -> i32,
}

#[derive(Clone, Copy)]
pub struct Wintun(Calls);

static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());

unsafe extern "system" fn listen(level: i32, _time: u64, text: *const u16) {
    let word = ["", "warning: ", "error: "].get(level as usize).unwrap_or(&"");
    if let Ok(mut said) = SAID.lock() {
        if said.len() < 100 {
            said.push(format!("wintun: {word}{}", from_wide(text)));
        }
    }
}

pub fn said() -> Vec<String> {
    SAID.lock().map(|mut said| std::mem::take(&mut *said)).unwrap_or_default()
}

fn sha256(data: &[u8]) -> String {
    let mut hash = [0u8; 32];
    let status = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, data.as_ptr(), data.len() as u32, hash.as_mut_ptr(), 32) };
    if status != 0 {
        return String::new();
    }
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Wintun {
    pub fn load(file: &Path) -> Result<Wintun, Failure> {
        let fail = |error: std::io::Error| Failure::new("wintun", error.raw_os_error().unwrap_or(0) as u32, format!("wintun.dll cannot be read: {error}"));
        let mut opened = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(file).map_err(fail)?;
        let mut data = Vec::new();
        opened.read_to_end(&mut data).map_err(fail)?;
        if sha256(&data) != SHA256 {
            return Err(Failure::new("wintun", 0, "wintun.dll is not the file this program was made for"));
        }
        unsafe {
            let mut path = vec![0u16; 32_768];
            let size = GetFinalPathNameByHandleW(opened.as_raw_handle(), path.as_mut_ptr(), path.len() as u32 - 1, VOLUME_NAME_DOS) as usize;
            if size == 0 || size >= path.len() {
                return Err(Failure::windows("wintun", last_error(), "finding wintun.dll"));
            }
            let library = LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if library.is_null() {
                return Err(Failure::windows("wintun", last_error(), "loading wintun.dll"));
            }
            drop(opened);
            Wintun::functions(library).map(Wintun)
        }
    }

    #[allow(clippy::missing_transmute_annotations)]
    unsafe fn functions(library: HMODULE) -> Result<Calls, Failure> {
        macro_rules! function {
            ($name:literal) => {
                match GetProcAddress(library, $name.as_ptr().cast()) {
                    Some(function) => std::mem::transmute(function),
                    None => return Err(Failure::windows("wintun", last_error(), "a function of wintun.dll")),
                }
            };
        }
        let set_logger: unsafe extern "system" fn(Logger) = function!(c"WintunSetLogger");
        set_logger(listen);
        Ok(Calls {
            create: function!(c"WintunCreateAdapter"),
            close: function!(c"WintunCloseAdapter"),
            luid: function!(c"WintunGetAdapterLUID"),
            start: function!(c"WintunStartSession"),
            end: function!(c"WintunEndSession"),
            event: function!(c"WintunGetReadWaitEvent"),
            receive: function!(c"WintunReceivePacket"),
            release: function!(c"WintunReleaseReceivePacket"),
            allocate: function!(c"WintunAllocateSendPacket"),
            send: function!(c"WintunSendPacket"),
            version: function!(c"WintunGetRunningDriverVersion"),
            delete: function!(c"WintunDeleteDriver"),
        })
    }

    pub fn driver_version(&self) -> Option<(u32, u32)> {
        let version = unsafe { (self.0.version)() };
        (version != 0).then_some((version >> 16, version & 0xffff))
    }

    pub fn delete_driver(&self) -> Result<(), Failure> {
        if unsafe { (self.0.delete)() } != 0 { Ok(()) } else { Err(Failure::windows("wintun", last_error(), "removing the driver")) }
    }

    pub fn create(&self, name: &str, id: GUID) -> Result<Adapter, Failure> {
        let handle = unsafe { (self.0.create)(wide(name).as_ptr(), wide("UAC").as_ptr(), &id) };
        if handle.is_null() {
            return Err(Failure::windows("adapter", last_error(), "creating the adapter"));
        }
        Ok(Adapter { calls: self.0, handle })
    }
}

pub struct Adapter {
    calls: Calls,
    handle: AdapterHandle,
}

impl Drop for Adapter {
    fn drop(&mut self) {
        unsafe { (self.calls.close)(self.handle) };
    }
}

impl Adapter {
    pub fn luid(&self) -> u64 {
        let mut luid = 0;
        unsafe { (self.calls.luid)(self.handle, &mut luid) };
        luid
    }

    pub fn start(&self) -> Result<Session, Failure> {
        let handle = unsafe { (self.calls.start)(self.handle, RING) };
        if handle.is_null() {
            return Err(Failure::windows("adapter", last_error(), "starting the adapter"));
        }
        Ok(Session(Arc::new(Ring { calls: self.calls, handle })))
    }
}

struct Ring {
    calls: Calls,
    handle: SessionHandle,
}

unsafe impl Send for Ring {}
unsafe impl Sync for Ring {}

impl Drop for Ring {
    fn drop(&mut self) {
        unsafe { (self.calls.end)(self.handle) };
    }
}

#[derive(Clone)]
pub struct Session(Arc<Ring>);

impl Link for Session {
    fn send(&mut self, size: usize, fill: &mut dyn FnMut(&mut [u8])) -> bool {
        let ring = &self.0;
        unsafe {
            let room = (ring.calls.allocate)(ring.handle, size as u32);
            if room.is_null() {
                return false;
            }
            fill(std::slice::from_raw_parts_mut(room, size));
            (ring.calls.send)(ring.handle, room);
        }
        true
    }
}

pub struct Pump {
    stop: Arc<Handle>,
    ended: Arc<(AtomicBool, AtomicU32)>,
    thread: Option<JoinHandle<()>>,
}

impl Pump {
    pub fn start(session: Session, inlet: Inlet) -> std::io::Result<Pump> {
        let stop = Arc::new(Handle::new(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })?);
        let ended = Arc::new((AtomicBool::new(false), AtomicU32::new(0)));
        let (told, end) = (stop.clone(), ended.clone());
        let thread = std::thread::Builder::new().name("packets".into()).spawn(move || {
            end.1.store(carry(&session.0, &inlet, &told), Ordering::SeqCst);
            end.0.store(true, Ordering::SeqCst);
        })?;
        Ok(Pump { stop, ended, thread: Some(thread) })
    }

    pub fn has_ended(&self) -> Option<u32> {
        self.ended.0.load(Ordering::SeqCst).then(|| self.ended.1.load(Ordering::SeqCst))
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        unsafe { SetEvent(self.stop.0) };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn carry(ring: &Ring, inlet: &Inlet, stop: &Handle) -> u32 {
    let events = [stop.0, unsafe { (ring.calls.event)(ring.handle) }];
    loop {
        let mut batch = Batch::default();
        let mut empty = false;
        while batch.bytes() < 128 * 1024 {
            let mut size = 0;
            let packet = unsafe { (ring.calls.receive)(ring.handle, &mut size) };
            if packet.is_null() {
                match last_error() {
                    ERROR_NO_MORE_ITEMS => empty = true,
                    error => return error,
                }
                break;
            }
            unsafe {
                batch.push(std::slice::from_raw_parts(packet, size as usize));
                (ring.calls.release)(ring.handle, packet);
            }
        }
        if !batch.is_empty() && !inlet.push(batch) {
            return 0;
        }
        match unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, if empty { INFINITE } else { 0 }) } {
            WAIT_OBJECT_0 => return 0,
            WAIT_FAILED => return last_error(),
            _ => {}
        }
    }
}
