use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawSocket, FromRawSocket};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::ERROR_CANCELLED;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetExitCodeProcess, GetProcessId, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_ICONWARNING, MB_RIGHT, MB_RTLREADING, MB_SETFOREGROUND, SW_HIDE};

use crate::door::{Door, DEAD};
use crate::nets::Net;
use crate::run::HUNG;
use crate::win::look::{State, Way};
use crate::win::outside::to_adapter;
use crate::win::pipe::Pipe;
use crate::win::process::{end_now, Process};
use crate::win::{last_error, net, system_folder, wide, windows_version, Handle};

const REPORT: &str = "tunnel-test.txt";
const LIMIT: Duration = Duration::from_secs(110);
const NOTICED: Duration = Duration::from_secs(15);
const SERVERS: [&str; 5] = ["www.msftconnecttest.com", "www.varzesh3.com", "www.digikala.com", "www.aparat.com", "www.irna.ir"];
const NO_WINDOW: u32 = 0x0800_0000;
const NOBODY: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const NOBODY6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
const PINGED: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const PING_TAKES: Duration = Duration::from_millis(100);
const REFUSED: i32 = 10061;
const TIMED_OUT: i32 = 10060;

const ALL_GOOD: &str = "آزمایش تمام شد و همه چیز درست کار کرد. حالا می‌توانید برنامه را باز کنید.";
const SOME_BAD: &str = "آزمایش تمام شد، ولی بعضی چیزها درست کار نکردند. لطفاً فایل tunnel-test.txt را برای ما بفرستید.";
const VPN_ON: &str = "یک فیلترشکن روشن است. لطفاً اول آن را خاموش کنید و بعد این آزمایش را دوباره باز کنید.";
const NOT_ALLOWED: &str = "اجازه داده نشد و آزمایش انجام نشد. لطفاً دوباره بازش کنید و در پیام ویندوز «بله» (Yes) را بزنید.";
const RESTART: &str = "آزمایش تمام شد، ولی شبکه‌ی کامپیوتر مثل قبل نشد. لطفاً کامپیوتر را یک بار خاموش و روشن کنید و فایل tunnel-test.txt را برای ما بفرستید.";

fn hex() -> String {
    format!("{:016x}{:016x}", crate::random(), crate::random())
}

struct Report {
    file: Option<File>,
    path: PathBuf,
    failed: usize,
}

impl Report {
    fn create(folder: Option<&str>) -> Report {
        let folders = folder.map(PathBuf::from).into_iter().chain([std::env::temp_dir()]);
        for path in folders.map(|folder| folder.join(REPORT)) {
            if let Ok(file) = File::create(&path) {
                return Report { file: Some(file), path, failed: 0 };
            }
        }
        Report { file: None, path: PathBuf::new(), failed: 0 }
    }

    fn line(&mut self, line: &str) {
        self.failed += usize::from(line.starts_with("FAIL"));
        println!("{line}");
        if let Some(file) = &mut self.file {
            let _ = write!(file, "{line}\r\n").and_then(|()| file.sync_data());
        }
    }
}

pub fn ask(folder: Option<&str>, quiet: bool) -> i32 {
    let mut report = Report::create(folder);
    report.line(&format!("UAC SNI Spoofer, tunnel test {}, Windows {}", env!("CARGO_PKG_VERSION"), windows_version()));
    let (sentence, good) = test(&mut report);
    report.line(if good { "RESULT: everything works" } else { "RESULT: not everything works" });
    if quiet {
        println!("{sentence}");
    } else {
        if !good && report.file.is_some() {
            let mut select = std::ffi::OsString::from("/select,\"");
            select.push(&report.path);
            select.push("\"");
            let explorer = system_folder().with_file_name("explorer.exe");
            let _ = Command::new(explorer).raw_arg(select).spawn();
        }
        let icon = if good { MB_ICONINFORMATION } else { MB_ICONWARNING };
        unsafe { MessageBoxW(std::ptr::null_mut(), wide(sentence).as_ptr(), wide("UAC SNI Spoofer").as_ptr(), icon | MB_RTLREADING | MB_RIGHT | MB_SETFOREGROUND) };
    }
    i32::from(!good)
}

fn test(report: &mut Report) -> (&'static str, bool) {
    let before = match State::read() {
        Ok(before) => before,
        Err(error) => {
            report.line(&format!("FAIL  reading the network: {error}"));
            return (SOME_BAD, false);
        }
    };
    report.line(&format!("{} adapters, {} routes, way to the internet: {}", before.adapters.len(), before.routes.len(), before.way().is_some()));
    if before.vpn().is_some() {
        report.line("STOP  a VPN is connected; the test starts only without one");
        return (VPN_ON, false);
    }
    let name = format!("uac-selftest-{}", hex());
    let pipe = match Pipe::create(&name) {
        Ok(pipe) => pipe,
        Err(error) => {
            report.line(&format!("FAIL  making the pipe: {error}"));
            return (SOME_BAD, false);
        }
    };
    let worker = match elevate(&format!("selftest-elevated {} {name}", std::process::id())) {
        Ok(worker) => worker,
        Err(ERROR_CANCELLED) => {
            report.line("STOP  the permission was not given");
            return (NOT_ALLOWED, false);
        }
        Err(code) => {
            report.line(&format!("FAIL  starting as administrator: Windows error {code}"));
            return (SOME_BAD, false);
        }
    };
    let connected = pipe.accept(Duration::from_secs(20)).is_ok() && pipe.client() == Some(unsafe { GetProcessId(worker.0) });
    let mut finished = false;
    if connected {
        let mut lines = pipe.lines();
        while let Some(line) = lines.next_line() {
            if line == "END" {
                finished = true;
                break;
            }
            report.line(&line);
        }
    }
    drop(pipe);
    let mut code = 0;
    let ended = unsafe { WaitForSingleObject(worker.0, 15_000) == 0 && GetExitCodeProcess(worker.0, &mut code) != 0 };
    if !finished {
        report.line(&format!("FAIL  the test did not reach its end (connected: {connected}, ended: {ended}, code {code})"));
    }
    let different = before.wait_for_same(Duration::from_secs(15));
    match different.is_empty() {
        true => report.line("PASS  adapters, routes and DNS are as before"),
        false => report.line(&format!("FAIL  adapters, routes and DNS are as before: {}", different.join("; "))),
    }
    let now = State::read().ok();
    for line in now.iter().flat_map(|now| before.small_differences(now)) {
        report.line(&format!("INFO  {line} (Windows also does that by itself)"));
    }
    let way_is_back = now.as_ref().is_some_and(|now| now.vpn().is_none() && now.way() == before.way());
    report.line(&format!("{}  the normal way to the internet is back", if way_is_back { "PASS" } else { "FAIL" }));
    match (report.failed, way_is_back) {
        (0, _) => (ALL_GOOD, true),
        (_, true) => (SOME_BAD, false),
        (_, false) => (RESTART, false),
    }
}

fn elevate(arguments: &str) -> Result<Handle, u32> {
    let program = std::env::current_exe().map_err(|_| 0u32)?;
    let (verb, file, arguments) = (wide("runas"), wide(program), wide(arguments));
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = arguments.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            return Err(last_error());
        }
        Handle::new(info.hProcess).map_err(|_| 0)
    }
}

fn hold_children() -> Result<(), u32> {
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
        let done = !job.is_null()
            && SetInformationJobObject(job, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size) != 0
            && AssignProcessToJobObject(job, GetCurrentProcess()) != 0;
        if done { Ok(()) } else { Err(last_error()) }
    }
}

#[derive(Clone)]
struct Teller(Pipe);

impl Teller {
    fn say(&self, line: &str) {
        if self.0.write(format!("{line}\n").as_bytes(), Duration::from_secs(5)).is_err() {
            end_now(HUNG);
        }
    }

    fn result(&self, what: &str, result: Result<String, String>) -> bool {
        match &result {
            Ok(detail) if detail.is_empty() => self.say(&format!("PASS  {what}")),
            Ok(detail) => self.say(&format!("PASS  {what} ({detail})")),
            Err(error) => self.say(&format!("FAIL  {what}: {error}")),
        }
        result.is_ok()
    }
}

struct Helper {
    child: Child,
    pipe: Pipe,
    answers: Receiver<Value>,
    stop: Arc<AtomicBool>,
    looped: Arc<AtomicBool>,
}

impl Helper {
    fn start(log: Option<Teller>) -> Result<Helper, String> {
        let name = format!("uac-selftest-{}", hex());
        let pipe = Pipe::create(&name).map_err(|error| format!("pipe: {error}"))?;
        let mut child = ourselves(&["run", &std::process::id().to_string(), &name]).spawn().map_err(|error| format!("start: {error}"))?;
        if let Err(error) = pipe.accept(Duration::from_secs(10)) {
            let _ = child.kill();
            return Err(format!("the helper does not come: {error}, exit code {:?}", child.wait().ok().and_then(|code| code.code())));
        }
        let (tell, answers) = channel();
        let mut lines = pipe.lines();
        let (stop, looped) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let seen = looped.clone();
        std::thread::spawn(move || {
            while let Some(line) = lines.next_line() {
                let Ok(value) = serde_json::from_str::<Value>(&line) else { continue };
                if value["is"] == "log" {
                    let text = value["text"].as_str().unwrap_or_default();
                    if text.contains("loop:") {
                        seen.store(true, Ordering::SeqCst);
                    }
                    if let Some(log) = &log {
                        log.say(&format!("      {text}"));
                    }
                } else if tell.send(value).is_err() {
                    return;
                }
            }
        });
        let (living, ended) = (pipe.clone(), stop.clone());
        std::thread::spawn(move || {
            while !ended.load(Ordering::SeqCst) && living.write(b"{\"do\":\"alive\"}\n", Duration::from_secs(5)).is_ok() {
                std::thread::sleep(Duration::from_secs(5));
            }
        });
        let helper = Helper { child, pipe, answers, stop, looped };
        helper.wait_for("ready", Duration::from_secs(10))?;
        Ok(helper)
    }

    fn wait_for(&self, wanted: &str, limit: Duration) -> Result<Value, String> {
        let end = Instant::now() + limit;
        loop {
            let answer = self.answers.recv_timeout(end.saturating_duration_since(Instant::now())).map_err(|error| format!("no {wanted:?}: {error}"))?;
            if answer["is"] == wanted {
                return Ok(answer);
            }
            if answer["is"] == "failed" {
                return Err(format!("failed at {}, Windows error {}: {}", answer["step"], answer["code"], answer["text"]));
            }
        }
    }

    fn command(&self, command: Value, wanted: &str, limit: u64) -> Result<Value, String> {
        self.pipe.write(format!("{command}\n").as_bytes(), Duration::from_secs(5)).map_err(|error| error.to_string())?;
        self.wait_for(wanted, Duration::from_secs(limit))
    }

    fn up(&self, door: u16, own: &[&Path]) -> Result<Up, String> {
        let start = Instant::now();
        let answer = self.command(json!({"do": "start", "socks": door, "own": own}), "up", 45)?;
        Ok(Up {
            index: answer["index"].as_u64().unwrap_or(0) as u32,
            luid: answer["luid"].as_str().and_then(|luid| luid.parse().ok()).unwrap_or(0),
            fake: answer["fake4"].as_str().and_then(|net| net.parse().ok()).ok_or("no network of fake addresses")?,
            ip6: answer["ip6"] == true,
            ms: start.elapsed().as_millis(),
        })
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.pipe.write(b"{\"do\":\"quit\"}\n", Duration::from_secs(1));
        for _ in 0..100 {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
    }
}

struct Up {
    index: u32,
    luid: u64,
    fake: Net,
    ip6: bool,
    ms: u128,
}

fn ourselves(arguments: &[&str]) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap_or_default());
    command.args(arguments).creation_flags(NO_WINDOW).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    command
}

pub fn work(asker: u32, name: &str) -> i32 {
    let Ok(process) = Process::open(asker) else { return 3 };
    let Ok(pipe) = Pipe::open(name) else { return 4 };
    if pipe.server() != Some(asker) {
        return 4;
    }
    let teller = Teller(pipe.clone());
    let file = std::env::current_exe().and_then(|path| std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(path));
    let _file = match file {
        Ok(file) => file,
        Err(error) => {
            teller.say(&format!("FAIL  keeping the program file: {error}"));
            return 1;
        }
    };
    if let Err(code) = hold_children() {
        teller.say(&format!("FAIL  making sure that nothing stays: Windows error {code}"));
        return 1;
    }
    let mut lines = pipe.lines();
    std::thread::spawn(move || {
        while lines.next_line().is_some() {}
        end_now(HUNG);
    });
    std::thread::spawn(move || {
        process.wait();
        end_now(HUNG);
    });
    let watch = teller.clone();
    std::thread::spawn(move || {
        std::thread::sleep(LIMIT);
        watch.say("FAIL  the test took too long and was ended");
        end_now(HUNG);
    });
    if let Err(error) = rules(&teller) {
        teller.say(&format!("      the test cannot go on: {error}"));
    }
    teller.say("END");
    0
}

fn rules(tell: &Teller) -> Result<(), String> {
    let stop = |error: std::io::Error| {
        tell.say(&format!("FAIL  preparing the test: {error}"));
        error.to_string()
    };
    let before = State::read().map_err(stop)?;
    let way = before.way();
    let targets = private_targets(way.as_ref());
    let door = Door::open().map_err(stop)?;
    let port = door.address.port();
    let shell = system_folder().join(r"WindowsPowerShell\v1.0\powershell.exe");
    tell.say(&format!("INFO  Windows reports internet before the tunnel: {}", windows_opinion(&shell)));
    let server = way.as_ref().and_then(find_server);
    match &server {
        Some(server) => tell.say(&format!("INFO  the real adapter is tested with {}: by number {:?}, by address {:?}", server.name, server.before[0], server.before[1])),
        None => tell.say("INFO  no server answers on the real adapter, also without the tunnel"),
    }
    let questions = way.as_ref().map(|way| questions(&before, way)).unwrap_or_default();
    let dns_before = ask_all(&questions);
    tell_heard(tell, "before the tunnel", &questions, &dns_before);
    let tcp_before = way.as_ref().map(dns_by_tcp);
    let normal = Normal { state: &before, dns: questions.iter().zip(&dns_before).find(|(_, heard)| heard.answer == Answer::Real).map(|(question, _)| *question) };

    let helper = Helper::start(Some(tell.clone()));
    tell.result("the helper starts", helper.as_ref().map(|_| String::new()).map_err(Clone::clone));
    let helper = helper?;
    let up = helper.up(port, &[&shell]);
    tell.result("the tunnel is built", up.as_ref().map(|up| format!("{} ms", up.ms)).map_err(Clone::clone));
    let up = up?;
    let built = Instant::now();

    tell.result("all traffic goes into the tunnel", captured(&up));
    if way.is_none() {
        tell.say("SKIP  private networks stay outside: without an internet connection there is no other way");
    } else {
        tell.result("private networks, printers and TVs stay outside", {
        let caught = targets.iter().filter(|target| net::best_route((**target).into()) == Ok(up.index)).count();
        if caught == 0 { Ok(format!("{} addresses looked up", targets.len())) } else { Err(format!("{caught} of {} go into the tunnel", targets.len())) }
        });
    }
    for (at, how) in [(0, "by its number"), (1, "by its address")] {
        let what = format!("our engines reach the internet outside the tunnel, bound to the real adapter {how}");
        match (&way, &server) {
            (Some(way), Some(server)) if server.before[at].is_ok() => drop(tell.result(&what, still_answers(way, server, at, &door))),
            _ => tell.say(&format!("SKIP  {what}: it did not work before the tunnel either")),
        }
    }
    tell.result("names are answered in the tunnel", fake_name(&up));
    tell.result("a page is loaded through the tunnel", page(&up));
    tell.result("connections without a name go through the tunnel", echo().and_then(|()| arrived(&door, 7)));
    if up.ip6 {
        tell.result("IPv6 is refused", {
            let start = Instant::now();
            match TcpStream::connect_timeout(&SocketAddr::new(NOBODY6.into(), 80), Duration::from_secs(5)) {
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => Ok(format!("{} ms", start.elapsed().as_millis())),
                Err(error) => Err(error.to_string()),
                Ok(_) => Err("it was connected".into()),
            }
        });
    } else {
        tell.say("SKIP  IPv6 is refused: this PC has no IPv6");
    }
    tell.result("UDP is refused at once", refused_udp());
    door.set_delay(PING_TAKES);
    tell.result("ping gets an answer through the tunnel, and its time is the server's", pings(&door, PINGED, &format!("{PINGED}:443"), 32));
    tell.result("a large ping (1472 bytes) gets an answer too", pings(&door, PINGED, &format!("{PINGED}:443"), 1472));
    tell.result("ping to a name gets an answer", ping_name(&door));
    tell.result("ping to an address without any port gets the time of the tunnel", pings(&door, DEAD, &format!("{DEAD}:443"), 32));
    tell.result("ping gets no answer when the tunnel carries nothing", {
        door.set_mute(true);
        let answered = (0..3).filter(|_| ping(DEAD, 32, 1000).is_ok()).count();
        door.set_mute(false);
        if answered == 0 { Ok("3 pings".into()) } else { Err(format!("{answered} of 3 were answered, so the numbers of ping are worth nothing")) }
    });

    match &way {
        Some(way) => {
            let heard = ask_all(&questions);
            tell_heard(tell, "during the tunnel, another program", &questions, &heard);
            if normal.dns.is_none() {
                tell.say("SKIP  no DNS beside the tunnel: no DNS server answered before the tunnel either");
            } else {
                let leaks = heard.iter().filter(|heard| heard.answer == Answer::Real).count();
                tell.result("no DNS beside the tunnel", if leaks == 0 { Ok(format!("{} questions", heard.len())) } else { Err(format!("{leaks} of {} questions were answered from outside", heard.len())) });
            }
            let tcp = dns_by_tcp(way);
            tell.say(&format!("INFO  TCP to a public DNS server, ports 53 and 853: before {tcp_before:?}, now {tcp:?}"));
            match tcp_before {
                Some(before) if before.iter().any(Result::is_ok) => {
                    tell.result("no DNS by TCP beside the tunnel", if tcp.iter().any(Result::is_ok) { Err("it was connected".into()) } else { Ok(String::new()) });
                }
                _ => tell.say("SKIP  no DNS by TCP beside the tunnel: it did not work before the tunnel either"),
            }

            let own = own_program(&shell, &questions);
            if let Ok((heard, _)) = &own {
                tell_heard(tell, "during the tunnel, our own program", &questions, heard);
            }
            for how in ["number", "address"] {
                let what = format!("our own programs get answers from a DNS server outside, bound by {how}");
                let at: Vec<usize> = (0..questions.len()).filter(|&at| questions[at].how == how && dns_before[at].answer == Answer::Real).collect();
                match &own {
                    _ if at.is_empty() => tell.say(&format!("SKIP  {what}: none answered before the tunnel either")),
                    Ok((heard, _)) if at.iter().any(|&at| heard[at].answer == Answer::Real) => drop(tell.result(&what, Ok(String::new()))),
                    Ok(_) => drop(tell.result(&what, Err("no answer".into()))),
                    Err(error) => drop(tell.result(&what, Err(error.clone()))),
                }
            }
            let own = own.map(|(_, tunnel)| tunnel);
            tell.result("our own programs cannot run in a circle", match &own {
                Ok(REFUSED) if patient(3, || helper.looped.load(Ordering::SeqCst)) => Ok(String::new()),
                other => Err(format!("{other:?}, written to the log: {}", helper.looped.load(Ordering::SeqCst))),
            });
        }
        None => tell.say("SKIP  three rules about DNS and our own programs: this PC has no internet connection"),
    }

    tell.result("holding lets nothing through, and it goes on afterwards", hold(&helper, &door));
    tell.result("the counters count", match helper.command(json!({"do": "stats"}), "stats", 10) {
        Ok(answer) if answer["n"][1].as_u64() > Some(0) && answer["n"][3].as_u64() > Some(0) => Ok(String::new()),
        other => Err(format!("{other:?}")),
    });
    tell.result("a second tunnel at the same time is refused", {
        Helper::start(None).and_then(|second| match second.up(port, &[]) {
            Err(error) if error.contains("Windows error 183") => Ok(String::new()),
            Err(error) => Err(error),
            Ok(_) => Err("it was built".into()),
        })
    });
    std::thread::sleep(NOTICED.saturating_sub(built.elapsed()));
    tell.say(&format!("INFO  Windows reports internet {} s after the start of the tunnel: {}", built.elapsed().as_secs(), windows_opinion(&shell)));
    tell.result("after stop everything is gone", {
        helper.command(json!({"do": "stop"}), "down", 20).and_then(|_| gone(&up, &normal))
    });

    let second = helper.up(port, &[]);
    tell.result("it starts a second time", second.as_ref().map(|up| format!("{} ms", up.ms)).map_err(Clone::clone));
    if let Ok(up) = second {
        let mut helper = helper;
        let killed = captured(&up).and_then(|_| helper.child.kill().map_err(|error| error.to_string()));
        tell.result("the helper is killed: the internet comes back", killed.and_then(|()| gone(&up, &normal)));
    }

    tell.result("the app is killed: the helper ends and the internet comes back", {
        killed_app(port).and_then(|up| gone(&up, &normal))
    });
    Ok(())
}

fn patient(seconds: u64, mut done: impl FnMut() -> bool) -> bool {
    net::patiently(Duration::from_secs(seconds), || if done() { Ok(()) } else { Err(0) }).is_ok()
}

fn private_targets(way: Option<&Way>) -> Vec<Ipv4Addr> {
    let mut targets = vec![
        Ipv4Addr::new(10, 11, 12, 13),
        Ipv4Addr::new(172, 20, 1, 2),
        Ipv4Addr::new(192, 168, 201, 3),
        Ipv4Addr::new(224, 0, 0, 251),
        Ipv4Addr::new(239, 255, 255, 250),
        Ipv4Addr::BROADCAST,
    ];
    targets.extend(way.and_then(|way| way.gateway).filter(Ipv4Addr::is_private));
    targets
}

fn captured(up: &Up) -> Result<String, String> {
    let mut targets: Vec<IpAddr> = vec![Ipv4Addr::new(1, 1, 1, 1).into(), NOBODY.into(), Ipv4Addr::new(9, 9, 9, 9).into()];
    if up.ip6 {
        targets.push(NOBODY6.into());
    }
    let wrong: Vec<_> = targets.iter().map(|target| net::best_route(*target)).filter(|found| *found != Ok(up.index)).collect();
    if wrong.is_empty() { Ok(String::new()) } else { Err(format!("{} of {} go another way: {wrong:?}", wrong.len(), targets.len())) }
}

fn fake_name(up: &Up) -> Result<String, String> {
    let start = Instant::now();
    let name = format!("uac-{:08x}.example.com", crate::random() as u32);
    let mut found = (name.as_str(), 80).to_socket_addrs().map_err(|error| error.to_string())?;
    match found.all(|address| up.fake.contains(address.ip())) {
        true => Ok(format!("{} ms", start.elapsed().as_millis())),
        false => Err("the answer came from somewhere else".into()),
    }
}

fn page(up: &Up) -> Result<String, String> {
    let output = ourselves(&["check", &up.index.to_string(), "6"]).stdout(Stdio::piped()).output().map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if output.status.success() { Ok(text) } else { Err(text) }
}

fn talk() -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(NOBODY.into(), 7), Duration::from_secs(5))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(b"hello")?;
    let mut answer = [0; 5];
    stream.read_exact(&mut answer)?;
    if &answer == b"hello" { Ok(stream) } else { Err(ErrorKind::InvalidData.into()) }
}

fn echo() -> Result<(), String> {
    talk().map(drop).map_err(|error| error.to_string())
}

fn arrivals(door: &Door, port: u16) -> usize {
    let wanted = format!("{NOBODY}:{port}");
    door.asked().iter().filter(|asked| **asked == wanted).count()
}

fn arrived(door: &Door, port: u16) -> Result<String, String> {
    if arrivals(door, port) > 0 { Ok(String::new()) } else { Err("it did not arrive at the engine".into()) }
}

fn refused_udp() -> Result<String, String> {
    let start = Instant::now();
    let ask = || {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.connect((NOBODY, 443))?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.send(b"hello")?;
        socket.recv(&mut [0; 10])
    };
    match ask() {
        Err(error) if error.kind() == ErrorKind::ConnectionReset => Ok(format!("{} ms", start.elapsed().as_millis())),
        other => Err(format!("{other:?}")),
    }
}

struct Normal<'a> {
    state: &'a State,
    dns: Option<Question>,
}

#[derive(Clone, Copy)]
struct Question {
    server: Ipv4Addr,
    name: &'static str,
    bound: Bound,
    how: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    None,
    Real,
    Tunnel,
}

#[derive(Clone, Copy)]
struct Heard {
    sent: Result<(), i32>,
    answer: Answer,
}

const PUBLIC_DNS: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const TRIES: u32 = 3;
const TRY: Duration = Duration::from_millis(700);

fn dns_question() -> Vec<u8> {
    let mut query = vec![0x55, 0x41, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["www", "irna", "ir"] {
        query.push(label.len() as u8);
        query.extend(label.as_bytes());
    }
    query.extend([0, 0, 1, 0, 1]);
    query
}

fn judge(reply: &[u8]) -> Answer {
    if reply.len() < 12 || reply[..2] != dns_question()[..2] || reply[2] & 0x80 == 0 {
        return Answer::None;
    }
    match reply[reply.len() - 4..] {
        [100, 64..=127, ..] | [198, 19, ..] if reply[7] == 1 => Answer::Tunnel,
        _ => Answer::Real,
    }
}

fn questions(state: &State, way: &Way) -> Vec<Question> {
    let servers = state.adapters.iter().filter(|adapter| adapter.index == way.index).flat_map(|adapter| &adapter.dns);
    let real = servers.filter_map(|ip| if let IpAddr::V4(ip) = ip { Some(*ip).filter(|ip| !ip.is_loopback() && *ip != PUBLIC_DNS) } else { None });
    let named = real.take(2).map(|ip| (ip, "the adapter's DNS server")).chain([(PUBLIC_DNS, "a public DNS server")]);
    named
        .flat_map(|(server, name)| {
            [(Bound::Adapter(way.index), "number"), (Bound::Address(way.ip), "address")].map(|(bound, how)| Question { server, name, bound, how })
        })
        .collect()
}

fn ask_one(question: &Question) -> Heard {
    let mut heard = Heard { sent: Ok(()), answer: Answer::None };
    let asked = (|| {
        let socket = UdpSocket::bind((if let Bound::Address(ip) = question.bound { ip } else { Ipv4Addr::UNSPECIFIED }, 0))?;
        if let Bound::Adapter(index) = question.bound {
            to_adapter(socket.as_raw_socket() as usize, index).map_err(std::io::Error::from_raw_os_error)?;
        }
        for _ in 0..TRIES {
            socket.send_to(&dns_question(), (question.server, 53))?;
            let end = Instant::now() + TRY;
            while let Some(left) = end.checked_duration_since(Instant::now()).filter(|left| left.as_millis() > 0) {
                socket.set_read_timeout(Some(left))?;
                let mut reply = [0; 1500];
                match socket.recv(&mut reply) {
                    Ok(size) => heard.answer = judge(&reply[..size]),
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
                if heard.answer != Answer::None {
                    return Ok(());
                }
            }
        }
        Ok::<(), std::io::Error>(())
    })();
    heard.sent = asked.map_err(|error| error.raw_os_error().unwrap_or(-1));
    heard
}

fn ask_all(questions: &[Question]) -> Vec<Heard> {
    std::thread::scope(|scope| {
        let threads: Vec<_> = questions.iter().map(|question| scope.spawn(|| ask_one(question))).collect();
        threads.into_iter().map(|thread| thread.join().unwrap_or(Heard { sent: Err(-1), answer: Answer::None })).collect()
    })
}

fn tell_heard(tell: &Teller, when: &str, questions: &[Question], heard: &[Heard]) {
    for (question, heard) in questions.iter().zip(heard) {
        let answer = match heard.answer {
            Answer::None => "no answer",
            Answer::Real => "an answer from outside",
            Answer::Tunnel => "an answer from inside the tunnel",
        };
        tell.say(&format!("INFO  DNS {when}, {}, bound by {}: sending {:?}, {answer}", question.name, question.how, heard.sent));
    }
}

fn dns_by_tcp(way: &Way) -> [Result<(), i32>; 2] {
    [53, 853].map(|port| connect(Bound::Address(way.ip), SocketAddrV4::new(PUBLIC_DNS, port), Duration::from_secs(2)))
}

#[derive(Clone, Copy)]
enum Bound {
    Adapter(u32),
    Address(Ipv4Addr),
}

fn connect(bound: Bound, to: SocketAddrV4, limit: Duration) -> Result<(), i32> {
    use windows_sys::Win32::Networking::WinSock::{
        bind, connect, select, socket, WSAGetLastError, AF_INET, FD_SET, INVALID_SOCKET, SOCKADDR_IN, SOCK_STREAM, TIMEVAL, WSAEWOULDBLOCK,
    };
    let address = |ip: Ipv4Addr, port: u16| unsafe {
        let mut address: SOCKADDR_IN = std::mem::zeroed();
        address.sin_family = AF_INET;
        address.sin_port = port.to_be();
        address.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        address
    };
    let size = size_of::<SOCKADDR_IN>() as i32;
    unsafe {
        let handle = socket(i32::from(AF_INET), SOCK_STREAM, 0);
        if handle == INVALID_SOCKET {
            return Err(WSAGetLastError());
        }
        let stream = TcpStream::from_raw_socket(handle as _);
        let number = |error: std::io::Error| error.raw_os_error().unwrap_or(-1);
        stream.set_nonblocking(true).map_err(number)?;
        let ready = match bound {
            Bound::Address(ip) => {
                let from = address(ip, 0);
                bind(handle, (&raw const from).cast(), size)
            }
            Bound::Adapter(index) => {
                to_adapter(handle as usize, index)?;
                0
            }
        };
        if ready != 0 {
            return Err(WSAGetLastError());
        }
        let to = address(*to.ip(), to.port());
        if connect(handle, (&raw const to).cast(), size) == 0 {
            return Ok(());
        }
        match WSAGetLastError() {
            WSAEWOULDBLOCK => {}
            error => return Err(error),
        }
        let mut set: FD_SET = std::mem::zeroed();
        set.fd_count = 1;
        set.fd_array[0] = handle;
        let (mut done, mut failed) = (set, set);
        let limit = TIMEVAL { tv_sec: limit.as_secs() as i32, tv_usec: 0 };
        match select(0, std::ptr::null_mut(), &mut done, &mut failed, &limit) {
            0 => Err(TIMED_OUT),
            count if count > 0 => stream.take_error().map_err(number)?.map_or(Ok(()), |error| Err(number(error))),
            _ => Err(WSAGetLastError()),
        }
    }
}

struct Server {
    name: &'static str,
    to: SocketAddrV4,
    before: [Result<(), i32>; 2],
}

fn answers(way: &Way, to: SocketAddrV4, at: usize) -> Result<(), i32> {
    let bound = [Bound::Adapter(way.index), Bound::Address(way.ip)][at];
    match connect(bound, to, Duration::from_secs(4)) {
        Err(REFUSED) => Ok(()),
        result => result,
    }
}

fn find_server(way: &Way) -> Option<Server> {
    let test = |way: &Way, name, to| Server { name, to, before: [0, 1].map(|at| answers(way, to, at)) };
    let (tell, found) = channel();
    for name in SERVERS {
        let (tell, way) = (tell.clone(), way.clone());
        std::thread::spawn(move || {
            let real = |address| if let SocketAddr::V4(to) = address { Some(to).filter(|to| !to.ip().is_private()) } else { None };
            if let Some(to) = (name, 80).to_socket_addrs().ok().and_then(|mut found| found.find_map(real)) {
                let _ = tell.send(test(&way, name, to));
            }
        });
    }
    drop(tell);
    let end = Instant::now() + Duration::from_secs(12);
    let mut half = None;
    while let Ok(server) = found.recv_timeout(end.saturating_duration_since(Instant::now())) {
        match server.before {
            [Ok(()), Ok(())] => return Some(server),
            [Err(_), Err(_)] => {}
            _ => half = Some(server),
        }
    }
    half.or_else(|| {
        let router = way.gateway?;
        [80, 443, 53].map(|port| test(way, "the router", SocketAddrV4::new(router, port))).into_iter().find(|server| server.before.iter().any(Result::is_ok))
    })
}

fn still_answers(way: &Way, server: &Server, at: usize, door: &Door) -> Result<String, String> {
    let wanted = server.to.to_string();
    let inside = || door.asked().iter().filter(|asked| **asked == wanted).count();
    let before = inside();
    let result = answers(way, server.to, at).or_else(|_| answers(way, server.to, at));
    if inside() != before {
        return Err("it went into the tunnel".into());
    }
    result.map(|()| server.name.to_owned()).map_err(|code| format!("Windows error {code}, tested with {}", server.name))
}

fn powershell(shell: &Path, script: &str) -> Result<String, String> {
    let system = system_folder();
    let windows = system.parent().unwrap_or(&system);
    let output = Command::new(shell)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env_clear()
        .env("SystemRoot", windows)
        .env("windir", windows)
        .env("PATH", &system)
        .env("PSModulePath", system.join(r"WindowsPowerShell\v1.0\Modules"))
        .env("TEMP", windows.join("Temp"))
        .env("TMP", windows.join("Temp"))
        .current_dir(&system)
        .creation_flags(NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| error.to_string())?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn windows_opinion(shell: &Path) -> String {
    let script = "$m = [Activator]::CreateInstance([Type]::GetTypeFromCLSID([Guid]'DCB00C01-570F-4A9B-8D69-199FDBA5723B')); \"$($m.IsConnectedToInternet)\"";
    match powershell(shell, script) {
        Ok(answer) if !answer.is_empty() => answer,
        Ok(_) => "no answer".into(),
        Err(error) => error,
    }
}

fn own_program(shell: &Path, questions: &[Question]) -> Result<(Vec<Heard>, i32), String> {
    let query = dns_question().iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    let asks: String = questions
        .iter()
        .map(|question| match question.bound {
            Bound::Adapter(index) => format!("ask '{}' '0.0.0.0' {index}; ", question.server),
            Bound::Address(ip) => format!("ask '{}' '{ip}' 0; ", question.server),
        })
        .collect();
    let script = format!(
        "function code($do) {{ try {{ & $do; 0 }} catch {{ $e = $_.Exception; while ($e.InnerException) {{ $e = $e.InnerException }}; if ($e.NativeErrorCode) {{ $e.NativeErrorCode }} else {{ -1 }} }} }}; \
         function ask($server, $from, $adapter) {{ \
           $s = [Net.Sockets.Socket]::new('InterNetwork', 'Dgram', 'Udp'); $s.ReceiveTimeout = {}; $script:n = 0; $b = [byte[]]::new(1500); \
           $r = code {{ if ($adapter) {{ $s.SetSocketOption([Net.Sockets.SocketOptionLevel]::IP, [Net.Sockets.SocketOptionName]31, [Net.IPAddress]::HostToNetworkOrder([int]$adapter)) }}; $s.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse($from), 0)) }}; \
           $to = [Net.IPEndPoint]::new([Net.IPAddress]::Parse($server), 53); \
           for ($i = 0; $i -lt {TRIES} -and $r -eq 0 -and $script:n -eq 0; $i++) {{ $r = code {{ $null = $s.SendTo([byte[]]({query}), $to) }}; $null = code {{ $script:n = $s.Receive($b) }} }}; \
           $s.Close(); \"$r \" + [BitConverter]::ToString($b, 0, $script:n) }}; \
         {asks}\"$(code {{ [Net.Sockets.TcpClient]::new().Connect('{NOBODY}', 80) }})\"",
        TRY.as_millis()
    );
    let text = powershell(shell, &script)?;
    let mut lines: Vec<&str> = text.lines().map(str::trim).collect();
    let tunnel = lines.pop().and_then(|line| line.parse().ok());
    let heard: Vec<Heard> = lines
        .iter()
        .filter_map(|line| {
            let (code, reply) = line.split_once(' ').unwrap_or((line, ""));
            let reply: Vec<u8> = reply.split('-').filter_map(|byte| u8::from_str_radix(byte, 16).ok()).collect();
            let code: i32 = code.parse().ok()?;
            Some(Heard { sent: if code == 0 { Ok(()) } else { Err(code) }, answer: judge(&reply) })
        })
        .collect();
    match tunnel {
        Some(tunnel) if heard.len() == questions.len() => Ok((heard, tunnel)),
        _ => Err("PowerShell gave no usable answer".into()),
    }
}

fn ping(to: Ipv4Addr, size: usize, limit: u32) -> Result<u32, u32> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY};
    let data: Vec<u8> = (0..size).map(|at| at as u8).collect();
    let mut room = vec![0u64; (size_of::<ICMP_ECHO_REPLY>() + size + 8).div_ceil(8) + 1];
    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        let address = u32::from_ne_bytes(to.octets());
        let count = IcmpSendEcho(handle, address, data.as_ptr().cast(), size as u16, std::ptr::null(), room.as_mut_ptr().cast(), (room.len() * 8) as u32, limit);
        let error = last_error();
        IcmpCloseHandle(handle);
        if count == 0 {
            return Err(error);
        }
        let reply = &*room.as_ptr().cast::<ICMP_ECHO_REPLY>();
        match reply.Status {
            0 if usize::from(reply.DataSize) == size && std::slice::from_raw_parts(reply.Data.cast::<u8>(), size) == data => Ok(reply.RoundTripTime),
            0 => Err(0),
            status => Err(status),
        }
    }
}

fn pings(door: &Door, to: Ipv4Addr, wanted: &str, size: usize) -> Result<String, String> {
    let results: Vec<_> = (0..6)
        .map(|_| {
            let result = ping(to, size, 1000);
            std::thread::sleep(PING_TAKES * 3);
            result
        })
        .collect();
    if !door.asked().iter().any(|asked| asked == wanted) {
        return Err(format!("the pings did not arrive at the engine: {results:?}"));
    }
    let times: Vec<u32> = results.iter().filter_map(|result| result.ok()).collect();
    let (Some(least), Some(most)) = (times.iter().min(), times.iter().max()) else {
        return Err(format!("no answer, Windows says {results:?}"));
    };
    let told = format!("{} of 6 answered, {least} to {most} ms, the server took {} ms", times.len(), PING_TAKES.as_millis());
    let right = times.len() >= 4 && u128::from(*least) + 16 >= PING_TAKES.as_millis() && u128::from(*least) < PING_TAKES.as_millis() * 2;
    if right { Ok(told) } else { Err(format!("{told}: {results:?}")) }
}

fn ping_name(door: &Door) -> Result<String, String> {
    let name = format!("uac-{:08x}.example.com", crate::random() as u32);
    let mut found = (name.as_str(), 443).to_socket_addrs().map_err(|error| error.to_string())?;
    let ip = found.find_map(|address| if let IpAddr::V4(ip) = address.ip() { Some(ip) } else { None }).ok_or("no address")?;
    pings(door, ip, &format!("{name}:443"), 32)
}

fn hold(helper: &Helper, door: &Door) -> Result<String, String> {
    let mut open = talk().map_err(|error| format!("before: {error}"))?;
    helper.command(json!({"do": "hold"}), "held", 10)?;
    if matches!(open.read(&mut [0; 5]), Err(error) if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)) {
        return Err("an open connection stays open".into());
    }
    let count = arrivals(door, 7);
    let through = TcpStream::connect_timeout(&SocketAddr::new(NOBODY.into(), 7), Duration::from_millis(1500)).is_ok();
    if through || arrivals(door, 7) != count {
        return Err("a new connection came through".into());
    }
    if let Ok(ms) = ping(PINGED, 32, 1000) {
        return Err(format!("a ping was answered after {ms} ms"));
    }
    helper.command(json!({"do": "flow"}), "up", 10)?;
    echo().map_err(|error| format!("afterwards: {error}"))?;
    Ok(String::new())
}

fn gone(up: &Up, normal: &Normal) -> Result<String, String> {
    let start = Instant::now();
    if !patient(10, || net::is_up(up.luid) != Ok(true)) {
        return Err("the adapter is still there".into());
    }
    let ms = start.elapsed().as_millis();
    let different = normal.state.wait_for_same(Duration::from_secs(5));
    if !different.is_empty() {
        return Err(different.join("; "));
    }
    if normal.dns.is_some_and(|question| !patient(3, || ask_one(&question).answer == Answer::Real)) {
        return Err("the DNS server that answered before does not answer".into());
    }
    Ok(format!("{ms} ms"))
}

fn killed_app(door: u16) -> Result<Up, String> {
    let mut app = ourselves(&["selftest-app", &door.to_string()]).stdout(Stdio::piped()).spawn().map_err(|error| error.to_string())?;
    let mut line = String::new();
    BufReader::new(app.stdout.take().ok_or("no output")?).read_line(&mut line).map_err(|error| error.to_string())?;
    let result = (|| {
        let value: Value = serde_json::from_str(&line).map_err(|_| "it could not start".to_owned())?;
        if let Some(error) = value["error"].as_str() {
            return Err(error.to_owned());
        }
        let up = Up {
            index: value["index"].as_u64().unwrap_or(0) as u32,
            luid: value["luid"].as_u64().unwrap_or(0),
            fake: Net::new(Ipv4Addr::UNSPECIFIED.into(), 0),
            ip6: false,
            ms: 0,
        };
        captured(&up)?;
        let helper = Process::open(value["helper"].as_u64().unwrap_or(0) as u32).map_err(|error| error.to_string())?;
        app.kill().map_err(|error| error.to_string())?;
        if patient(15, || helper.has_ended()) { Ok(up) } else { Err("the helper is still running".into()) }
    })();
    let _ = app.kill();
    result
}

pub fn app(door: u16) -> i32 {
    let helper = Helper::start(None);
    let up = helper.as_ref().map_err(Clone::clone).and_then(|helper| helper.up(door, &[]));
    match (&helper, up) {
        (Ok(helper), Ok(up)) => {
            println!("{}", json!({"index": up.index, "luid": up.luid, "helper": helper.child.id()}));
            std::thread::sleep(Duration::from_secs(60));
            0
        }
        (_, Err(error)) => {
            println!("{}", json!({ "error": error }));
            1
        }
        (Err(_), Ok(_)) => 1,
    }
}
