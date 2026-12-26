use std::process::Command;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uac_tunnel::control::{Builder, Built, Tunnel};
use uac_tunnel::protocol::{Failure, Policy, Split, Start};
use uac_tunnel::win::pipe::Pipe;
use uac_tunnel::{check, run, selftest};

struct Pretend(Rc<dyn Fn(String)>);
struct Nothing;

impl Builder for Pretend {
    type Tunnel = Nothing;
    fn build(&mut self, start: &Start) -> Result<Nothing, Failure> {
        (self.0)(format!("pretending, {} own programs", start.own.len()));
        Ok(Nothing)
    }
}

impl Tunnel for Nothing {
    fn built(&self) -> Built {
        Built { index: 99_999, luid: 1, ip4: "198.18.0.1/30".into(), dns4: "198.18.0.2".into(), fake4: "100.64.0.0/10".into(), ip6: true }
    }
    fn hold(&mut self) {}
    fn flow(&mut self, _: u16, _: Policy) {}
    fn set_own(&mut self, _: &[String]) -> Result<(), Failure> {
        Ok(())
    }
    fn set_split(&mut self, _: &Split) -> Result<(), Failure> {
        Ok(())
    }
    fn stats(&self) -> ([u64; 4], usize) {
        ([1, 2, 3, 4], 0)
    }
    fn health(&mut self) -> Result<Vec<String>, Failure> {
        Ok(Vec::new())
    }
}

fn standby() -> i32 {
    use std::os::windows::io::AsRawHandle;
    type OfProcess = unsafe extern "system" fn(*mut std::ffi::c_void) -> i32;
    let function = |name| -> OfProcess { unsafe { std::mem::transmute(uac_tunnel::win::system_function("ntdll.dll", name).unwrap()) } };
    let name = format!("uac-dry-{:016x}", uac_tunnel::random());
    let pipe = Pipe::create(&name).unwrap();
    let mut helper = Command::new(std::env::current_exe().unwrap()).args(["run", &std::process::id().to_string(), &name]).spawn().unwrap();
    pipe.accept(Duration::from_secs(10)).unwrap();
    pipe.write(b"{\"do\":\"start\",\"socks\":1080}\n", Duration::from_secs(1)).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    unsafe { function(c"NtSuspendProcess")(helper.as_raw_handle()) };
    std::thread::sleep(Duration::from_secs(70));
    unsafe { function(c"NtResumeProcess")(helper.as_raw_handle()) };
    std::thread::sleep(Duration::from_secs(5));
    println!("helper after 70 s of standby: {:?} (None: it lives)", helper.try_wait().unwrap().map(|status| status.code()));
    let _ = pipe.write(b"{\"do\":\"quit\"}\n", Duration::from_secs(1));
    let mut lines = pipe.lines();
    while let Some(line) = lines.next_line() {
        println!("  {line}");
    }
    println!("ended with {:?}", helper.wait().unwrap().code());
    0
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let code = match words[..] {
        ["run", app, pipe] => run::run(app.parse().unwrap(), pipe, run::LIFE, Pretend) as i32,
        ["check", index, _] => check::check(index.parse().unwrap(), Duration::from_secs(4)),
        ["selftest-app", door] => selftest::app(door.parse().unwrap()),
        ["work", asker, pipe] => selftest::work(asker.parse().unwrap(), pipe),
        ["standby"] => standby(),
        _ => {
            let start = Instant::now();
            let name = format!("uac-dry-{:016x}", uac_tunnel::random());
            let pipe = Pipe::create(&name).unwrap();
            let mut worker = Command::new(std::env::current_exe().unwrap()).args(["work", &std::process::id().to_string(), &name]).spawn().unwrap();
            pipe.accept(Duration::from_secs(10)).unwrap();
            let mut lines = pipe.lines();
            let leave = words.first() == Some(&"leave");
            while let Some(line) = lines.next_line() {
                println!("{:5} {line}", start.elapsed().as_millis());
                if line == "END" || leave && line.contains("tunnel is built") {
                    break;
                }
            }
            drop(lines);
            drop(pipe);
            println!("worker: {:?} after {} ms", worker.wait().unwrap().code(), start.elapsed().as_millis());
            0
        }
    };
    std::process::exit(code);
}
