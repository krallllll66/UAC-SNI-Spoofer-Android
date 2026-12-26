#![windows_subsystem = "windows"]

mod engines;
mod proxy;
mod registry;
mod session;
mod turn;

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::OnceLock;
use std::time::Duration;

use windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE;

use engines::{Engines, Process};
use proxy::Scope;
use turn::{Presence, Turn};

static SCOPE: OnceLock<Scope> = OnceLock::new();
static ENDING: AtomicBool = AtomicBool::new(false);
static WATCHED: AtomicU16 = AtomicU16::new(0);

fn main() {
    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    let mut scope = Scope::user();
    if args.first().is_some_and(|arg| arg == "--test") && args.len() > 1 {
        scope = Scope::test(&args[1].to_string_lossy());
        args.drain(..2);
    }
    let _ = SCOPE.set(scope);
    let again = args.len() == 4 && args[3] == "again";
    let code = match (args.first().and_then(|arg| arg.to_str()), args.len()) {
        (Some("attach" | "stay"), 3 | 4) if again || args.len() == 3 => match args[1].to_str().and_then(|id| id.parse().ok()) {
            Some(app) if args[0] == "attach" && step_aside(app) => 0,
            Some(app) => attach(app, PathBuf::from(&args[2]), again),
            None => 2,
        },
        (Some("restore"), 1) if Presence::is_known(self::scope().name()) => 0,
        (Some("restore"), 1) => i32::from(restore(false).is_err()),
        _ => 2,
    };
    std::process::exit(code);
}

enum Event {
    PipeClosed,
    AppGone,
}

fn step_aside(app: u32) -> bool {
    if Process::open(app, PROCESS_SYNCHRONIZE).is_err() {
        return false;
    }
    let Ok(program) = std::env::current_exe() else { return false };
    let args = std::env::args_os().skip(1).map(|arg| if arg == "attach" { "stay".into() } else { arg });
    std::process::Command::new(program).args(args).spawn().is_ok()
}

fn attach(app: u32, folder: PathBuf, again: bool) -> i32 {
    let Ok(process) = Process::open(app, PROCESS_SYNCHRONIZE) else { return 3 };
    let _presence = Presence::show(scope().name());
    let left_over = if again {
        Ok(false)
    } else {
        engines::end_left_overs(&folder);
        restore(false)
    };
    session::watch(|| {
        ENDING.store(true, Ordering::SeqCst);
        let _ = restore(true);
    });
    let engines = Engines::of(app, &folder, again);
    std::thread::spawn(watch_setting);
    let own = std::process::id();
    answer(&match (&left_over, &engines) {
        (Ok(true), Ok(_)) => format!("ready {own} restored"),
        (Ok(false), Ok(_)) => format!("ready {own}"),
        (Err(error), _) => format!("ready {own}, but the old proxy setting could not be restored: {error}"),
        (_, Err(error)) => format!("ready {own}, but engines are not tracked: {error}"),
    });

    let (events, happened) = channel();
    let gone = events.clone();
    std::thread::spawn(move || {
        process.wait();
        let _ = gone.send(Event::AppGone);
    });
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            answer(&obey(line.trim()));
        }
        let _ = events.send(Event::PipeClosed);
    });

    let mut app_gone = matches!(happened.recv(), Ok(Event::AppGone));
    let result = restore(true);
    while !app_gone {
        match happened.recv_timeout(Duration::from_secs(30)) {
            Ok(Event::AppGone) => app_gone = true,
            Ok(Event::PipeClosed) => {}
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
        }
    }
    if app_gone {
        if let Ok(engines) = engines {
            engines.end();
        }
    }
    i32::from(result.is_err())
}

fn obey(line: &str) -> String {
    let result = match line.split_once(' ') {
        Some(("on", port)) => match port.parse::<u16>() {
            Ok(port) if port > 0 => switch_on(port),
            _ => return format!("error port {port}"),
        },
        _ if line == "off" => restore(true).map(|_| ()),
        _ => return format!("error unknown command {line}"),
    };
    match result {
        Ok(()) => "ok".to_string(),
        Err(error) => format!("error {error}"),
    }
}

fn switch_on(port: u16) -> std::io::Result<()> {
    let _turn = Turn::take(scope().name());
    if ENDING.load(Ordering::SeqCst) {
        return Err(std::io::Error::other("Windows is shutting down"));
    }
    let program = std::env::current_exe()?;
    WATCHED.store(0, Ordering::SeqCst);
    scope().on(port, &format!("\"{}\" restore", program.display()))?;
    WATCHED.store(port, Ordering::SeqCst);
    Ok(())
}

fn restore(connected: bool) -> std::io::Result<bool> {
    let _turn = Turn::take(scope().name());
    WATCHED.store(0, Ordering::SeqCst);
    scope().off(connected && !ENDING.load(Ordering::SeqCst) && !session::is_ending())
}

fn watch_setting() {
    let Ok(watch) = scope().watch() else { return };
    while watch.arm().is_ok() {
        std::thread::sleep(Duration::from_millis(300));
        tell_if_lost();
        watch.wait();
    }
}

fn tell_if_lost() {
    let _turn = Turn::take(scope().name());
    let port = WATCHED.load(Ordering::SeqCst);
    if port == 0 {
        return;
    }
    if let Ok(Some(now)) = scope().lost(port) {
        // Told once. The app decides what to do about it.
        WATCHED.store(0, Ordering::SeqCst);
        answer(&format!("changed {now}"));
    }
}

fn scope() -> &'static Scope {
    SCOPE.get().expect("set in main")
}

fn answer(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{text}");
    let _ = out.flush();
}
