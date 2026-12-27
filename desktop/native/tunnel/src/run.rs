use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::control::{Builder, Control};
use crate::protocol::Event;
use crate::win::awake_ms;
use crate::win::pipe::{is_name, Pipe};
use crate::win::process::{end_now, Process};
use crate::win::tunnel::Log;

pub const USAGE: u32 = 2;
pub const NO_APP: u32 = 3;
pub const NO_PIPE: u32 = 4;
pub const NOT_ADMINISTRATOR: u32 = 5;
pub const NO_LIFE: u32 = 6;
pub const HUNG: u32 = 7;

pub const LIFE: Duration = Duration::from_secs(30);
const STEP: u32 = 60;
const GAP_MS: u64 = 5_000;
const ANSWER: Duration = Duration::from_secs(5);

enum Happened {
    Line(String),
    Over,
}

static CONNECTED: Mutex<Option<Pipe>> = Mutex::new(None);

pub fn tell_panics() {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("{info}");
        if let Some(pipe) = CONNECTED.try_lock().ok().and_then(|pipe| pipe.clone()) {
            let _ = pipe.write(Event::Log(format!("the helper has a fault and ends: {info}")).line().as_bytes(), Duration::from_secs(1));
        }
    }));
}

pub fn run<B: Builder>(app: u32, name: &str, life: Duration, make: impl FnOnce(Log) -> B) -> u32 {
    if !is_name(name) {
        return USAGE;
    }
    let Ok(process) = Process::open(app) else { return NO_APP };
    let Ok(pipe) = Pipe::open(name) else { return NO_PIPE };
    if pipe.server() != Some(app) || process.has_ended() {
        return NO_PIPE;
    }

    let (tell, happened) = channel();
    let over = tell.clone();
    std::thread::spawn(move || {
        process.wait();
        let _ = over.send(Happened::Over);
    });
    let mut lines = pipe.lines();
    std::thread::spawn(move || {
        while let Some(line) = lines.next_line() {
            if tell.send(Happened::Line(line)).is_err() {
                return;
            }
        }
        let _ = tell.send(Happened::Over);
    });

    let turns = Arc::new(AtomicU64::new(0));
    let last_line = Arc::new(Mutex::new(String::new()));
    let (watched, last, warner) = (turns.clone(), last_line.clone(), pipe.clone());
    std::thread::spawn(move || {
        let (mut seen, mut same) = (0, 0);
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let now = watched.load(Ordering::SeqCst);
            same = if now == seen { same + 1 } else { 0 };
            seen = now;
            if same > STEP {
                let last = last.try_lock().map(|last| last.clone()).unwrap_or_default();
                let text = format!("a step does not end, the helper stops; the last line before was: {last}");
                let _ = warner.write(Event::Log(text).line().as_bytes(), Duration::from_secs(1));
                end_now(HUNG);
            }
        }
    });
    if let Ok(mut connected) = CONNECTED.lock() {
        *connected = Some(pipe.clone());
    }

    let deaf = Cell::new(false);
    let heard = Rc::new(Cell::new(false));
    let again = heard.clone();
    let write: Rc<dyn Fn(Event)> = Rc::new(move |event| {
        if deaf.get() && !again.get() {
            return;
        }
        let mut line = event.line();
        let mut limit = ANSWER;
        if deaf.get() {
            line.insert(0, '\n');
            limit = Duration::ZERO;
        }
        deaf.set(pipe.write(line.as_bytes(), limit).is_err());
        if deaf.get() {
            again.set(false);
        }
    });
    let logger = write.clone();
    let mut say = |event: Event| write(event);
    let log: Log = Rc::new(move |text: String| {
        if let Ok(mut last) = last_line.lock() {
            last.clone_from(&text);
        }
        logger(Event::Log(text));
    });
    let mut control = Control::new(make(log));
    say(Event::Ready);

    let mut alive = awake_ms();
    let mut code = 0;
    while control.running() {
        turns.fetch_add(1, Ordering::SeqCst);
        let before = awake_ms();
        let what = happened.recv_timeout(Duration::from_millis(500));
        let gap = awake_ms() - before;
        if gap > GAP_MS {
            say(Event::Log(format!("the PC was asleep for {} s", gap / 1000)));
            alive = awake_ms();
        }
        match what {
            Ok(Happened::Line(line)) => {
                heard.set(true);
                if !line.is_empty() {
                    control.obey(&line, &mut say);
                }
                alive = awake_ms();
            }
            Ok(Happened::Over) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if awake_ms() - alive > life.as_millis() as u64 {
            say(Event::Log("no sign of life from the app".into()));
            code = NO_LIFE;
            break;
        }
        control.look_after(&mut say);
    }
    turns.fetch_add(1, Ordering::SeqCst);
    drop(control);
    if let Ok(mut connected) = CONNECTED.lock() {
        *connected = None;
    }
    code
}
