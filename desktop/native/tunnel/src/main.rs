use std::path::PathBuf;
use std::time::Duration;

use uac_tunnel::win::process::is_administrator;
use uac_tunnel::win::tunnel::Workshop;
use uac_tunnel::win::wintun::Wintun;
use uac_tunnel::{check, plan, run, selftest};

fn dll() -> PathBuf {
    std::env::current_exe().unwrap_or_default().with_file_name("wintun.dll")
}

fn main() {
    run::tell_panics();
    let arguments: Vec<String> = std::env::args_os().skip(1).map(|argument| argument.to_string_lossy().into_owned()).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let code = match words[..] {
        ["run", app, pipe] => match app.parse() {
            Err(_) => run::USAGE as i32,
            Ok(_) if !is_administrator() => run::NOT_ADMINISTRATOR as i32,
            Ok(app) => run::run(app, pipe, run::LIFE, |log| Workshop { dll: dll(), log }) as i32,
        },
        ["check", index, ref rest @ ..] => {
            let seconds = rest.first().map_or(Some(6), |seconds| seconds.parse().ok()).filter(|seconds| (1..=30).contains(seconds));
            match (index.parse(), seconds) {
                (Ok(index), Some(seconds)) => check::check(index, Duration::from_secs(seconds)),
                _ => run::USAGE as i32,
            }
        }
        ["plan"] => plan::plan(&dll()),
        ["remove-driver"] => match Wintun::load(&dll()).and_then(|wintun| wintun.delete_driver()) {
            Ok(()) => 0,
            Err(failure) => {
                println!("{} ({})", failure.text, failure.code);
                1
            }
        },
        ["selftest", ref rest @ ..] => selftest::ask(rest.first().copied(), rest.contains(&"quiet")),
        ["selftest-elevated", asker, pipe] if is_administrator() => asker.parse().map_or(run::USAGE as i32, |asker| selftest::work(asker, pipe)),
        ["selftest-app", door] if is_administrator() => door.parse().map_or(run::USAGE as i32, selftest::app),
        _ => {
            eprintln!("uac-tunnel {}: run | check | plan | remove-driver | selftest, see PROTOCOL.md", env!("CARGO_PKG_VERSION"));
            run::USAGE as i32
        }
    };
    std::process::exit(code);
}
