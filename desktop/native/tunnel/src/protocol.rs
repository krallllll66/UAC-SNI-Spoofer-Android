use std::collections::HashSet;
use std::net::Ipv4Addr;

use serde_json::{json, Map, Value};

use crate::nets::Net;

pub const ADAPTER_NAME: &str = "UAC Tunnel";
pub const MAX_LINE: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Udp {
    Off,
    Associate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub ip6: bool,
    pub udp: Udp,
    pub quic: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    All,
    Except,
    Only,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::All => "all",
            Mode::Except => "except",
            Mode::Only => "only",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Split {
    pub mode: Mode,
    pub apps: Vec<String>,
}

impl Split {
    pub fn is_same(&self, other: &Split) -> bool {
        let apps = |split: &Split| split.apps.iter().map(|path| path.to_lowercase()).collect::<HashSet<_>>();
        self.mode == other.mode && (self.mode == Mode::All || apps(self) == apps(other))
    }
}

pub const MAX_APPS: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub socks: u16,
    pub own: Vec<String>,
    pub mtu: u16,
    pub ip4: Option<(Ipv4Addr, u8)>,
    pub dns4: Option<Ipv4Addr>,
    pub fake4: Option<Net>,
    pub routes: Option<Vec<Net>>,
    pub policy: Policy,
    pub split: Split,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub socks: Option<u16>,
    pub ip6: Option<bool>,
    pub udp: Option<Udp>,
    pub quic: Option<bool>,
    pub split: Option<Split>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Start(Start),
    Hold(Option<Split>),
    Flow(Change),
    Stats,
    Alive,
    Stop,
    Quit,
    Unknown(String),
}

pub fn parse(line: &str) -> Result<Command, String> {
    let value: Value = serde_json::from_str(line).map_err(|error| format!("not JSON: {error}"))?;
    let fields = value.as_object().ok_or("not an object")?;
    let what = fields.get("do").and_then(Value::as_str).ok_or("no \"do\"")?;
    Ok(match what {
        "start" => Command::Start(start(fields)?),
        "hold" => Command::Hold(split(fields)?),
        "flow" => Command::Flow(change(fields)?),
        "stats" => Command::Stats,
        "alive" => Command::Alive,
        "stop" => Command::Stop,
        "quit" => Command::Quit,
        other => Command::Unknown(other.chars().take(40).collect()),
    })
}

fn start(fields: &Map<String, Value>) -> Result<Start, String> {
    let change = change(fields)?;
    let mtu = number(fields, "mtu", 1280, 9000)?.unwrap_or(1280);
    let ip4 = match text(fields, "ip4")? {
        None => None,
        Some(value) => {
            let (address, len) = value.split_once('/').ok_or("ip4 needs a length")?;
            let address: Ipv4Addr = address.parse().map_err(|_| "ip4 is not an address")?;
            let len: u8 = len.parse().map_err(|_| "ip4 has no length")?;
            if !(8..=30).contains(&len) || address.is_loopback() || address.is_multicast() || address.is_unspecified() || address.is_broadcast() {
                return Err("ip4 cannot be used".into());
            }
            Some((address, len))
        }
    };
    let dns4 = match text(fields, "dns4")? {
        None => None,
        Some(value) => Some(value.parse().map_err(|_| "dns4 is not an address")?),
    };
    let fake4 = match text(fields, "fake4")? {
        None => None,
        Some(value) => {
            let net: Net = value.parse()?;
            if !net.is_v4() || !(8..=16).contains(&net.len) {
                return Err("fake4 has to be an IPv4 network from /8 to /16".into());
            }
            Some(net)
        }
    };
    let routes = match list(fields, "routes")? {
        None => None,
        Some(list) => Some(list.iter().map(|route| route.parse()).collect::<Result<Vec<Net>, _>>()?),
    };
    Ok(Start {
        socks: change.socks.ok_or("no socks port")?,
        own: list(fields, "own")?.unwrap_or_default(),
        mtu,
        ip4,
        dns4,
        fake4,
        routes,
        policy: Policy {
            ip6: change.ip6.unwrap_or(false),
            udp: change.udp.unwrap_or(Udp::Off),
            quic: change.quic.unwrap_or(false),
        },
        split: change.split.unwrap_or_default(),
    })
}

fn change(fields: &Map<String, Value>) -> Result<Change, String> {
    let carry = |name: &str| match text(fields, name)? {
        None => Ok(None),
        Some("carry") => Ok(Some(true)),
        Some("refuse") => Ok(Some(false)),
        Some(_) => Err(format!("{name} is refuse or carry")),
    };
    Ok(Change {
        socks: number(fields, "socks", 1, 65535)?,
        ip6: carry("ip6")?,
        udp: match text(fields, "udp")? {
            None => None,
            Some("off" | "tcp") => Some(Udp::Off),
            Some("udp") => Some(Udp::Associate),
            Some(_) => return Err("udp is off or udp".into()),
        },
        quic: carry("quic")?,
        split: split(fields)?,
    })
}

fn split(fields: &Map<String, Value>) -> Result<Option<Split>, String> {
    let Some(value) = fields.get("split") else { return Ok(None) };
    let fields = value.as_object().ok_or("split is not an object")?;
    let mode = match text(fields, "mode")? {
        Some("all") => Mode::All,
        Some("except") => Mode::Except,
        Some("only") => Mode::Only,
        _ => return Err("the mode of split is all, except or only".into()),
    };
    let apps = list(fields, "apps")?.unwrap_or_default();
    if apps.len() > MAX_APPS {
        return Err(format!("split has more than {MAX_APPS} apps"));
    }
    Ok(Some(Split { mode, apps }))
}

fn text<'a>(fields: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, String> {
    match fields.get(name) {
        None => Ok(None),
        Some(value) => value.as_str().map(Some).ok_or_else(|| format!("{name} is not a text")),
    }
}

fn number(fields: &Map<String, Value>, name: &str, low: u64, high: u64) -> Result<Option<u16>, String> {
    match fields.get(name) {
        None => Ok(None),
        Some(value) => match value.as_u64() {
            Some(number) if (low..=high).contains(&number) => Ok(Some(number as u16)),
            _ => Err(format!("{name} has to be {low} to {high}")),
        },
    }
}

fn list(fields: &Map<String, Value>, name: &str) -> Result<Option<Vec<String>>, String> {
    let wrong = || format!("{name} is not a list of texts");
    match fields.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_array()
            .ok_or_else(wrong)?
            .iter()
            .map(|item| item.as_str().map(str::to_owned).ok_or_else(wrong))
            .collect::<Result<_, _>>()
            .map(Some),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub step: &'static str,
    pub code: u32,
    pub text: String,
}

impl Failure {
    pub fn new(step: &'static str, code: u32, text: impl Into<String>) -> Failure {
        Failure { step, code, text: text.into() }
    }

    pub fn windows(step: &'static str, code: u32, what: &str) -> Failure {
        Failure::new(step, code, format!("{what}: {}", std::io::Error::from_raw_os_error(code as i32)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Ready,
    Up { index: u32, luid: u64, ip4: String, dns4: String, fake4: String, ip6: bool, split: Mode },
    Held,
    Stats { n: [u64; 4], open: usize },
    Down,
    Failed(Failure),
    Log(String),
}

impl Event {
    pub fn line(&self) -> String {
        let value = match self {
            Event::Ready => json!({"is": "ready", "version": 1, "split": true}),
            Event::Up { index, luid, ip4, dns4, fake4, ip6, split } => json!({
                "is": "up", "index": index, "luid": luid.to_string(), "name": ADAPTER_NAME,
                "ip4": ip4, "dns4": dns4, "fake4": fake4, "ip6": ip6, "split": split.name(),
            }),
            Event::Held => json!({"is": "held"}),
            Event::Stats { n, open } => json!({"is": "stats", "n": n, "open": open}),
            Event::Down => json!({"is": "down"}),
            Event::Failed(failure) => json!({"is": "failed", "step": failure.step, "code": failure.code, "text": failure.text}),
            Event::Log(text) => json!({"is": "log", "text": text}),
        };
        format!("{value}\n")
    }
}
