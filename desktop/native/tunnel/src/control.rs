use crate::protocol::{parse, Change, Command, Event, Failure, Mode, Policy, Split, Start};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub index: u32,
    pub luid: u64,
    pub ip4: String,
    pub dns4: String,
    pub fake4: String,
    pub ip6: bool,
}

pub trait Tunnel {
    fn built(&self) -> Built;
    fn hold(&mut self);
    fn flow(&mut self, socks: u16, policy: Policy);
    fn set_own(&mut self, own: &[String]) -> Result<(), Failure>;
    fn set_split(&mut self, split: &Split) -> Result<(), Failure>;
    fn stats(&self) -> ([u64; 4], usize);
    fn health(&mut self) -> Result<Vec<String>, Failure>;
}

pub trait Builder {
    type Tunnel: Tunnel;
    fn build(&mut self, start: &Start) -> Result<Self::Tunnel, Failure>;
}

pub struct Control<B: Builder> {
    builder: B,
    tunnel: Option<(B::Tunnel, Start)>,
    held: bool,
    running: bool,
}

type Say<'a> = &'a mut dyn FnMut(Event);
impl<B: Builder> Control<B> {
    pub fn new(builder: B) -> Self {
        Control { builder, tunnel: None, held: false, running: true }
    }

    pub fn running(&self) -> bool {
        self.running
    }

    pub fn obey(&mut self, line: &str, say: Say) {
        let command = match parse(line) {
            Ok(command) => command,
            Err(text) => return say(Event::Failed(Failure::new("command", 0, text))),
        };
        match command {
            Command::Start(start) => self.start(start, say),
            Command::Hold(split) => self.hold(split, say),
            Command::Flow(change) => self.flow(change, say),
            Command::Stats => {
                let (n, open) = self.tunnel.as_ref().map_or(([0; 4], 0), |(tunnel, _)| tunnel.stats());
                say(Event::Stats { n, open });
            }
            Command::Alive => {}
            Command::Stop => {
                self.tunnel = None;
                say(Event::Down);
            }
            Command::Quit => {
                self.tunnel = None;
                self.running = false;
                say(Event::Down);
            }
            Command::Unknown(what) => say(Event::Log(format!("unknown command {what:?}"))),
        }
    }

    fn hold(&mut self, split: Option<Split>, say: Say) {
        let Some((tunnel, start)) = &mut self.tunnel else { return say(not_started()) };
        tunnel.hold();
        self.held = true;
        if let Some(split) = split.filter(|split| !split.is_same(&start.split)) {
            if let Err(failure) = tunnel.set_split(&split) {
                return self.fail(failure, say);
            }
            start.split = split;
        }
        say(Event::Held);
    }

    fn flow(&mut self, mut change: Change, say: Say) {
        let Some((tunnel, start)) = &mut self.tunnel else { return say(not_started()) };
        let before = (start.socks, start.policy);
        let split = change.split.take().filter(|split| !split.is_same(&start.split));
        apply(change, start);
        let quiet = split.is_some() && !self.held && before == (start.socks, start.policy);
        if let Some(split) = split {
            if !quiet && !self.held {
                tunnel.hold();
            }
            if let Err(failure) = tunnel.set_split(&split) {
                return self.fail(failure, say);
            }
            start.split = split;
        }
        if !quiet {
            tunnel.flow(start.socks, start.policy);
        }
        self.held = false;
        say(up(tunnel, start.split.mode));
    }

    fn start(&mut self, start: Start, say: Say) {
        if let Some((tunnel, old)) = &mut self.tunnel {
            let same = (old.mtu, old.ip4, old.dns4, old.fake4, &old.routes) == (start.mtu, start.ip4, start.dns4, start.fake4, &start.routes);
            if same {
                let split = !old.split.is_same(&start.split);
                let quiet = split && !self.held && (old.socks, old.policy, &old.own) == (start.socks, start.policy, &start.own);
                if split && !quiet && !self.held {
                    tunnel.hold();
                }
                let own = if quiet { Ok(()) } else { tunnel.set_own(&start.own) };
                match own.and_then(|()| if split { tunnel.set_split(&start.split) } else { Ok(()) }) {
                    Ok(()) => {
                        if !quiet {
                            tunnel.flow(start.socks, start.policy);
                        }
                        self.held = false;
                        say(up(tunnel, start.split.mode));
                        *old = start;
                    }
                    Err(failure) => self.fail(failure, say),
                }
                return;
            }
            self.tunnel = None;
        }
        match self.builder.build(&start) {
            Ok(tunnel) => {
                self.held = false;
                say(up(&tunnel, start.split.mode));
                self.tunnel = Some((tunnel, start));
            }
            Err(failure) => say(Event::Failed(failure)),
        }
    }

    fn fail(&mut self, failure: Failure, say: Say) {
        self.tunnel = None;
        say(Event::Failed(failure));
    }

    pub fn look_after(&mut self, say: Say) {
        let Some((tunnel, _)) = &mut self.tunnel else { return };
        match tunnel.health() {
            Ok(lines) => lines.into_iter().for_each(|line| say(Event::Log(line))),
            Err(failure) => self.fail(failure, say),
        }
    }
}

fn apply(change: Change, start: &mut Start) {
    start.socks = change.socks.unwrap_or(start.socks);
    start.policy.ip6 = change.ip6.unwrap_or(start.policy.ip6);
    start.policy.udp = change.udp.unwrap_or(start.policy.udp);
    start.policy.quic = change.quic.unwrap_or(start.policy.quic);
}

fn not_started() -> Event {
    Event::Failed(Failure::new("state", 0, "there is no tunnel"))
}

fn up(tunnel: &impl Tunnel, split: Mode) -> Event {
    let Built { index, luid, ip4, dns4, fake4, ip6 } = tunnel.built();
    Event::Up { index, luid, ip4, dns4, fake4, ip6, split }
}