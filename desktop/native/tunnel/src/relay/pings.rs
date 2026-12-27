use super::*;
use crate::nets;
use crate::probe::{Kind, Probe, Useless};

const OPENING: Duration = Duration::from_secs(12);
const ANSWER: Duration = Duration::from_secs(10);
const STUCK: Duration = Duration::from_secs(4);
const SPARE_TIME: Duration = Duration::from_millis(300);
const PATIENT: Duration = Duration::from_secs(2);
const QUIET: Duration = Duration::from_secs(5);
const LONG_QUIET: Duration = Duration::from_secs(60);
const HURRY: Duration = Duration::from_millis(900);
const FRESH: Duration = Duration::from_secs(5);
const TOGETHER: Duration = Duration::from_millis(250);
const CROWD: usize = 128;
const TOO_GOOD: u32 = 4;
const TUNNEL: [(&str, Kind); 3] = [("www.google.com", Kind::Http), ("www.google.com", Kind::Tls), ("cp.cloudflare.com", Kind::Http)];
const TUNNEL_IP: (IpAddr, Kind) = (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), Kind::Tls);
const TUNNEL_PAGE: &str = "/generate_204";
const TIRED: Duration = Duration::from_secs(3);
const PER_SECOND: u32 = 10;

pub(super) struct Waiting {
    from: IpAddr,
    to: IpAddr,
    data: Vec<u8>,
    since: Instant,
}

enum State {
    Talk,
    Hello,
    Ready,
    Asked(Vec<Waiting>),
    Rest,
    Over,
}

pub(super) struct Lane {
    target: usize,
    route: usize,
    kind: Kind,
    pub(super) talk: Talk,
    probe: Probe,
    state: State,
    outgoing: Vec<u8>,
    since: Instant,
    pub(super) timer: Option<Instant>,
}

pub(super) struct Target {
    host: Host,
    public: bool,
    lanes: Vec<usize>,
    routes: Vec<(Host, Kind)>,
    route: Option<usize>,
    failed: Vec<bool>,
    failures: u32,
    quiet: Option<Instant>,
    spare: usize,
    last: Instant,
    second: (Instant, u32),
    timer: Option<Instant>,
}

enum Step {
    Wait,
    Ready(Duration),
    Reply(Vec<Waiting>, Duration),
}

impl Lane {
    fn is_free(&self) -> bool {
        matches!(self.state, State::Talk | State::Hello | State::Ready)
    }

    fn deadline(&self) -> Option<Instant> {
        match self.state {
            State::Talk | State::Hello => Some(self.since + OPENING),
            State::Ready => None,
            _ => Some(self.since + ANSWER),
        }
    }

    fn step(&mut self, now: Instant) -> Result<Step, Useless> {
        if matches!(self.state, State::Over) || self.deadline().is_some_and(|due| now >= due) {
            return Err(Useless);
        }
        if matches!(self.state, State::Talk) {
            if !self.talk.step(now).map_err(|_| Useless)? {
                return Ok(Step::Wait);
            }
            self.state = State::Hello;
            self.outgoing = self.probe.first().to_vec();
            self.talk.readable = true;
        }
        while !self.outgoing.is_empty() {
            match self.talk.stream.write(&self.outgoing) {
                Ok(n) if n > 0 => drop(self.outgoing.drain(..n)),
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                _ => return Err(Useless),
            }
        }
        let mut buffer = [0; 4096];
        while self.talk.readable {
            match self.talk.stream.read(&mut buffer) {
                Ok(n) if n > 0 => {
                    if let Some(step) = self.hear(&buffer[..n], now)? {
                        return Ok(step);
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => self.talk.readable = false,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                _ => return Err(Useless),
            }
        }
        Ok(Step::Wait)
    }

    fn hear(&mut self, data: &[u8], now: Instant) -> Result<Option<Step>, Useless> {
        match self.state {
            State::Hello if self.probe.opened(data)? => {
                let took = now - self.since;
                (self.state, self.since) = (State::Ready, now);
                return Ok(Some(Step::Ready(took)));
            }
            State::Ready => self.probe.idle(data)?,
            State::Asked(_) if self.probe.answered(data)? => {
                let next = match self.kind {
                    Kind::Tls => State::Over,
                    Kind::Http | Kind::Dns => self.after(&[]),
                };
                let took = self.since.elapsed();
                self.since = now;
                if let State::Asked(waiting) = std::mem::replace(&mut self.state, next) {
                    return Ok(Some(Step::Reply(waiting, took)));
                }
            }
            State::Rest => {
                self.state = self.after(data);
                self.since = now;
            }
            _ => {}
        }
        Ok(None)
    }

    fn after(&mut self, data: &[u8]) -> State {
        match self.probe.finished(data) {
            Ok(true) => State::Ready,
            Ok(false) => State::Rest,
            Err(Useless) => State::Over,
        }
    }
}

impl Turn {
    pub(super) fn ping(&mut self, packet: &Packet, now: Instant) {
        if self.held || packet.dst.is_ipv6() && !self.setup.policy.ip6 {
            return;
        }
        let whole;
        let message = if packet.fragment {
            let Some(message) = self.pieces.add(packet, now) else { return };
            whole = message;
            &whole[..]
        } else {
            packet.payload
        };
        let Some(data) = packet::echo_request(packet, message) else { return };
        let Some(host) = self.host(packet.dst) else { return };
        self.minute.pings += 1;
        let Some(place) = self.target(host, now) else { return };
        let target = self.targets.get(place).expect("just found");
        target.last = now;
        if now - target.second.0 >= Duration::from_secs(1) {
            target.second = (now, 0);
        }
        target.second.1 += 1;
        if target.second.1 > PER_SECOND {
            return;
        }
        let public = target.public;
        let waiting = Waiting { from: packet.dst, to: packet.src, data: data.to_vec(), since: Instant::now() };
        if let Some(waiting) = self.ask(place, waiting, now).filter(|_| public) {
            self.ask_tunnel(waiting, now);
        }
        self.prepare(place, now);
    }

    fn ask(&mut self, place: usize, waiting: Waiting, now: Instant) -> Option<Waiting> {
        let most = self.setup.limits.lanes_of_target;
        let lanes = self.targets.get(place)?.lanes.clone();
        let ready = lanes.iter().copied().find(|&lane| self.lanes.get(lane).is_some_and(|lane| matches!(lane.state, State::Ready)));
        if let Some(place) = ready {
            let lane = self.lanes.get(place).expect("just found");
            lane.since = waiting.since;
            lane.state = State::Asked(vec![waiting]);
            lane.outgoing = lane.probe.question();
            self.pump_lane(place, now);
            return None;
        }
        let target = self.targets.get(place).expect("just found");
        let known = target.route.is_some();
        if known && target.spare < most {
            target.spare += 1;
        }
        if lanes.len() >= most {
            let oldest = lanes.into_iter().filter_map(|place| self.lanes.get(place).map(|lane| (lane.since, place))).min();
            if let Some((_, place)) = oldest.filter(|(since, _)| now - *since >= STUCK) {
                if known {
                    self.lose_lane(place, now);
                } else {
                    self.close_lane(place);
                }
            }
        }
        Some(waiting)
    }

    fn ask_tunnel(&mut self, waiting: Waiting, now: Instant) {
        let place = match self.tunnel {
            Some(place) => place,
            None => {
                let mut routes: Vec<(Host, Kind)> = TUNNEL.iter().map(|&(name, kind)| (Host::Name(name.into()), kind)).collect();
                routes.push((Host::Ip(TUNNEL_IP.0), TUNNEL_IP.1));
                let place = self.add_target(routes[0].0.clone(), routes, now);
                self.tunnel = Some(place);
                place
            }
        };
        let Some(target) = self.targets.get(place) else { return };
        target.last = now;
        let lanes = target.lanes.iter().filter_map(|&lane| self.lanes.items[lane].as_ref().map(|item| (item, lane)));
        let newest = lanes.filter(|(lane, _)| matches!(&lane.state, State::Asked(crowd) if crowd.len() < CROWD)).map(|(lane, place)| (lane.since, place)).max();
        let mut waiting = Some(waiting);
        let lanes = target.lanes.clone();
        let is_ready = lanes.into_iter().any(|lane| self.lanes.get(lane).is_some_and(|lane| matches!(lane.state, State::Ready)));
        if newest.is_none_or(|(since, _)| now - since >= if is_ready { TOGETHER } else { HURRY }) {
            let target = self.targets.get(place).expect("just found");
            if now - target.second.0 >= Duration::from_secs(1) {
                target.second = (now, 0);
            }
            if target.second.1 < PER_SECOND {
                target.second.1 += u32::from(is_ready);
                waiting = waiting.and_then(|waiting| self.ask(place, waiting, now));
            }
        }
        if let (Some(waiting), Some((_, lane))) = (waiting, newest) {
            if let Some(Lane { state: State::Asked(crowd), .. }) = self.lanes.get(lane) {
                crowd.push(waiting);
            }
        }
        self.prepare(place, now);
    }

    fn target(&mut self, host: Host, now: Instant) -> Option<usize> {
        let known = |(place, target): (usize, &Option<Target>)| Some(place) != self.tunnel && target.as_ref().is_some_and(|target| target.host == host);
        if let Some(place) = self.targets.items.iter().enumerate().position(known) {
            return Some(place);
        }
        if self.targets.len() - usize::from(self.tunnel.is_some()) >= self.setup.limits.targets {
            return None;
        }
        let mut routes = vec![(host.clone(), Kind::Tls), (host.clone(), Kind::Http)];
        if is_public(&host) {
            routes.push((host.clone(), Kind::Dns));
        }
        Some(self.add_target(host, routes, now))
    }

    fn add_target(&mut self, host: Host, routes: Vec<(Host, Kind)>, now: Instant) -> usize {
        let due = now + self.setup.limits.ping_idle;
        let place = self.targets.next();
        self.targets.items[place] = Some(Target {
            public: is_public(&host),
            host,
            lanes: Vec::new(),
            route: None,
            failed: vec![false; routes.len()],
            routes,
            failures: 0,
            quiet: None,
            spare: 1,
            last: now,
            second: (now, 0),
            timer: Some(due),
        });
        self.timers.insert((due, token(place, TARGET)));
        place
    }

    fn prepare(&mut self, place: usize, now: Instant) {
        while let Some(route) = self.next_route(place, now) {
            if self.open_lane(place, route, now).is_none() {
                return;
            }
        }
    }

    fn next_route(&self, place: usize, now: Instant) -> Option<usize> {
        let limits = &self.setup.limits;
        let target = self.targets.items.get(place)?.as_ref()?;
        let is_tunnel = self.tunnel == Some(place);
        let quiet = if is_tunnel {
            HURRY
        } else if target.public && self.tunnel_took.is_some_and(|(last, _)| now - last < FRESH) {
            LONG_QUIET
        } else {
            QUIET
        };
        if target.quiet.is_some_and(|since| now - since < quiet) || now - target.last >= limits.ping_idle || target.lanes.len() >= limits.lanes_of_target {
            return None;
        }
        let there = |route: usize| target.lanes.iter().filter_map(|&lane| self.lanes.items[lane].as_ref()).filter(move |lane| lane.route == route);
        if let Some(route) = target.route {
            let count = match target.routes[route].1 {
                Kind::Tls => there(route).filter(|lane| lane.is_free()).count(),
                Kind::Http | Kind::Dns => there(route).count(),
            };
            return (count < target.spare).then_some(route);
        }
        let mut open = (0..target.routes.len()).filter(|&route| !target.failed[route]);
        if is_tunnel {
            let newest = target.lanes.iter().filter_map(|&lane| self.lanes.items[lane].as_ref()).map(|lane| lane.since).max();
            return if newest.is_some_and(|since| now - since < HURRY) { None } else { open.min_by_key(|&route| there(route).count()) };
        }
        let next = open.find(|&route| there(route).all(|lane| now - lane.since < PATIENT))?;
        (there(next).count() == 0).then_some(next)
    }

    fn open_lane(&mut self, target: usize, route: usize, now: Instant) -> Option<()> {
        let limits = &self.setup.limits;
        let is_tunnel = self.tunnel == Some(target);
        let of_tunnel = self.tunnel.and_then(|place| self.targets.items[place].as_ref()).map_or(0, |tunnel| tunnel.lanes.len());
        let used = if is_tunnel { self.lanes.len() } else { self.lanes.len() - of_tunnel + limits.lanes_of_target };
        if used >= limits.lanes {
            return None;
        }
        let (host, kind) = self.targets.get(target)?.routes[route].clone();
        let mut talk = Talk::new(self.setup.door, 1, &host, kind.port(), now).ok()?;
        let probe = match &host {
            Host::Name(name) if is_tunnel => Probe::with_page(kind, name, true, TUNNEL_PAGE),
            Host::Name(name) => Probe::new(kind, name, true),
            Host::Ip(IpAddr::V4(ip)) => Probe::new(kind, &ip.to_string(), false),
            Host::Ip(IpAddr::V6(ip)) => Probe::new(kind, &format!("[{ip}]"), false),
        };
        let place = self.lanes.next();
        if self.poll.registry().register(&mut talk.stream, token(place, LANE), Interest::READABLE | Interest::WRITABLE).is_err() {
            self.lanes.free.push(place);
            return None;
        }
        self.lanes.items[place] = Some(Lane { target, route, kind, talk, probe, state: State::Talk, outgoing: Vec::new(), since: now, timer: None });
        self.targets.get(target)?.lanes.push(place);
        self.set_lane_timer(place);
        Some(())
    }

    fn set_lane_timer(&mut self, place: usize) {
        let Some(lane) = self.lanes.get(place) else { return };
        let due = lane.deadline();
        let old = std::mem::replace(&mut lane.timer, due);
        if old != due {
            if let Some(old) = old {
                self.timers.remove(&(old, token(place, LANE)));
            }
            if let Some(due) = due {
                self.timers.insert((due, token(place, LANE)));
            }
        }
    }

    pub(super) fn pump_lane(&mut self, place: usize, now: Instant) {
        loop {
            let Some(lane) = self.lanes.get(place) else { return };
            let (place_of_target, kind, route) = (lane.target, lane.kind, lane.route);
            let step = lane.step(now);
            if let Ok(Step::Ready(took) | Step::Reply(_, took)) = &step {
                if kind == Kind::Dns && !self.is_believable(*took) {
                    return self.fail_route(place_of_target, route, now);
                }
            }
            match step {
                Ok(Step::Wait) => return self.set_lane_timer(place),
                Ok(Step::Ready(took)) => {
                    let most = self.setup.limits.lanes_of_target;
                    let Some(target) = self.targets.get(place_of_target) else { return };
                    target.route = Some(route);
                    target.failed.fill(false);
                    if kind == Kind::Tls {
                        target.spare = target.spare.max(1 + (took + SPARE_TIME).as_secs() as usize).min(most);
                    }
                    for lane in target.lanes.clone() {
                        if self.lanes.get(lane).is_some_and(|lane| lane.route != route) {
                            self.close_lane(lane);
                        }
                    }
                    self.prepare(place_of_target, now);
                }
                Ok(Step::Reply(crowd, took)) => {
                    if self.tunnel == Some(place_of_target) {
                        self.tunnel_took = Some((now, took));
                    }
                    for waiting in crowd {
                        let due = waiting.since + took;
                        self.timers.insert((due, token(0, LATER)));
                        self.later.push((due, waiting));
                    }
                    self.send_later(Instant::now());
                    if let Some(target) = self.targets.get(place_of_target) {
                        target.failures = 0;
                    }
                }
                Err(Useless) => {
                    self.lose_lane(place, now);
                    return self.prepare(place_of_target, now);
                }
            }
        }
    }

    pub(super) fn send_later(&mut self, now: Instant) {
        let (ready, later) = std::mem::take(&mut self.later).into_iter().partition(|(due, _)| *due <= now);
        self.later = later;
        for (due, Waiting { from, to, data, .. }) in ready {
            self.timers.remove(&(due, token(0, LATER)));
            self.minute.answered += 1;
            for reply in packet::echo_reply(from, to, &data, self.setup.mtu) {
                self.wire.packet(&reply);
            }
        }
    }

    fn is_believable(&self, took: Duration) -> bool {
        self.tunnel_took.is_some_and(|(_, tunnel)| took * TOO_GOOD >= tunnel)
    }

    fn lose_lane(&mut self, place: usize, now: Instant) {
        let Some(lane) = self.close_lane(place) else { return };
        let fault = match lane.state {
            State::Ready => now - lane.since < TIRED,
            State::Rest | State::Over => false,
            _ => true,
        };
        let Some(target) = self.targets.get(lane.target).filter(|_| fault) else { return };
        target.failures += 1;
        if target.route.is_none() || target.failures >= 3 {
            self.fail_route(lane.target, lane.route, now);
        }
    }

    fn fail_route(&mut self, place: usize, route: usize, now: Instant) {
        let Some(target) = self.targets.get(place) else { return };
        target.route = None;
        target.failures = 0;
        target.failed[route] = true;
        if target.failed.iter().all(|failed| *failed) {
            target.failed.fill(false);
            target.quiet = Some(now);
        }
        for other in target.lanes.clone() {
            if self.lanes.get(other).is_some_and(|other| other.route == route) {
                self.close_lane(other);
            }
        }
    }

    fn close_lane(&mut self, place: usize) -> Option<Lane> {
        let mut lane = self.lanes.take(place)?;
        if let Some(due) = lane.timer {
            self.timers.remove(&(due, token(place, LANE)));
        }
        let _ = self.poll.registry().deregister(&mut lane.talk.stream);
        if let Some(target) = self.targets.get(lane.target) {
            target.lanes.retain(|&other| other != place);
        }
        Some(lane)
    }

    pub(super) fn look_at_target(&mut self, place: usize, now: Instant) {
        let idle = self.setup.limits.ping_idle;
        let Some(target) = self.targets.get(place) else { return };
        let due = target.last + idle;
        target.timer = None;
        if now >= due {
            return self.close_target(place);
        }
        target.timer = Some(due);
        self.timers.insert((due, token(place, TARGET)));
    }

    fn close_target(&mut self, place: usize) {
        let Some(target) = self.targets.take(place) else { return };
        if self.tunnel == Some(place) {
            self.tunnel = None;
        }
        if let Some(due) = target.timer {
            self.timers.remove(&(due, token(place, TARGET)));
        }
        for lane in target.lanes {
            self.close_lane(lane);
        }
    }

    pub(super) fn end_pings(&mut self) {
        for place in self.targets.places() {
            self.close_target(place);
        }
        for (due, _) in std::mem::take(&mut self.later) {
            self.timers.remove(&(due, token(0, LATER)));
        }
        self.tunnel_took = None;
        self.pieces = Pieces::default();
    }
}

fn is_public(host: &Host) -> bool {
    match host {
        Host::Name(_) => true,
        Host::Ip(ip) => !nets::is_outside(*ip),
    }
}
