use super::*;
use crate::resolve::Reply;

const LOOK: Duration = Duration::from_millis(100);
const AGAIN: Duration = Duration::from_secs(1);
const QUESTIONS: usize = 512;
const WAITING: usize = 64;
const PEERS: usize = 256;
const ROUNDS: usize = 256;
const PREFERRED: Duration = Duration::from_secs(300);

pub(super) struct Opening {
    ends: (SocketAddr, SocketAddr),
    owner: Option<Owner>,
    first: Vec<u8>,
    name: Option<Arc<str>>,
    stream: Option<(TcpStream, Ipv4Addr)>,
    left: VecDeque<Ipv4Addr>,
    until: Instant,
    timer: Option<Instant>,
}

pub(super) struct Direct {
    from: SocketAddr,
    owner: Option<Owner>,
    socket: UdpSocket,
    adapter: Option<u32>,
    peers: Vec<(SocketAddrV4, SocketAddr)>,
    waiting: Vec<(Arc<str>, Vec<u8>)>,
    moved: Instant,
    checked: Instant,
    timer: Option<Instant>,
}

pub(super) struct Question {
    name: Arc<str>,
    query: Vec<u8>,
    wide: Vec<u8>,
    socket: UdpSocket,
    servers: Vec<SocketAddr>,
    public: bool,
    useless: Vec<SocketAddr>,
    cut: Vec<SocketAddr>,
    rounds: u32,
    since: Instant,
    timer: Option<Instant>,
}

enum Look {
    Known(Vec<Ipv4Addr>),
    Nothing,
    Asked,
}

impl Turn {
    pub(super) fn find(&mut self, proto: u8, from: SocketAddr, to: SocketAddr) -> Found {
        let is_pathless = |found: &Found| matches!(found, Found::Program(owner) if owner.paths.is_empty() && !owner.own);
        let mut found = self.owners.owner(proto, from, to);
        if is_pathless(&found) {
            found = self.owners.owner(proto, from, to);
        }
        for _ in 0..2 {
            if matches!(found, Found::Unreadable(_)) {
                found = self.owners.owner(proto, from, to);
            }
        }
        if let Found::Unreadable(code) = found {
            self.tell("owners", format!("Windows does not tell which program a connection belongs to (error {code}), so it goes through the tunnel"));
        }
        if is_pathless(&found) {
            self.pathless += 1;
            let (count, road) = (self.pathless, self.setup.bypass.road(&found));
            let way = if road == Road::Direct { "past" } else { "through" };
            self.tell("pathless", format!("{count} times so far Windows did not tell the path of a program; these go {way} the tunnel"));
        }
        found
    }

    pub(super) fn find_port(&mut self, from: SocketAddr, to: SocketAddr, now: Instant) -> Found {
        if let Some((_, owner)) = self.seen.get(&from).filter(|(since, _)| now - *since < LOOK) {
            return Found::Program(owner.clone());
        }
        let found = self.find(UDP, from, to);
        if let Found::Program(owner) = &found {
            if self.seen.len() >= 1024 {
                self.seen.clear();
            }
            self.seen.insert(from, (now, owner.clone()));
        }
        found
    }

    pub(super) fn check_port(&mut self, from: SocketAddr, to: SocketAddr, now: Instant) {
        let (way, direct) = (self.by_source.get(&from).copied(), self.direct_by_source.get(&from).copied());
        let known = match (way.and_then(|place| self.ways.get(place)), direct.and_then(|place| self.directs.get(place))) {
            (Some(way), _) => Some((&mut way.checked, &way.owner)),
            (_, Some(direct)) => Some((&mut direct.checked, &direct.owner)),
            _ => None,
        };
        let Some((checked, owner)) = known.filter(|(checked, _)| now.saturating_duration_since(**checked) >= LOOK) else { return };
        *checked = now;
        let before = owner.clone();
        if before.as_ref().is_some_and(|owner| self.owners.still(from, owner.id)) {
            return;
        }
        self.seen.remove(&from);
        let found = self.find(UDP, from, to);
        let stays = match (&found, self.setup.bypass.road(&found)) {
            (Found::Unreadable(_), _) => true,
            (Found::Program(owner), _) if owner.own => false,
            (_, Road::Tunnel) => way.is_some(),
            (_, Road::Direct) => direct.is_some(),
            (_, Road::Drop) => false,
        };
        if !stays {
            if let Some(place) = way {
                self.remove_way(place);
            }
            if let Some(place) = direct {
                self.remove_direct(place);
            }
        } else if let Found::Program(owner) = found {
            let owner = Some(owner);
            self.uncount(UDP, &before);
            self.count(UDP, &owner);
            if let Some(way) = way.and_then(|place| self.ways.get(place)) {
                way.owner = owner;
            } else if let Some(direct) = direct.and_then(|place| self.directs.get(place)) {
                direct.owner = owner;
            }
        }
    }

    pub(super) fn set_bypass(&mut self, bypass: Bypass, now: Instant) {
        self.setup.bypass = bypass;
        let owners = self.links.items.iter_mut().flatten().map(|link| &mut link.owner);
        let owners = owners.chain(self.ways.items.iter_mut().flatten().map(|way| &mut way.owner));
        for owner in owners.chain(self.directs.items.iter_mut().flatten().map(|direct| &mut direct.owner)).flatten() {
            owner.own = self.owners.is_own(owner);
        }
        self.seen.clear();
        for place in self.links.places() {
            let bypass = &self.setup.bypass;
            if self.links.get(place).is_some_and(|link| link.direct != bypass.is_direct(&link.owner)) {
                self.end(place, now);
            }
        }
        for place in self.ways.places() {
            let bypass = &self.setup.bypass;
            if self.ways.get(place).is_some_and(|way| bypass.is_direct(&way.owner)) {
                self.remove_way(place);
            }
        }
        for place in self.directs.places() {
            let bypass = &self.setup.bypass;
            if self.directs.get(place).is_some_and(|direct| !bypass.is_direct(&direct.owner)) {
                self.remove_direct(place);
            }
        }
        for place in self.openings.places() {
            let bypass = &self.setup.bypass;
            if self.openings.get(place).is_some_and(|opening| !bypass.is_direct(&opening.owner)) {
                let Some(opening) = self.take_opening(place) else { continue };
                if let Some(packet) = packet::parse(&opening.first) {
                    self.segment(&opening.first, &packet, opening.owner, now);
                }
            }
        }
        self.count_open();
    }

    pub(super) fn end_direct(&mut self, now: Instant) {
        for place in self.links.places() {
            self.end(place, now);
        }
        for place in self.openings.places() {
            self.take_opening(place);
        }
        for place in self.directs.places() {
            self.remove_direct(place);
        }
        for place in self.questions.places() {
            self.take_question(place);
        }
    }

    fn set_timer(timers: &mut BTreeSet<(Instant, Token)>, slot: &mut Option<Instant>, due: Option<Instant>, token: Token) {
        let old = std::mem::replace(slot, due);
        if old != due {
            old.map(|old| timers.remove(&(old, token)));
            due.map(|due| timers.insert((due, token)));
        }
    }

    fn direct_fails(&mut self, why: &str) {
        self.minute.direct_failed += 1;
        self.tell("direct", format!("past the tunnel: {why}"));
    }

    pub(super) fn open_direct(&mut self, data: &[u8], from: SocketAddr, to: SocketAddr, owner: Option<Owner>, now: Instant) {
        if to.is_ipv6() || self.is_full(TCP, &owner) {
            return self.wire.refuse(data);
        }
        self.minute.direct += 1;
        let (name, addresses) = match self.host(to.ip()) {
            Some(Host::Ip(IpAddr::V4(ip))) => (None, Some(vec![ip])),
            Some(Host::Name(name)) => match self.look_up(&name, now) {
                Look::Known(addresses) => (Some(name), Some(addresses)),
                Look::Asked => (Some(name), None),
                Look::Nothing => {
                    self.minute.direct_failed += 1;
                    return self.wire.refuse(data);
                }
            },
            _ => return self.wire.refuse(data),
        };
        self.count(TCP, &owner);
        let place = self.openings.next();
        self.openings.items[place] = Some(Opening { ends: (from, to), owner, first: data.to_vec(), name, stream: None, left: VecDeque::new(), until: now, timer: None });
        self.opening_by_ends.insert((from, to), place);
        if let Some(addresses) = addresses {
            self.connect_opening(place, addresses, now);
        }
    }

    fn connect_opening(&mut self, place: usize, addresses: Vec<Ipv4Addr>, now: Instant) {
        let until = now + self.setup.limits.direct;
        let Some(opening) = self.openings.get(place) else { return };
        opening.left = addresses.into();
        opening.until = until;
        self.next_address(place, now);
    }

    fn next_address(&mut self, place: usize, now: Instant) {
        loop {
            let Some(opening) = self.openings.get(place) else { return };
            let Some(ip) = opening.left.pop_front() else { return self.fail_opening(place) };
            let registry = self.poll.registry();
            let stream = self.outside.connect(SocketAddrV4::new(ip, opening.ends.1.port())).and_then(|stream| {
                stream.set_nonblocking(true)?;
                let mut stream = TcpStream::from_std(stream);
                registry.register(&mut stream, token(place, OPENING), Interest::READABLE | Interest::WRITABLE)?;
                Ok(stream)
            });
            match stream {
                Ok(stream) => {
                    opening.stream = Some((stream, ip));
                    let each = now + self.setup.limits.direct_each;
                    let due = if opening.left.is_empty() { opening.until } else { opening.until.min(each) };
                    Self::set_timer(&mut self.timers, &mut opening.timer, Some(due), token(place, OPENING));
                    return;
                }
                Err(error) => self.tell("direct", format!("past the tunnel: a connection could not be opened: {error}")),
            }
        }
    }

    pub(super) fn look_at_opening(&mut self, place: usize, now: Instant) {
        let Some(opening) = self.openings.get(place) else { return };
        let Some((stream, _)) = &opening.stream else { return };
        let failed = matches!(stream.take_error(), Err(_) | Ok(Some(_)));
        if !failed && stream.peer_addr().is_err() {
            return;
        }
        let Some((mut stream, ip)) = opening.stream.take() else { return };
        let _ = self.poll.registry().deregister(&mut stream);
        if failed {
            if let Some(name) = &opening.name {
                self.known.put_last(name, ip);
            }
            return self.next_address(place, now);
        }
        let _ = stream.set_nodelay(true);
        let Some(Opening { ends: (from, to), owner, first, .. }) = self.take_opening(place) else { return };
        match self.open(from, to, Talk::connected(stream, now), owner, true, now) {
            Ok(place) => self.feed(place, &first, now),
            Err(error) => {
                self.direct_fails(&format!("a connection could not be taken over: {error}"));
                self.wire.refuse(&first);
            }
        }
    }

    pub(super) fn give_up_opening(&mut self, place: usize, now: Instant) {
        let Some(opening) = self.openings.get(place) else { return };
        if opening.timer.is_none_or(|due| now < due) {
            return;
        }
        let more = now < opening.until;
        if let Some((mut stream, ip)) = opening.stream.take() {
            let _ = self.poll.registry().deregister(&mut stream);
            if let Some(name) = &opening.name {
                self.known.put_last(name, ip);
            }
        }
        if more { self.next_address(place, now) } else { self.fail_opening(place) }
    }

    pub(super) fn repeat_opening(&mut self, place: usize, data: &[u8], flags: u8) {
        if flags & RST != 0 {
            self.take_opening(place);
        } else if let Some(opening) = self.openings.get(place).filter(|_| flags & (SYN | ACK) == SYN) {
            opening.first = data.to_vec();
        }
    }

    fn fail_opening(&mut self, place: usize) {
        if let Some(opening) = self.take_opening(place) {
            self.minute.direct_failed += 1;
            self.wire.refuse(&opening.first);
        }
    }

    fn take_opening(&mut self, place: usize) -> Option<Opening> {
        let mut opening = self.openings.take(place)?;
        self.opening_by_ends.remove(&opening.ends);
        self.uncount(TCP, &opening.owner);
        Self::set_timer(&mut self.timers, &mut opening.timer, None, token(place, OPENING));
        if let Some((stream, _)) = &mut opening.stream {
            let _ = self.poll.registry().deregister(stream);
        }
        Some(opening)
    }

    pub(super) fn part(&mut self, packet: &Packet, now: Instant) {
        if packet.dst.is_ipv6() {
            return;
        }
        let Some(message) = self.parts.add(packet, now) else { return };
        let whole = Packet { src: packet.src, dst: packet.dst, proto: UDP, payload: &message, fragment: false, piece: None };
        let Some((from, to, payload)) = whole.udp() else { return };
        self.datagram(&packet::udp(from, to, payload), &whole, true, now);
    }

    pub(super) fn direct_datagram(&mut self, data: &[u8], (from, to, payload): (SocketAddr, SocketAddr, &[u8]), owner: Option<Owner>, now: Instant) {
        let Some(host) = self.host(to.ip()).filter(|_| to.is_ipv4()) else { return self.wire.refuse(data) };
        let place = match self.direct_by_source.get(&from) {
            Some(&place) => place,
            None => {
                if self.is_full(UDP, &owner) {
                    return self.wire.refuse(data);
                }
                self.minute.direct += 1;
                let place = self.directs.next();
                let registry = self.poll.registry();
                let socket = self.outside.datagrams().and_then(|socket| {
                    let mut socket = UdpSocket::from_std(socket);
                    registry.register(&mut socket, token(place, DIRECT), Interest::READABLE)?;
                    Ok(socket)
                });
                let socket = match socket {
                    Ok(socket) => socket,
                    Err(error) => {
                        self.directs.free.push(place);
                        self.direct_fails(&format!("no socket for datagrams: {error}"));
                        return self.wire.refuse(data);
                    }
                };
                self.count(UDP, &owner);
                let adapter = self.adapter();
                self.directs.items[place] = Some(Direct { from, owner, socket, adapter, peers: Vec::new(), waiting: Vec::new(), moved: now, checked: now, timer: None });
                self.direct_by_source.insert(from, place);
                place
            }
        };
        self.moved_direct(place, now);
        let direct = self.directs.get(place).expect("listed ways exist");
        let known = direct.peers.iter().rev().find(|(_, seen)| *seen == to).map(|(real, _)| *real);
        let real = match (known, host) {
            (Some(real), _) => real,
            (None, Host::Ip(IpAddr::V4(ip))) => self.outside.reach(SocketAddrV4::new(ip, to.port())),
            (None, Host::Name(name)) => match self.look_up(&name, now) {
                Look::Known(addresses) => self.outside.reach(SocketAddrV4::new(addresses[0], to.port())),
                Look::Nothing => return self.wire.refuse(data),
                Look::Asked => {
                    let direct = self.directs.get(place).expect("listed ways exist");
                    if direct.waiting.len() < WAITING {
                        direct.waiting.push((name, data.to_vec()));
                    }
                    return;
                }
            },
            _ => return self.wire.refuse(data),
        };
        self.send_direct(place, real, to, payload);
    }

    fn adapter(&mut self) -> Option<u32> {
        self.outside.network().map(|network| network.index)
    }

    fn send_direct(&mut self, place: usize, real: SocketAddrV4, to: SocketAddr, payload: &[u8]) {
        let Some(direct) = self.directs.get(place) else { return };
        if direct.peers.last() != Some(&(real, to)) {
            direct.peers.retain(|peer| *peer != (real, to));
            if direct.peers.len() >= PEERS {
                direct.peers.remove(0);
            }
            direct.peers.push((real, to));
        }
        let Err(error) = direct.socket.send_to(payload, real.into()) else { return };
        let adapter = direct.adapter;
        if error.kind() != ErrorKind::WouldBlock && self.adapter() != adapter {
            self.remove_direct(place);
        }
    }
    fn moved_direct(&mut self, place: usize, now: Instant) {
        let due = now + self.setup.limits.datagrams;
        if let Some(direct) = self.directs.get(place) {
            direct.moved = now;
            Self::set_timer(&mut self.timers, &mut direct.timer, Some(due), token(place, DIRECT));
        }
    }

    pub(super) fn look_at_direct(&mut self, place: usize, now: Instant) {
        let limit = self.setup.limits.datagrams;
        match self.directs.get(place) {
            Some(direct) if now >= direct.moved + limit => self.remove_direct(place),
            _ => self.hear_direct(place, now),
        }
    }

    pub(super) fn hear_direct(&mut self, place: usize, now: Instant) {
        let limit = self.setup.limits.datagrams;
        let Some(direct) = self.directs.get(place) else { return };
        let mut buffer = [0; 65_536];
        let (mut heard, mut more, mut errors) = (false, true, 0);
        for _ in 0..ROUNDS {
            match direct.socket.recv_from(&mut buffer) {
                Ok((size, SocketAddr::V4(real))) => {
                    heard = true;
                    let sender = direct.peers.iter().rev().find(|(known, _)| *known == real).map_or(real.into(), |(_, seen)| *seen);
                    for packet in packet::udp_in_pieces(sender, direct.from, &buffer[..size], self.setup.mtu) {
                        self.wire.packet(&packet);
                    }
                }
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    more = false;
                    break;
                }
                Err(_) => errors += 1,
            }
        }
        if errors == ROUNDS {
            return self.remove_direct(place);
        }
        if heard {
            direct.moved = now;
        }
        let due = if more { now + Duration::from_millis(1) } else { direct.moved + limit };
        Self::set_timer(&mut self.timers, &mut direct.timer, Some(due), token(place, DIRECT));
    }

    fn remove_direct(&mut self, place: usize) {
        let Some(mut direct) = self.directs.take(place) else { return };
        self.direct_by_source.remove(&direct.from);
        self.uncount(UDP, &direct.owner);
        Self::set_timer(&mut self.timers, &mut direct.timer, None, token(place, DIRECT));
        let _ = self.poll.registry().deregister(&mut direct.socket);
    }

    fn look_up(&mut self, name: &Arc<str>, now: Instant) -> Look {
        self.check_network(now);
        let Some(network) = self.outside.network() else {
            self.tell("direct names", "past the tunnel: there is no real network".into());
            return Look::Nothing;
        };
        if let Some(addresses) = self.known.get(name, now) {
            return if addresses.is_empty() { Look::Nothing } else { Look::Known(addresses.to_vec()) };
        }
        if self.questions.items.iter().flatten().any(|question| question.name == *name) {
            return Look::Asked;
        }
        let id = crate::random() as u16;
        let query = resolve::question(id, name);
        let Some(query) = query.filter(|_| self.questions.len() < QUESTIONS) else { return Look::Nothing };
        let place = self.questions.next();
        let registry = self.poll.registry();
        let socket = self.outside.datagrams().and_then(|socket| {
            let mut socket = UdpSocket::from_std(socket);
            registry.register(&mut socket, token(place, QUESTION), Interest::READABLE)?;
            Ok(socket)
        });
        let socket = match socket {
            Ok(socket) => socket,
            Err(error) => {
                self.questions.free.push(place);
                self.tell("direct names", format!("past the tunnel: no socket for a question: {error}"));
                return Look::Nothing;
            }
        };
        let mut servers = network.servers;
        if let Some((server, _)) = self.preferred.filter(|(_, since)| now.saturating_duration_since(*since) < PREFERRED) {
            servers.retain(|other| *other != server);
            servers.insert(0, server);
        }
        let wide = resolve::wider(!id, &query);
        let alone = servers.is_empty();
        self.questions.items[place] =
            Some(Question { name: name.clone(), query, wide, socket, servers, public: false, useless: Vec::new(), cut: Vec::new(), rounds: 0, since: now, timer: None });
        if alone {
            self.add_public(place);
        }
        self.ask_servers(place);
        Look::Asked
    }

    fn check_network(&mut self, now: Instant) {
        let Some(network) = self.outside.network() else { return };
        if self.network.as_ref() == Some(&network) {
            return;
        }
        self.network = Some(network);
        self.known.clear();
        (self.preferred, self.answered) = (None, None);
        let places = self.questions.places();
        let names: Vec<Arc<str>> = places.into_iter().filter_map(|place| self.take_question(place)).map(|question| question.name).collect();
        for name in names {
            if let Look::Nothing = self.look_up(&name, now) {
                self.serve(&name, &[], now);
            }
        }
    }

    fn add_public(&mut self, place: usize) {
        let public = self.outside.public();
        let Some(question) = self.questions.get(place) else { return };
        question.public = true;
        let new: Vec<SocketAddr> = public.into_iter().filter(|server| !question.servers.contains(server)).collect();
        question.servers.extend(new);
        self.tell("direct public", "past the tunnel: the DNS servers of the real network do not help, public ones are asked too".into());
    }

    fn ask_servers(&mut self, place: usize) {
        if self.questions.get(place).is_some_and(|question| question.rounds >= 2 && !question.public) {
            self.add_public(place);
        }
        let limit = self.setup.limits.names;
        let Some(question) = self.questions.get(place) else { return };
        let count = if question.rounds == 0 { 1 } else { question.servers.len() };
        for server in question.servers[..count].iter().filter(|server| !question.useless.contains(server)) {
            let query = if question.cut.contains(server) { &question.wide } else { &question.query };
            let _ = question.socket.send_to(query, *server);
        }
        question.rounds += 1;
        let due = question.since + (AGAIN * question.rounds).min(limit);
        Self::set_timer(&mut self.timers, &mut question.timer, Some(due), token(place, QUESTION));
    }

    pub(super) fn look_at_question(&mut self, place: usize, now: Instant) {
        self.check_network(now);
        let limit = self.setup.limits.names;
        let Some(question) = self.questions.get(place) else { return };
        if question.timer.is_none_or(|due| now < due) {
            return;
        }
        if now >= question.since + limit {
            self.tell("direct names", "past the tunnel: no DNS server answers".into());
            self.end_question(place, None, now);
        } else {
            self.ask_servers(place);
        }
    }

    pub(super) fn hear_answer(&mut self, place: usize, now: Instant) {
        self.check_network(now);
        let ours = [self.setup.fake4, self.setup.net4];
        let mut buffer = [0; 4096];
        for _ in 0..ROUNDS {
            let Some(question) = self.questions.get(place) else { return };
            let (size, from) = match question.socket.recv_from(&mut buffer) {
                Ok(heard) => heard,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return,
                Err(_) => continue,
            };
            if !question.servers.contains(&from) {
                continue;
            }
            let plain = resolve::read(&buffer[..size], &question.query, &ours);
            let is_plain = plain.is_some();
            match plain.or_else(|| resolve::read(&buffer[..size], &question.wide, &ours)) {
                None => {}
                Some(Reply::Addresses(addresses, ttl)) => {
                    self.prefer(from, now);
                    return self.end_question(place, Some((addresses, ttl)), now);
                }
                Some(Reply::Nothing) => {
                    self.prefer(from, now);
                    return self.end_question(place, Some((Vec::new(), 0)), now);
                }
                Some(Reply::Cut) if is_plain => {
                    if !question.cut.contains(&from) {
                        question.cut.push(from);
                        let _ = question.socket.send_to(&question.wide, from);
                    }
                }
                Some(Reply::Cut | Reply::Useless) => {
                    if !question.useless.contains(&from) {
                        question.useless.push(from);
                    }
                    let nobody = question.servers.iter().all(|server| question.useless.contains(server));
                    if nobody && question.public {
                        return self.end_question(place, None, now);
                    }
                    if nobody {
                        self.add_public(place);
                        self.ask_servers(place);
                    } else if question.rounds == 1 {
                        self.ask_servers(place);
                    }
                }
            }
        }
        self.end_question(place, None, now);
    }

    fn prefer(&mut self, server: SocketAddr, now: Instant) {
        let own = self.network.as_ref().is_some_and(|network| network.servers.contains(&server));
        let lately = |since: Option<Instant>| since.is_some_and(|since| now.saturating_duration_since(since) < PREFERRED);
        if own {
            self.answered = Some(now);
        } else if lately(self.answered) {
            return;
        }
        if self.preferred.is_none_or(|(old, since)| old != server || !lately(Some(since))) {
            self.preferred = Some((server, now));
        }
    }
    fn take_question(&mut self, place: usize) -> Option<Question> {
        let mut question = self.questions.take(place)?;
        Self::set_timer(&mut self.timers, &mut question.timer, None, token(place, QUESTION));
        let _ = self.poll.registry().deregister(&mut question.socket);
        Some(question)
    }

    fn end_question(&mut self, place: usize, answer: Option<(Vec<Ipv4Addr>, u32)>, now: Instant) {
        let Some(Question { name, .. }) = self.take_question(place) else { return };
        let addresses = answer.as_ref().map_or(Vec::new(), |(addresses, _)| addresses.clone());
        if let Some((addresses, ttl)) = answer {
            self.known.put(name.clone(), addresses, ttl, now);
        }
        self.serve(&name, &addresses, now);
    }

    fn serve(&mut self, name: &Arc<str>, addresses: &[Ipv4Addr], now: Instant) {
        for place in self.openings.places() {
            let waits = self.openings.get(place).is_some_and(|opening| opening.timer.is_none() && opening.name.as_ref() == Some(name));
            if waits && addresses.is_empty() {
                self.fail_opening(place);
            } else if waits {
                self.connect_opening(place, addresses.to_vec(), now);
            }
        }
        for place in self.directs.places() {
            let Some(direct) = self.directs.get(place) else { continue };
            let (ready, waiting) = std::mem::take(&mut direct.waiting).into_iter().partition(|(wanted, _)| wanted == name);
            direct.waiting = waiting;
            let ready: Vec<(Arc<str>, Vec<u8>)> = ready;
            for (_, data) in ready {
                let Some((_, to, payload)) = packet::parse(&data).and_then(|packet| packet.udp()) else { continue };
                match addresses.first() {
                    Some(ip) => {
                        let real = self.outside.reach(SocketAddrV4::new(*ip, to.port()));
                        self.send_direct(place, real, to, payload);
                    }
                    None => self.wire.refuse(&data),
                }
            }
        }
    }
}
