//! Load for the proxies' TCP and UDP forwards, against `bench-origin` behind them.
//!
//! `rounds`: each client sends its messages at once, as one run, waits for every answer and starts
//! over. `arrivals`: clients arrive at a fixed rate, each with a source port of its own, one
//! message and one answer. `connections`: each client opens a connection, asks for one HTTP/1.1
//! response, reads to the end of the stream and opens the next; the other side closes first, so
//! no closed connection holds a port here.
//!
//! A message without its answers when its time is up is lost. The result is one line,
//! `BENCH_FORWARD {json}`.

#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("bench-forward needs Linux");
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::io::{self, ErrorKind, Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::sync::{Barrier, Mutex, PoisonError};
    use std::time::{Duration, Instant, SystemTime};

    use bench_origin::{Head, run};

    const OPEN_WAIT: Duration = Duration::from_millis(100);
    const OPEN_TRIES: u32 = 100;
    /// Clients open one at a time. socat has one socket for all new clients and gives it to the
    /// first, along with whatever others sent meanwhile, whose answers then go to that client.
    static OPENING: Mutex<()> = Mutex::new(());
    /// How long a client waits for the answers to a round before it counts what is missing as lost.
    const ROUND_WAIT: Duration = Duration::from_millis(100);
    /// How long an arrival waits for its answer, and a connection for its response.
    const LONG_WAIT: Duration = Duration::from_secs(5);
    const SWEEP: Duration = Duration::from_millis(10);
    /// The source ports arrivals take, in order, so none comes back while a proxy still knows it.
    const PORTS: std::ops::Range<u16> = 10_000..60_000;
    const MAX_RESPONSE_HEAD: usize = 16 << 10;

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Rounds,
        Arrivals,
        Connections,
    }

    struct Args {
        mode: Mode,
        to: SocketAddr,
        threads: usize,
        duration: Duration,
        clients: usize,
        rate: f64,
        messages: usize,
        bytes: usize,
        answers: u16,
        answer_bytes: u16,
        path: String,
        body_bytes: usize,
    }

    fn parse_args() -> Args {
        let mut words = std::env::args().skip(1);
        let mode = match words.next().as_deref() {
            Some("rounds") => Mode::Rounds,
            Some("arrivals") => Mode::Arrivals,
            Some("connections") => Mode::Connections,
            _ => panic!("bench-forward rounds|arrivals|connections --to <addr:port> [--flag value]..."),
        };
        let mut args = Args {
            mode,
            to: SocketAddr::from(([127, 0, 0, 1], 19080)),
            threads: 1,
            duration: Duration::from_secs(1),
            clients: 1,
            rate: 1000.0,
            messages: 1,
            bytes: 64,
            answers: 0,
            answer_bytes: 0,
            path: "/bytes/1024".into(),
            body_bytes: 1024,
        };
        while let Some(flag) = words.next() {
            let value = words.next().unwrap_or_else(|| panic!("{flag} needs a value"));
            let number = || value.parse::<usize>().unwrap_or_else(|_| panic!("{flag} takes a number"));
            match flag.as_str() {
                "--to" => args.to = value.parse().expect("--to <addr:port>"),
                "--threads" => args.threads = number(),
                "--duration" => args.duration = Duration::from_secs_f64(value.parse().expect("--duration <seconds>")),
                "--clients" => args.clients = number(),
                "--rate" => args.rate = value.parse().expect("--rate <clients per second>"),
                "--messages" => args.messages = number(),
                "--bytes" => args.bytes = number(),
                "--answers" => args.answers = number().try_into().expect("--answers <n>"),
                "--answer-bytes" => args.answer_bytes = number().try_into().expect("--answer-bytes <n>"),
                "--path" => args.path = value,
                "--body-bytes" => args.body_bytes = number(),
                _ => panic!("unknown flag {flag}"),
            }
        }
        assert!(args.threads > 0 && args.clients > 0 && args.messages > 0, "nothing to do");
        assert!(args.bytes >= Head::LEN, "a message has at least {} bytes", Head::LEN);
        assert!(args.messages <= run::MAX_DATAGRAMS && args.messages * args.bytes <= run::MAX_BYTES, "a round fits one run");
        assert!(args.answers == 0 || args.messages == 1, "a round has several messages or several answers");
        assert!(usize::from(args.answers) <= run::MAX_DATAGRAMS, "the answers fit one run");
        args
    }

    /// Durations in buckets no wider than 1 part in 64.
    #[derive(Clone)]
    struct Times {
        buckets: Vec<u64>,
        count: u64,
        sum: u128,
        max: u64,
    }

    impl Times {
        const FINE: u32 = 6;

        fn new() -> Times {
            Times { buckets: vec![0; 64 << Times::FINE], count: 0, sum: 0, max: 0 }
        }

        fn bucket(ns: u64) -> usize {
            let shift = (u64::BITS - ns.leading_zeros()).saturating_sub(Times::FINE + 1);
            ((shift as usize) << Times::FINE) + (ns >> shift) as usize
        }

        /// The largest duration of a bucket.
        fn top(bucket: usize) -> u64 {
            let shift = (bucket >> Times::FINE).saturating_sub(1);
            let within = bucket - (shift << Times::FINE);
            ((within as u64 + 1) << shift) - 1
        }

        fn add(&mut self, time: Duration, times: u64) {
            let ns = time.as_nanos() as u64;
            self.buckets[Times::bucket(ns)] += times;
            self.count += times;
            self.sum += u128::from(ns) * u128::from(times);
            self.max = self.max.max(ns);
        }

        fn merge(&mut self, other: &Times) {
            self.buckets.iter_mut().zip(&other.buckets).for_each(|(a, b)| *a += b);
            self.count += other.count;
            self.sum += other.sum;
            self.max = self.max.max(other.max);
        }

        /// The duration in milliseconds that `share` of all stay within.
        fn within(&self, share: f64) -> f64 {
            let rank = ((share * self.count as f64).ceil() as u64).max(1);
            let mut seen = 0;
            for (bucket, times) in self.buckets.iter().enumerate() {
                seen += times;
                if seen >= rank {
                    return Times::top(bucket).min(self.max) as f64 / 1e6;
                }
            }
            0.0
        }

        fn mean(&self) -> f64 {
            self.sum as f64 / self.count.max(1) as f64 / 1e6
        }
    }

    /// What one thread saw.
    struct Tally {
        /// Messages, clients or connections that got all of what they asked for.
        answered: u64,
        bytes: u64,
        body_bytes: u64,
        lost: u64,
        /// Answers for another client, or not what was asked for.
        wrong: u64,
        connect_errors: u64,
        errors: u64,
        /// The most an arrival started after its time.
        behind: Duration,
        times: Times,
    }

    impl Tally {
        fn new() -> Tally {
            Tally {
                answered: 0,
                bytes: 0,
                body_bytes: 0,
                lost: 0,
                wrong: 0,
                connect_errors: 0,
                errors: 0,
                behind: Duration::ZERO,
                times: Times::new(),
            }
        }

        fn merge(&mut self, other: &Tally) {
            self.answered += other.answered;
            self.bytes += other.bytes;
            self.body_bytes += other.body_bytes;
            self.lost += other.lost;
            self.wrong += other.wrong;
            self.connect_errors += other.connect_errors;
            self.errors += other.errors;
            self.behind = self.behind.max(other.behind);
            self.times.merge(&other.times);
        }
    }

    struct Epoll(OwnedFd);

    impl Epoll {
        fn new() -> Epoll {
            let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            assert!(fd >= 0, "epoll_create1: {}", io::Error::last_os_error());
            Epoll(unsafe { OwnedFd::from_raw_fd(fd) })
        }

        fn watch(&self, fd: &impl AsFd, events: libc::c_int, id: u64, known: bool) {
            let mut event = libc::epoll_event { events: events as u32, u64: id };
            let change = if known { libc::EPOLL_CTL_MOD } else { libc::EPOLL_CTL_ADD };
            let done = unsafe { libc::epoll_ctl(self.0.as_raw_fd(), change, fd.as_fd().as_raw_fd(), &mut event) };
            assert_eq!(done, 0, "epoll_ctl: {}", io::Error::last_os_error());
        }

        fn wait<'a>(&self, ready: &'a mut [libc::epoll_event], wait: Duration) -> &'a [libc::epoll_event] {
            let wait = wait.as_micros().div_ceil(1000) as libc::c_int;
            let n = unsafe { libc::epoll_wait(self.0.as_raw_fd(), ready.as_mut_ptr(), ready.len() as libc::c_int, wait) };
            &ready[..n.max(0) as usize]
        }
    }

    fn events() -> [libc::epoll_event; 256] {
        [libc::epoll_event { events: 0, u64: 0 }; 256]
    }

    /// The part of `total` the thread `index` of `threads` takes.
    fn part(total: usize, threads: usize, index: usize) -> std::ops::Range<usize> {
        total * index / threads..total * (index + 1) / threads
    }

    /// A client of the rounds.
    struct Client {
        socket: UdpSocket,
        id: u32,
        round: u32,
        run: Vec<u8>,
        /// A bit for each answer the round still waits for.
        missing: u64,
        got_bytes: u64,
        started: Instant,
    }

    enum Round {
        Waiting,
        Whole,
    }

    impl Client {
        fn new(args: &Args, id: u32) -> Client {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
            run::prepare(&socket).unwrap();
            socket.connect(args.to).unwrap();
            let run = vec![b'x'; args.messages * args.bytes];
            Client { socket, id, round: 0, run, missing: 0, got_bytes: 0, started: Instant::now() }
        }

        /// The answers of a round: one for each message, or what its one message asks for.
        fn answers(args: &Args) -> u32 {
            if args.answers > 0 { args.answers.into() } else { args.messages as u32 }
        }

        fn start(&mut self, args: &Args, messages: usize, answers: u16, now: Instant) -> io::Result<()> {
            self.round += 1;
            for (index, message) in self.run[..messages * args.bytes].chunks_exact_mut(args.bytes).enumerate() {
                Head { client: self.id, round: self.round, index: index as u16, answers, answer_bytes: args.answer_bytes }
                    .write(message);
            }
            let expected = if answers > 0 { u32::from(answers) } else { messages as u32 };
            self.missing = u64::MAX >> (64 - expected);
            self.got_bytes = 0;
            self.started = now;
            run::send(&self.socket, None, &self.run[..messages * args.bytes], args.bytes)
        }

        /// Takes what arrived until nothing is left or the round has all its answers.
        fn receive(&mut self, args: &Args, buffer: &mut [u8], tally: &mut Tally) -> io::Result<Round> {
            let size = if args.answers > 0 { usize::from(args.answer_bytes) } else { args.bytes };
            while self.missing != 0 {
                let got = match run::receive(&self.socket, buffer) {
                    Ok(got) => got,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Round::Waiting),
                    Err(e) => return Err(e),
                };
                let mut news = 0;
                for answer in buffer[..got.len].chunks(got.each.max(1)) {
                    match Head::read(answer) {
                        Some(head) if head.client != self.id => tally.wrong += 1,
                        Some(head) if head.round != self.round => {}
                        Some(head) if answer.len() == size && head.index < 64 => {
                            news += u64::from(self.missing >> head.index & 1);
                            self.missing &= !(1 << head.index);
                        }
                        _ => tally.wrong += 1,
                    }
                }
                self.got_bytes += news * size as u64;
                if args.answers == 0 && news > 0 {
                    tally.times.add(self.started.elapsed(), news);
                }
            }
            Ok(Round::Whole)
        }

        /// Sends one message until it comes back, so the proxy knows the client before its rounds.
        fn open(&mut self, args: &Args, buffer: &mut [u8]) {
            let _alone = OPENING.lock().unwrap_or_else(PoisonError::into_inner);
            let size = Args { answers: 0, path: String::new(), ..*args };
            let mut ignored = Tally::new();
            for _ in 0..OPEN_TRIES {
                let _ = self.start(args, 1, 0, Instant::now());
                let until = Instant::now() + OPEN_WAIT;
                while Instant::now() < until {
                    if let Ok(Round::Whole) = self.receive(&size, buffer, &mut ignored) {
                        return;
                    }
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
            panic!("no answer from {} in {:?}", args.to, OPEN_WAIT * OPEN_TRIES);
        }
    }

    fn rounds(args: &Args, thread: usize, ready: &Barrier) -> Tally {
        let epoll = Epoll::new();
        let (mut events, mut buffer) = (events(), vec![0; 1 << 16]);
        let mut clients: Vec<Client> =
            part(args.clients, args.threads, thread).map(|id| Client::new(args, id as u32)).collect();
        for client in &mut clients {
            client.open(args, &mut buffer);
        }
        ready.wait();
        let mut tally = Tally::new();
        let answers = Client::answers(args);
        let messages = args.messages as u64;
        let began = Instant::now();
        for (id, client) in clients.iter_mut().enumerate() {
            epoll.watch(&client.socket, libc::EPOLLIN, id as u64, false);
            tally.errors += u64::from(client.start(args, args.messages, args.answers, began).is_err());
        }
        let mut swept = began;
        loop {
            let ready = epoll.wait(&mut events, SWEEP);
            if began.elapsed() >= args.duration {
                return tally;
            }
            for event in ready {
                let client = &mut clients[event.u64 as usize];
                match client.receive(args, &mut buffer, &mut tally) {
                    Ok(Round::Waiting) => continue,
                    Ok(Round::Whole) => {
                        let now = Instant::now();
                        tally.answered += messages;
                        tally.bytes += client.got_bytes;
                        if args.answers > 0 {
                            tally.times.add(now - client.started, 1);
                        }
                        tally.errors += u64::from(client.start(args, args.messages, args.answers, now).is_err());
                    }
                    // The next sweep starts the client's next round.
                    Err(_) => tally.errors += 1,
                }
            }
            let now = Instant::now();
            if now - swept < SWEEP {
                continue;
            }
            swept = now;
            for client in clients.iter_mut().filter(|client| now - client.started > ROUND_WAIT) {
                let missing = u64::from(client.missing.count_ones());
                let lost = if args.answers > 0 { 1 } else { missing };
                tally.lost += lost;
                tally.answered += messages - lost;
                if args.answers == 0 {
                    tally.bytes += (u64::from(answers) - missing) * args.bytes as u64;
                }
                tally.errors += u64::from(client.start(args, args.messages, args.answers, now).is_err());
            }
        }
    }

    fn arrivals(args: &Args, thread: usize, ready: &Barrier) -> Tally {
        let epoll = Epoll::new();
        let (mut events, mut buffer) = (events(), vec![0; 1 << 16]);
        let ports = part(PORTS.len(), args.threads, thread);
        let every = Duration::from_secs_f64(args.threads as f64 / args.rate);
        // The place in the ports follows the clock: a process that starts after another goes on
        // where that one stopped.
        let clock = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap();
        let mut place = (clock.as_secs_f64() / every.as_secs_f64()) as u64;
        let mut waiting: HashMap<u64, (UdpSocket, Instant)> = HashMap::new();
        let mut message = vec![b'x'; args.bytes];
        let mut tally = Tally::new();
        ready.wait();
        let began = Instant::now();
        let planned = (args.duration.as_secs_f64() / every.as_secs_f64()).round() as u32;
        let mut started = 0;
        let mut swept = began;
        loop {
            let now = Instant::now();
            while started < planned && now >= began + every * started {
                tally.behind = tally.behind.max(now - (began + every * started));
                started += 1;
                let socket = loop {
                    let port = PORTS.start + (ports.start as u64 + place % ports.len() as u64) as u16;
                    place += 1;
                    match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
                        Ok(socket) => break socket,
                        Err(e) => assert_eq!(e.kind(), ErrorKind::AddrInUse, "binding port {port}: {e}"),
                    }
                };
                socket.set_nonblocking(true).unwrap();
                let head = Head { client: thread as u32, round: started, index: 0, answers: 0, answer_bytes: 0 };
                head.write(&mut message);
                let sent = Instant::now();
                if socket.connect(args.to).and_then(|()| socket.send(&message)).is_err() {
                    tally.errors += 1;
                    continue;
                }
                epoll.watch(&socket, libc::EPOLLIN, started.into(), false);
                waiting.insert(started.into(), (socket, sent));
            }
            if started == planned && waiting.is_empty() {
                return tally;
            }
            let next = if started < planned { (began + every * started).saturating_duration_since(now) } else { SWEEP };
            for event in epoll.wait(&mut events, next.min(SWEEP)) {
                let Some((socket, sent)) = waiting.remove(&{ event.u64 }) else { continue };
                match socket.recv(&mut buffer) {
                    Ok(n) if n == args.bytes => {
                        let head = Head::read(&buffer[..n]).unwrap();
                        if (head.client, u64::from(head.round)) == (thread as u32, event.u64) {
                            tally.answered += 1;
                            tally.bytes += n as u64;
                            tally.times.add(sent.elapsed(), 1);
                        } else {
                            tally.wrong += 1;
                        }
                    }
                    Ok(_) => tally.wrong += 1,
                    Err(_) => tally.errors += 1,
                }
            }
            let now = Instant::now();
            if now - swept >= SWEEP {
                swept = now;
                let before = waiting.len();
                waiting.retain(|_, (_, sent)| now - *sent < LONG_WAIT);
                tally.lost += (before - waiting.len()) as u64;
            }
        }
    }

    struct Connection {
        stream: TcpStream,
        started: Instant,
        asked: bool,
        /// The response up to the end of its head, then only its length.
        head: Vec<u8>,
        body_at: Option<usize>,
        got: usize,
    }

    enum Response {
        Waiting,
        Whole,
        Wrong,
    }

    impl Connection {
        fn open(args: &Args, epoll: &Epoll, id: u64) -> io::Result<Connection> {
            let socket = socket2::Socket::new(socket2::Domain::for_address(args.to), socket2::Type::STREAM, None)?;
            socket.set_nonblocking(true)?;
            socket.set_tcp_nodelay(true)?;
            let started = Instant::now();
            match socket.connect(&args.to.into()) {
                Err(e) if e.raw_os_error() != Some(libc::EINPROGRESS) => return Err(e),
                _ => {}
            }
            epoll.watch(&socket, libc::EPOLLOUT, id, false);
            Ok(Connection { stream: socket.into(), started, asked: false, head: Vec::new(), body_at: None, got: 0 })
        }

        fn progress(&mut self, args: &Args, request: &[u8], epoll: &Epoll, id: u64, buffer: &mut [u8]) -> io::Result<Response> {
            if !self.asked {
                if let Some(e) = self.stream.take_error()? {
                    return Err(e);
                }
                self.stream.write_all(request)?;
                self.asked = true;
                epoll.watch(&self.stream, libc::EPOLLIN, id, true);
                return Ok(Response::Waiting);
            }
            loop {
                let n = match self.stream.read(buffer) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Response::Waiting),
                    Err(e) => return Err(e),
                };
                self.got += n;
                if self.body_at.is_none() && self.head.len() < MAX_RESPONSE_HEAD {
                    self.head.extend_from_slice(&buffer[..n]);
                    self.body_at = self.head.windows(4).position(|w| w == b"\r\n\r\n").map(|at| at + 4);
                }
            }
            let whole = self.body_at.is_some_and(|at| self.got - at == args.body_bytes) && self.head.starts_with(b"HTTP/1.1 200");
            Ok(if whole { Response::Whole } else { Response::Wrong })
        }
    }

    fn connections(args: &Args, thread: usize, ready: &Barrier) -> Tally {
        let epoll = Epoll::new();
        let (mut events, mut buffer) = (events(), vec![0; 1 << 16]);
        let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", args.path, args.to);
        let mut tally = Tally::new();
        ready.wait();
        let began = Instant::now();
        let mut open: Vec<Option<Connection>> =
            (0..part(args.clients, args.threads, thread).len()).map(|id| Connection::open(args, &epoll, id as u64).ok()).collect();
        let mut swept = began;
        loop {
            let ready = epoll.wait(&mut events, SWEEP);
            if began.elapsed() >= args.duration {
                return tally;
            }
            for event in ready {
                let id = event.u64;
                let Some(connection) = &mut open[id as usize] else { continue };
                match connection.progress(args, request.as_bytes(), &epoll, id, &mut buffer) {
                    Ok(Response::Waiting) => continue,
                    Ok(Response::Whole) => {
                        tally.answered += 1;
                        tally.bytes += connection.got as u64;
                        tally.body_bytes += args.body_bytes as u64;
                        tally.times.add(connection.started.elapsed(), 1);
                    }
                    Ok(Response::Wrong) => tally.wrong += 1,
                    Err(_) if connection.asked => tally.errors += 1,
                    Err(_) => tally.connect_errors += 1,
                }
                open[id as usize] = None;
                open[id as usize] = Connection::open(args, &epoll, id).ok();
            }
            let now = Instant::now();
            if now - swept < SWEEP {
                continue;
            }
            swept = now;
            for (id, place) in open.iter_mut().enumerate() {
                match place {
                    Some(connection) if now - connection.started < LONG_WAIT => continue,
                    Some(_) => tally.lost += 1,
                    None => tally.connect_errors += 1,
                }
                *place = None;
                *place = Connection::open(args, &epoll, id as u64).ok();
            }
        }
    }

    pub fn main() {
        let args = parse_args();
        let load = match args.mode {
            Mode::Rounds => rounds,
            Mode::Arrivals => arrivals,
            Mode::Connections => connections,
        };
        let ready = Barrier::new(args.threads);
        let mut all = Tally::new();
        std::thread::scope(|scope| {
            let (args, ready) = (&args, &ready);
            let threads: Vec<_> = (0..args.threads).map(|index| scope.spawn(move || load(args, index, ready))).collect();
            for thread in threads {
                all.merge(&thread.join().unwrap());
            }
        });
        let body_bytes = if args.mode == Mode::Connections { all.body_bytes } else { all.bytes };
        println!(
            "BENCH_FORWARD {{\"answered\":{},\"duration_s\":{},\"bytes\":{},\"body_bytes\":{body_bytes},\"lost\":{},\"wrong\":{},\
             \"connect_errors\":{},\"errors\":{},\"behind_ms\":{:.3},\"p50_ms\":{:.4},\"p99_ms\":{:.4},\"p999_ms\":{:.4},\
             \"max_ms\":{:.4},\"mean_ms\":{:.4}}}",
            all.answered,
            args.duration.as_secs_f64(),
            all.bytes,
            all.lost,
            all.wrong,
            all.connect_errors,
            all.errors,
            all.behind.as_secs_f64() * 1e3,
            all.times.within(0.5),
            all.times.within(0.99),
            all.times.within(0.999),
            all.times.max as f64 / 1e6,
            all.times.mean(),
        );
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_time_stays_in_its_bucket() {
            for ns in [0, 1, 63, 64, 127, 128, 129, 1000, 123_456, 5_000_000_000, u64::MAX >> 1] {
                let top = Times::top(Times::bucket(ns));
                assert!(top >= ns && top - ns <= ns / 64, "{ns} ends up at {top}");
            }
        }

        #[test]
        fn percentiles_are_of_messages() {
            let mut times = Times::new();
            times.add(Duration::from_micros(100), 98);
            times.add(Duration::from_millis(3), 2);
            assert!((times.within(0.5) - 0.1).abs() < 0.002);
            assert!((times.within(0.99) - 3.0).abs() < 0.05);
        }

        #[test]
        fn the_threads_share_all_clients() {
            let parts: Vec<_> = (0..6).map(|index| part(64, 6, index)).collect();
            assert_eq!(parts.iter().map(|part| part.len()).sum::<usize>(), 64);
            assert!(parts.windows(2).all(|pair| pair[0].end == pair[1].start));
        }
    }
}
