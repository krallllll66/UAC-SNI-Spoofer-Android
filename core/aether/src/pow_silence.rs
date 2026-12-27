use std::future::Future;
use std::time::Duration;

use futures::stream::FuturesUnordered;
use futures::StreamExt;
use tokio::time::{sleep, sleep_until, timeout, Instant};

use crate::{
    error::{AetherError, Result},
    netstack::StackHandle,
    tunnelping,
};

const QUIET: Duration = Duration::from_millis(1_500);
const WITH_BACKUP: Duration = Duration::from_secs(3);
const ALONE: Duration = Duration::from_secs(7);
const TICK: Duration = Duration::from_millis(100);
const RECHECK: Duration = Duration::from_secs(8);
const LOAD_ROUNDS: usize = 10;
const LOAD_WIDTH: usize = 3;
const WITNESSES: [&str; 2] = ["1.1.1.1:443", "8.8.8.8:443"];

pub(super) async fn went_silent<F: Future>(
    arrived: impl Fn() -> u64,
    has_backup: impl Fn() -> bool,
    ask: impl Fn() -> F,
) {
    loop {
        let seen = arrived();
        sleep(QUIET).await;
        if arrived() != seen {
            continue;
        }
        let asked = Instant::now();
        let question = async {
            ask().await;
            std::future::pending::<()>().await;
        };
        let verdict = async {
            loop {
                sleep(TICK).await;
                if arrived() != seen {
                    return false;
                }
                if asked.elapsed() >= if has_backup() { WITH_BACKUP } else { ALONE } {
                    return true;
                }
            }
        };
        let silent = tokio::select! {
            () = question => unreachable!(),
            silent = verdict => silent,
        };
        if silent {
            return;
        }
    }
}

pub(super) async fn went_silent_serving<U: Future, F: Future>(
    arrived: impl Fn() -> u64,
    sent: impl Fn() -> u64,
    uploaded: impl Fn() -> U,
    ask: impl Fn() -> F,
) {
    let mut answered = sent();
    let mut proven: Option<Instant> = None;
    loop {
        while sent() == answered {
            uploaded().await;
        }
        let seen = arrived();
        let waiting = Instant::now();
        let quiet = loop {
            sleep(TICK).await;
            if arrived() != seen {
                break false;
            }
            if waiting.elapsed() >= QUIET {
                break true;
            }
        };
        if !quiet {
            answered = sent();
            continue;
        }
        if proven.is_some_and(|proven| proven.elapsed() < ASK_REST) {
            answered = sent();
            continue;
        }
        let asked = Instant::now();
        let question = async {
            ask().await;
            std::future::pending::<()>().await;
        };
        let verdict = async {
            loop {
                sleep(TICK).await;
                if arrived() != seen {
                    return false;
                }
                if asked.elapsed() >= WITH_BACKUP {
                    return true;
                }
            }
        };
        let silent = tokio::select! {
            () = question => unreachable!(),
            silent = verdict => silent,
        };
        if silent {
            return;
        }
        proven = Some(Instant::now());
        answered = sent();
    }
}

const ASK_REST: Duration = Duration::from_secs(60);
const CARRY_LIMIT: Duration = Duration::from_secs(30);
const CARRY_LOOK: Duration = Duration::from_millis(250);

pub(super) async fn carried(arrived: impl Fn() -> u64) -> bool {
    let seen = arrived();
    let begun = Instant::now();
    loop {
        sleep(CARRY_LOOK).await;
        if arrived() != seen {
            return true;
        }
        if begun.elapsed() >= CARRY_LIMIT {
            return false;
        }
    }
}

pub(super) struct SpareSearches {
    gap: Duration,
    next: Option<Instant>,
    moves: usize,
}

impl SpareSearches {
    pub(super) const LIMIT: Duration = Duration::from_secs(15);
    const GAP: Duration = Duration::from_secs(60);
    const LONGEST_GAP: Duration = Duration::from_secs(600);
    const MOVES: usize = 3;

    pub(super) fn new() -> Self {
        Self { gap: Self::GAP, next: None, moves: 0 }
    }

    pub(super) fn start(&mut self, now: Instant) -> bool {
        if self.spent() || self.next.is_some_and(|next| now < next) {
            return false;
        }
        self.next = Some(now + self.gap);
        true
    }

    pub(super) fn found_nothing(&mut self) {
        self.gap = (self.gap * 2).min(Self::LONGEST_GAP);
    }

    pub(super) fn moved(&mut self) {
        self.moves += 1;
        self.gap = Self::GAP;
    }

    pub(super) fn spent(&self) -> bool {
        self.moves >= Self::MOVES
    }
}

pub(super) async fn ask(stack: &StackHandle) {
    ask_one(stack).await;
}

async fn ask_one(stack: &StackHandle) -> bool {
    let mut questions: FuturesUnordered<_> = WITNESSES.map(|address| {
        let stack = stack.clone();
        tokio::spawn(async move {
            let Ok(address) = address.parse() else { return false };
            let Ok(connection) = stack.open_tcp(address).await else { return false };
            connection.close().await;
            true
        })
    }).into_iter().collect();
    while let Some(answer) = questions.next().await {
        if answer.unwrap_or(false) {
            return true;
        }
    }
    false
}

pub(super) async fn still_answers(stack: &StackHandle) -> Result<()> {
    recheck(|| stack.arrived(), tunnelping::http_probe(stack)).await
}

async fn recheck(arrived: impl Fn() -> u64, probe: impl Future<Output = Result<()>>) -> Result<()> {
    let seen = arrived();
    let dead = async {
        sleep(WITH_BACKUP).await;
        if arrived() != seen {
            std::future::pending::<()>().await;
        }
    };
    let answer = tokio::select! {
        answer = timeout(RECHECK, probe) => answer.ok(),
        () = dead => None,
    };
    answer.unwrap_or_else(|| Err(AetherError::Other("retained route did not answer".into())))
}

pub(super) async fn endures(stack: &StackHandle) -> Result<()> {
    carry(|| ask_one(stack)).await
}

const LASTING_ROUNDS: usize = 10;
const LASTING_EVERY: Duration = Duration::from_secs(2);
const LASTING_ANSWER: Duration = Duration::from_secs(3);
const LASTING_END: usize = 3;

pub(super) async fn lasts(stack: &StackHandle) -> bool {
    lasting(|| async { tunnelping::http_probe(stack).await.is_ok() }).await
}

pub(super) async fn lasting<F: Future<Output = bool>>(question: impl Fn() -> F) -> bool {
    let mut missed = 0;
    let mut asked = Instant::now();
    for round in 1..=LASTING_ROUNDS {
        sleep_until(asked + LASTING_EVERY).await;
        asked = Instant::now();
        if !timeout(LASTING_ANSWER, question()).await.unwrap_or(false) {
            missed += 1;
            if missed > 1 || round + LASTING_END > LASTING_ROUNDS {
                return false;
            }
        }
    }
    true
}

const BESIDE_LOOK: Duration = Duration::from_secs(5);
const BESIDE_LIMIT: Duration = Duration::from_secs(600);

pub(super) async fn carried_beside(arrived: impl Fn() -> u64, sent: impl Fn() -> u64) -> bool {
    let seen = arrived();
    let begun = Instant::now();
    while begun.elapsed() < BESIDE_LIMIT {
        sleep(BESIDE_LOOK).await;
        if sent() > 0 && arrived() != seen {
            return true;
        }
    }
    false
}

async fn carry<F: Future<Output = bool>>(connect: impl Fn() -> F) -> Result<()> {
    for _ in 0..LOAD_ROUNDS {
        let mut round: FuturesUnordered<_> = (0..LOAD_WIDTH).map(|_| connect()).collect();
        let answered = async {
            while let Some(answer) = round.next().await {
                if answer {
                    return true;
                }
            }
            false
        };
        if !timeout(WITH_BACKUP, answered).await.unwrap_or(false) {
            return Err(AetherError::Masque("no traffic came back under load".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const LONG: Duration = Duration::from_secs(60);

    #[tokio::test(start_paused = true)]
    async fn a_dead_route_is_left_within_five_seconds_when_a_backup_waits() {
        let begun = Instant::now();
        let silent = went_silent(|| 9, || true, || async {});
        assert!(timeout(LONG, silent).await.is_ok());
        assert!(begun.elapsed() <= Duration::from_secs(5), "{:?}", begun.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn the_only_route_gets_longer_and_leaves_as_soon_as_a_backup_arrives() {
        let begun = Instant::now();
        assert!(timeout(LONG, went_silent(|| 0, || false, || async {})).await.is_ok());
        assert!(begun.elapsed() > Duration::from_secs(8), "{:?}", begun.elapsed());

        let begun = Instant::now();
        let backup = || begun.elapsed() > Duration::from_secs(6);
        assert!(timeout(LONG, went_silent(|| 0, backup, || async {})).await.is_ok());
        assert!(begun.elapsed() < Duration::from_secs(7), "{:?}", begun.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_or_slow_route_that_answers_is_kept() {
        let arrived = Cell::new(0);
        let answers = || async {
            sleep(Duration::from_millis(2_500)).await;
            arrived.set(arrived.get() + 1);
        };
        assert!(timeout(LONG, went_silent(|| arrived.get(), || true, answers)).await.is_err());
        assert!(arrived.get() > 5);
    }

    #[tokio::test(start_paused = true)]
    async fn a_busy_route_is_never_asked() {
        let begun = Instant::now();
        let asked = Cell::new(false);
        let busy = || begun.elapsed().as_millis() as u64 / 500;
        let ask = || async { asked.set(true) };
        assert!(timeout(LONG, went_silent(busy, || true, ask)).await.is_err());
        assert!(!asked.get());
    }

    #[tokio::test(start_paused = true)]
    async fn a_route_that_dies_later_is_noticed() {
        let begun = Instant::now();
        let traffic = || (begun.elapsed().as_millis() as u64).min(20_000) / 500;
        assert!(timeout(LONG, went_silent(traffic, || true, || async {})).await.is_ok());
        let took = begun.elapsed();
        assert!(took > Duration::from_secs(20) && took < Duration::from_secs(27), "{took:?}");
    }

    #[derive(Default)]
    struct Traffic {
        sent: Cell<u64>,
        arrived: Cell<u64>,
        looked: Cell<u64>,
        asked: Cell<u64>,
        wake: tokio::sync::Notify,
    }

    impl Traffic {
        fn upload(&self) {
            self.sent.set(self.sent.get() + 1);
            self.wake.notify_one();
        }

        fn answer(&self) {
            self.arrived.set(self.arrived.get() + 1);
        }

        async fn suspected(&self, limit: Duration, clients: impl Future<Output = ()>) -> bool {
            let watch = went_silent_serving(
                || {
                    self.looked.set(self.looked.get() + 1);
                    self.arrived.get()
                },
                || self.sent.get(),
                || self.wake.notified(),
                || async { self.asked.set(self.asked.get() + 1) },
            );
            let clients = async {
                clients.await;
                std::future::pending::<()>().await;
            };
            tokio::select! {
                () = watch => true,
                () = clients => unreachable!(),
                () = sleep(limit) => false,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_serving_route_without_traffic_costs_nothing() {
        let traffic = Traffic::default();
        assert!(!traffic.suspected(Duration::from_secs(3_600), async {}).await);
        assert_eq!((traffic.looked.get(), traffic.asked.get()), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_serving_route_that_answers_its_clients_is_never_asked() {
        let traffic = Traffic::default();
        let clients = async {
            for _ in 0..100 {
                traffic.upload();
                sleep(Duration::from_millis(250)).await;
                traffic.answer();
                sleep(Duration::from_millis(350)).await;
            }
        };
        assert!(!traffic.suspected(Duration::from_secs(120), clients).await);
        assert_eq!(traffic.asked.get(), 0);
        let looked = traffic.looked.get();
        assert!(!traffic.suspected(LONG, async {}).await);
        assert_eq!(traffic.looked.get(), looked);
    }

    #[tokio::test(start_paused = true)]
    async fn a_serving_route_that_stops_answering_is_suspected_within_five_seconds() {
        let traffic = Traffic::default();
        let begun = Instant::now();
        let died = Duration::from_secs(20);
        let clients = async {
            loop {
                traffic.upload();
                sleep(Duration::from_millis(200)).await;
                if begun.elapsed() < died {
                    traffic.answer();
                }
                sleep(Duration::from_millis(300)).await;
            }
        };
        assert!(traffic.suspected(LONG, clients).await);
        let took = begun.elapsed() - died;
        assert!(took >= QUIET + WITH_BACKUP && took < Duration::from_secs(5), "{took:?}");
        assert_eq!(traffic.asked.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_serving_route_that_answers_the_question_is_kept() {
        let traffic = Traffic::default();
        let clients = async {
            sleep(TICK).await;
            traffic.upload();
            sleep(QUIET + Duration::from_secs(2)).await;
            traffic.answer();
        };
        assert!(!traffic.suspected(LONG, clients).await);
        assert_eq!(traffic.asked.get(), 1);
        let looked = traffic.looked.get();
        assert!(!traffic.suspected(LONG, async {}).await);
        assert_eq!((traffic.asked.get(), traffic.looked.get()), (1, looked));
    }

    #[tokio::test(start_paused = true)]
    async fn a_serving_route_that_answered_is_not_asked_again_for_a_minute() {
        let traffic = Traffic::default();
        let begun = Instant::now();
        let clients = async {
            loop {
                sleep(Duration::from_secs(5)).await;
                let asked = traffic.asked.get();
                traffic.upload();
                sleep(Duration::from_secs(2)).await;
                if traffic.asked.get() != asked {
                    traffic.answer();
                }
                if begun.elapsed() < Duration::from_secs(60) {
                    assert_eq!(traffic.asked.get(), 1);
                }
            }
        };
        assert!(!traffic.suspected(Duration::from_secs(100), clients).await);
        assert_eq!(traffic.asked.get(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn searches_while_serving_are_spaced_out_and_three_moves_end_the_watch() {
        let begun = Instant::now();
        let at = |seconds: u64| begun + Duration::from_secs(seconds);
        let mut searches = SpareSearches::new();
        assert_eq!(SpareSearches::LIMIT, Duration::from_secs(15));
        assert!(searches.start(at(0)));
        searches.found_nothing();
        assert!(!searches.start(at(59)));
        assert!(searches.start(at(60)));
        searches.found_nothing();
        assert!(!searches.start(at(60 + 119)));
        assert!(searches.start(at(180)));
        for _ in 0..5 {
            searches.found_nothing();
        }
        assert!(searches.start(at(180 + 240)));
        assert!(!searches.start(at(420 + 599)));
        assert!(searches.start(at(420 + 600)));

        searches.moved();
        assert!(!searches.start(at(1_020 + 599)));
        assert!(searches.start(at(1_020 + 600)));
        assert!(!searches.start(at(1_620 + 59)));
        assert!(searches.start(at(1_620 + 60)));
        searches.moved();
        assert!(!searches.spent());
        searches.moved();
        assert!(searches.spent());
        assert!(!searches.start(at(100_000)));
    }

    #[tokio::test(start_paused = true)]
    async fn the_old_route_counts_as_dead_only_when_the_new_one_carried_traffic() {
        let begun = Instant::now();
        assert!(carried(|| begun.elapsed().as_secs() / 2).await);
        assert!(begun.elapsed() <= Duration::from_millis(2_250), "{:?}", begun.elapsed());

        let begun = Instant::now();
        assert!(!carried(|| 7).await);
        assert_eq!(begun.elapsed(), CARRY_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_spare_is_dropped_fast_and_a_slow_one_gets_its_time() {
        let started = Instant::now();
        assert!(recheck(|| 0, std::future::pending()).await.is_err());
        assert_eq!(started.elapsed(), WITH_BACKUP);

        let started = Instant::now();
        let slow = async {
            sleep(Duration::from_secs(6)).await;
            Ok(())
        };
        assert!(recheck(|| started.elapsed().as_secs(), slow).await.is_ok());

        let started = Instant::now();
        assert!(recheck(|| started.elapsed().as_secs(), std::future::pending()).await.is_err());
        assert_eq!(started.elapsed(), RECHECK);
    }

    #[tokio::test(start_paused = true)]
    async fn a_route_must_answer_for_twenty_seconds_before_it_stands_in() {
        let asked = Cell::new(0usize);
        let proof = |answers: fn(usize) -> bool, took: Duration| {
            asked.set(0);
            let asked = &asked;
            async move {
                lasting(|| {
                    asked.set(asked.get() + 1);
                    let answered = answers(asked.get());
                    async move {
                        sleep(if answered { took } else { LONG }).await;
                        true
                    }
                }).await
            }
        };
        let quick = Duration::from_millis(300);
        let begun = Instant::now();
        assert!(proof(|_| true, quick).await);
        assert_eq!(asked.get(), 10);
        assert_eq!(begun.elapsed(), Duration::from_secs(20) + quick);
        assert!(proof(|_| true, Duration::from_millis(2_800)).await);

        assert!(proof(|round| round != 4, quick).await);
        assert!(!proof(|round| round != 4 && round != 6, quick).await);
        for last in [|round| round != 8, |round| round != 9, |round| round != 10] {
            assert!(!proof(last, quick).await);
        }

        let begun = Instant::now();
        assert!(!proof(|round| round <= 2, quick).await);
        assert!(begun.elapsed() <= Duration::from_secs(12), "{:?}", begun.elapsed());
        assert!(!lasting(|| async { false }).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_route_beside_the_old_one_carried_only_when_a_client_used_it() {
        let begun = Instant::now();
        let arrived = || begun.elapsed().as_secs();
        assert!(carried_beside(arrived, || u64::from(begun.elapsed() > Duration::from_secs(120))).await);
        assert_eq!(begun.elapsed(), Duration::from_secs(125));
        assert!(!carried_beside(arrived, || 0).await);
        assert!(!carried_beside(|| 7, || 1).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_route_that_dies_under_load_is_not_accepted() {
        let round_trip = Duration::from_millis(400);
        let answers = Cell::new(0u32);
        let connect = |last: u32| {
            let answers = &answers;
            answers.set(answers.get() + 1);
            let dead = answers.get() > last;
            async move {
                sleep(round_trip).await;
                if dead {
                    std::future::pending::<()>().await;
                }
                true
            }
        };
        assert!(carry(|| connect(u32::MAX)).await.is_ok());
        assert!(answers.get() >= 30, "{}", answers.get());

        answers.set(0);
        let started = Instant::now();
        assert!(carry(|| connect(12)).await.is_err());
        assert!(started.elapsed() < Duration::from_secs(6), "{:?}", started.elapsed());

        assert!(carry(|| async { false }).await.is_err());
    }
}
