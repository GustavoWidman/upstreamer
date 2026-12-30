use crate::exchange::Exchange;
use crate::plan::{LimitPlan, LimitSpec, Plan};
use crate::runtime::monotonic_nanos;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub(crate) struct Limiters {
    tables: Box<[Arc<Table>]>,
}

pub(crate) struct Table {
    lines: Box<[Line]>,
    mask: u64,
    seed: u64,
    origin: u64,
    shift: u32,
    pub evictions: AtomicU64,
}

#[repr(align(64))]
struct Line([AtomicU64; SLOTS]);

const SLOTS: usize = 8;
const TAT_BITS: u32 = 40;
const TAT_MASK: u64 = (1 << TAT_BITS) - 1;
const FP_MASK: u64 = (1 << 24) - 1;
const NS_TO_UNIT: u128 = (1u128 << 91) / 1_000_000_000;
const MIX: u64 = 0x9E37_79B9_7F4A_7C15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admit {
    Yes,
    Wait(u32),
}

impl Limiters {
    pub fn carry(plan: &Plan, previous: Option<(&Plan, &Limiters)>) -> Arc<Limiters> {
        let mut taken = vec![false; previous.map_or(0, |(p, _)| p.limits.len())];
        let tables = plan
            .limits
            .iter()
            .map(|spec| {
                let kept = previous.and_then(|(old, limiters)| {
                    let at = old
                        .limits
                        .iter()
                        .zip(&taken)
                        .position(|(s, &taken)| !taken && s == spec)?;
                    taken[at] = true;
                    limiters.tables.get(at).cloned()
                });
                kept.unwrap_or_else(|| Arc::new(Table::new(spec)))
            })
            .collect();
        Arc::new(Limiters { tables })
    }

    pub fn admit(&self, limit: &LimitPlan, ex: &mut Exchange) -> Admit {
        let table = &self.tables[usize::from(limit.table.0)];
        let Some(hash) = crate::key::hash(&limit.key, ex, table.seed) else {
            return Admit::Yes;
        };
        table.admit(hash, limit.interval, limit.tolerance)
    }

    pub fn tables(&self) -> &[Arc<Table>] {
        &self.tables
    }
}

impl Table {
    pub fn new(spec: &LimitSpec) -> Table {
        debug_assert!(spec.slots.is_power_of_two() && spec.slots as usize >= SLOTS);
        let lines = (spec.slots as usize / SLOTS).max(1);
        Table {
            lines: (0..lines).map(|_| Line::default()).collect(),
            mask: lines as u64 - 1,
            seed: RandomState::new().hash_one(0x006c_696d_6974_u64),
            origin: monotonic_nanos(),
            shift: 91 - u32::from(spec.unit_shift),
            evictions: AtomicU64::new(0),
        }
    }

    fn admit(&self, hash: u64, interval: u64, tolerance: u64) -> Admit {
        self.admit_with(hash, interval, tolerance, || {
            self.units(monotonic_nanos().saturating_sub(self.origin))
        })
    }

    #[cfg(test)]
    fn admit_at(&self, hash: u64, now: u64, interval: u64, tolerance: u64) -> Admit {
        self.admit_with(hash, interval, tolerance, || now)
    }

    #[inline(always)]
    fn admit_with(
        &self,
        hash: u64,
        interval: u64,
        tolerance: u64,
        clock: impl Fn() -> u64,
    ) -> Admit {
        let mixed = hash.wrapping_mul(MIX);
        let line = &self.lines[((mixed >> 32) & self.mask) as usize];
        let fingerprint = (mixed >> 8) & FP_MASK;
        let reach = 2 * (tolerance + interval) as i64;
        loop {
            let mut words = [0u64; SLOTS];
            for (word, slot) in words.iter_mut().zip(&line.0) {
                *word = slot.load(Relaxed);
            }
            let now = clock();
            let live = |word: u64| Some(ahead(word, now)).filter(|&a| a > 0 && a <= reach);
            let (slot, held, evicts) =
                match words.iter().position(|&w| w >> TAT_BITS == fingerprint) {
                    Some(i) => (i, live(words[i]).unwrap_or(0), false),
                    None => {
                        let mut free = None;
                        let mut oldest: Option<(usize, i64)> = None;
                        for (i, &word) in words.iter().enumerate() {
                            match live(word) {
                                None => free = free.or(Some(i)),
                                Some(ahead) if oldest.is_none_or(|(_, least)| ahead < least) => {
                                    oldest = Some((i, ahead))
                                }
                                Some(_) => {}
                            }
                        }
                        match (free, oldest) {
                            (Some(i), _) => (i, 0, false),
                            (None, Some((i, _))) => (i, 0, true),
                            (None, None) => unreachable!("a line has slots"),
                        }
                    }
                };
            let after = held + interval as i64;
            if after > tolerance as i64 {
                let excess = (after - tolerance as i64) as u64;
                let seconds = excess.div_ceil(1 << self.unit_shift());
                return Admit::Wait(seconds.clamp(1, u64::from(u32::MAX)) as u32);
            }
            let word = fingerprint << TAT_BITS | (now.wrapping_add(after as u64) & TAT_MASK);
            if line.0[slot]
                .compare_exchange_weak(words[slot], word, Relaxed, Relaxed)
                .is_ok()
            {
                if evicts {
                    self.evictions.fetch_add(1, Relaxed);
                }
                return Admit::Yes;
            }
        }
    }

    fn units(&self, nanos: u64) -> u64 {
        ((u128::from(nanos) * NS_TO_UNIT) >> self.shift) as u64 & TAT_MASK
    }

    fn unit_shift(&self) -> u32 {
        91 - self.shift
    }
}

fn ahead(word: u64, now: u64) -> i64 {
    ((word.wrapping_sub(now) & TAT_MASK) << (64 - TAT_BITS)) as i64 >> (64 - TAT_BITS)
}

impl Default for Line {
    fn default() -> Line {
        Line(std::array::from_fn(|_| AtomicU64::new(0)))
    }
}

#[cfg(feature = "internals")]
pub mod bench {
    use super::*;
    use crate::exchange::{ConnInfo, Proto, Scheme};
    use crate::plan::{KeyPlan, LimitId, ListenerKey, ListenerKind, RouteSlot};
    use std::net::{IpAddr, Ipv4Addr};

    pub struct Fixture {
        limiters: Arc<Limiters>,
        plan: Arc<LimitPlan>,
    }

    #[derive(Clone, Copy)]
    pub enum Key {
        PerClient,
        Constant,
    }

    pub struct Lane {
        limiters: Arc<Limiters>,
        plan: Arc<LimitPlan>,
        ex: Exchange,
    }

    impl Fixture {
        pub fn new(key: Key) -> Fixture {
            let spec = LimitSpec {
                site: "bench".into(),
                step: "/limit".into(),
                key: "".into(),
                slots: match key {
                    Key::PerClient => 65536,
                    Key::Constant => 8,
                },
                unit_shift: 20,
            };
            let interval = 1;
            let plan = Arc::new(LimitPlan {
                table: LimitId(0),
                key: match key {
                    Key::PerClient => KeyPlan::RemoteHost,
                    Key::Constant => KeyPlan::Const(crate::key::constant(b"all")),
                },
                interval,
                tolerance: interval * u64::from(u32::MAX),
                route: RouteSlot(0),
            });
            let limiters = Arc::new(Limiters {
                tables: Box::new([Arc::new(Table::new(&spec))]),
            });
            Fixture { limiters, plan }
        }

        pub fn lane(&self) -> Lane {
            let conn = ConnInfo {
                remote: "192.0.2.1:5000".parse().unwrap(),
                scheme: Scheme::Http,
                proto: Proto::H1,
                listener: ListenerKey {
                    addr: "0.0.0.0:80".parse().unwrap(),
                    kind: ListenerKind::Http,
                },
            };
            Lane {
                limiters: self.limiters.clone(),
                plan: self.plan.clone(),
                ex: Exchange::new(conn, 0),
            }
        }
    }

    impl Lane {
        pub fn admit(&mut self, client: u32) -> bool {
            self.ex.client = IpAddr::V4(Ipv4Addr::from(client));
            self.limiters.admit(&self.plan, &mut self.ex) == Admit::Yes
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange::{ConnInfo, Proto, Scheme};
    use crate::plan::{Action, KeyPlan, LimitId, ListenerKey, ListenerKind, RouteSlot};
    use proptest::prelude::*;
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    fn spec(slots: u32, unit_shift: u8) -> LimitSpec {
        LimitSpec {
            site: "a".into(),
            step: "/sites/0/routes/0/limit".into(),
            key: "{remote_net}".into(),
            slots,
            unit_shift,
        }
    }

    fn exchange(client: &str) -> Exchange {
        let conn = ConnInfo {
            remote: "192.0.2.1:5000".parse().unwrap(),
            scheme: Scheme::Http,
            proto: Proto::H1,
            listener: ListenerKey {
                addr: "0.0.0.0:80".parse().unwrap(),
                kind: ListenerKind::Http,
            },
        };
        let mut ex = Exchange::new(conn, 0);
        ex.client = client.parse().unwrap();
        ex.req
            .set_line(b"GET", b"/", crate::msg::Version::Http11)
            .unwrap();
        ex
    }

    fn colliding(table: &Table, n: usize) -> Vec<u64> {
        let place = |hash: u64| {
            let mixed = hash.wrapping_mul(MIX);
            ((mixed >> 32) & table.mask, (mixed >> 8) & FP_MASK)
        };
        let mut found: Vec<(u64, u64)> = Vec::new();
        for hash in 0u64.. {
            let (line, fp) = place(hash);
            if line == 0 && found.iter().all(|&(_, f)| f != fp) {
                found.push((hash, fp));
                if found.len() == n {
                    break;
                }
            }
        }
        found.into_iter().map(|(h, _)| h).collect()
    }

    struct Reference {
        tats: HashMap<u64, f64>,
        interval: f64,
        tolerance: f64,
        unit: f64,
    }

    impl Reference {
        fn admit(&mut self, key: u64, now: f64) -> Admit {
            let tat = self.tats.get(&key).copied().unwrap_or(f64::MIN).max(now);
            let after = tat + self.interval;
            if after - now > self.tolerance {
                let wait = ((after - now - self.tolerance) / self.unit).ceil().max(1.0);
                return Admit::Wait(wait as u32);
            }
            self.tats.insert(key, after);
            Admit::Yes
        }
    }

    proptest! {
        #[test]
        fn admission_matches_the_reference_gcra(
            interval in 1u64..5000,
            burst in 1u64..20,
            unit_shift in 0u8..30,
            start in 0u64..1 << 41,
            arrivals in prop::collection::vec((0u64..4, prop_oneof![
                9 => 0u64..3000,
                1 => 0u64..1 << 34,
            ]), 1..200),
        ) {
            let table = Table::new(&spec(64, unit_shift));
            let hashes = colliding(&table, 4);
            let tolerance = interval * burst;
            let mut reference = Reference {
                tats: HashMap::new(),
                interval: interval as f64,
                tolerance: tolerance as f64,
                unit: f64::from(1u32 << unit_shift),
            };
            let mut now = start;
            for (key, gap) in arrivals {
                now += gap;
                let want = reference.admit(key, now as f64);
                let got = table.admit_at(hashes[key as usize], now & TAT_MASK, interval, tolerance);
                prop_assert_eq!(got, want, "key {} at {}", key, now);
            }
            prop_assert_eq!(table.evictions.load(Relaxed), 0);
        }
    }

    #[test]
    fn a_burst_of_two_at_one_a_second_refuses_the_third_for_a_second() {
        let table = Table::new(&spec(8, 10));
        let (interval, tolerance) = (1024, 2048);
        let h = 7;
        assert_eq!(table.admit_at(h, 0, interval, tolerance), Admit::Yes);
        assert_eq!(table.admit_at(h, 0, interval, tolerance), Admit::Yes);
        assert_eq!(table.admit_at(h, 0, interval, tolerance), Admit::Wait(1));
        assert_eq!(
            table.admit_at(h, 500, interval, tolerance),
            Admit::Wait(1),
            "half a second later it still waits for the rest of the interval"
        );
        assert_eq!(table.admit_at(h, 1024, interval, tolerance), Admit::Yes);
        assert_eq!(table.admit_at(h, 1024, interval, tolerance), Admit::Wait(1));
        assert_eq!(
            table.admit_at(h, 1024 + 5 * 1024, interval, tolerance),
            Admit::Yes,
            "idle time refills the bucket"
        );
    }

    #[test]
    fn a_long_wait_is_reported_in_whole_seconds_rounded_up() {
        let table = Table::new(&spec(8, 10));
        let (interval, tolerance) = (60 * 1024, 60 * 1024);
        assert_eq!(table.admit_at(3, 0, interval, tolerance), Admit::Yes);
        assert_eq!(table.admit_at(3, 0, interval, tolerance), Admit::Wait(60));
        assert_eq!(
            table.admit_at(3, 1024 * 20 + 1, interval, tolerance),
            Admit::Wait(40)
        );
    }

    #[test]
    fn a_refusal_changes_nothing() {
        let table = Table::new(&spec(8, 10));
        let (interval, tolerance) = (1024, 1024);
        assert_eq!(table.admit_at(1, 0, interval, tolerance), Admit::Yes);
        for _ in 0..1000 {
            assert_eq!(table.admit_at(1, 100, interval, tolerance), Admit::Wait(1));
        }
        assert_eq!(
            table.admit_at(1, 1024, interval, tolerance),
            Admit::Yes,
            "hammering did not push the next admission back"
        );
    }

    #[test]
    fn a_slot_idle_for_longer_than_the_clock_wraps_is_a_full_bucket() {
        let table = Table::new(&spec(8, 10));
        let (interval, tolerance) = (1024, 4096);
        for _ in 0..4 {
            assert_eq!(table.admit_at(9, 10, interval, tolerance), Admit::Yes);
        }
        assert_eq!(table.admit_at(9, 10, interval, tolerance), Admit::Wait(1));
        let later = (10 + (1 << 39) + 100) & TAT_MASK;
        let mut admitted = 0;
        while table.admit_at(9, later, interval, tolerance) == Admit::Yes {
            admitted += 1;
        }
        assert_eq!(admitted, 4, "a full bucket");
    }

    #[test]
    fn the_smallest_tat_is_replaced_when_every_slot_of_a_line_is_live() {
        let table = Table::new(&spec(8, 10));
        let keys = colliding(&table, 9);
        let (interval, tolerance) = (1000, 2000);
        for (i, &key) in keys[..8].iter().enumerate() {
            assert_eq!(
                table.admit_at(key, 10 + i as u64, interval, tolerance),
                Admit::Yes
            );
        }
        assert_eq!(table.evictions.load(Relaxed), 0);
        let fingerprints = |table: &Table| -> Vec<u64> {
            table.lines[0]
                .0
                .iter()
                .map(|s| s.load(Relaxed) >> TAT_BITS)
                .collect()
        };
        let before = fingerprints(&table);
        assert_eq!(table.admit_at(keys[8], 30, interval, tolerance), Admit::Yes);
        assert_eq!(table.evictions.load(Relaxed), 1);
        let after = fingerprints(&table);
        let changed: Vec<usize> = (0..8).filter(|&i| before[i] != after[i]).collect();
        assert_eq!(
            changed.len(),
            1,
            "one slot changed: {before:?} -> {after:?}"
        );
        assert!(
            !after.contains(&before[changed[0]]),
            "the replaced key is gone from the line"
        );
        assert_eq!(
            table.admit_at(keys[0], 31, interval, tolerance),
            Admit::Yes,
            "the evicted key starts with a full bucket"
        );
        assert_eq!(table.admit_at(keys[0], 31, interval, tolerance), Admit::Yes);
        assert_eq!(
            table.admit_at(keys[7], 31, interval, tolerance),
            Admit::Yes,
            "a kept key used one of its two"
        );
        assert_eq!(
            table.admit_at(keys[7], 31, interval, tolerance),
            Admit::Wait(1),
            "and has one left"
        );
    }

    #[test]
    fn stale_slots_are_taken_before_live_ones_are_evicted() {
        let table = Table::new(&spec(8, 10));
        let keys = colliding(&table, 10);
        let (interval, tolerance) = (1000, 2000);
        for (i, &key) in keys[..8].iter().enumerate() {
            table.admit_at(key, 10 + i as u64, interval, tolerance);
        }
        for &key in &keys[8..] {
            assert_eq!(
                table.admit_at(key, 100_000, interval, tolerance),
                Admit::Yes
            );
        }
        assert_eq!(table.evictions.load(Relaxed), 0);
    }

    struct Hammered {
        admitted: u64,
        end: u64,
        away: Vec<(u64, u64)>,
    }

    fn all_away(threads: &[&Hammered], from: u64, to: u64) -> u64 {
        let mut edges: Vec<(u64, i32)> = threads
            .iter()
            .flat_map(|t| &t.away)
            .map(|&(a, b)| (a.clamp(from, to), b.clamp(from, to)))
            .flat_map(|(a, b)| [(a, 1), (b, -1)])
            .collect();
        edges.sort_unstable();
        let (mut away, mut depth, mut since) = (0, 0, 0);
        for (at, step) in edges {
            if depth == threads.len() as i32 {
                away += at - since;
            }
            depth += step;
            since = at;
        }
        away
    }

    fn hammer(keys: Vec<u64>, rate_per_second: u64, burst: u64, run: Duration) {
        let _quiet = crate::runtime::testing::disruptive_section();
        let unit_shift = 30;
        let interval = ((1u64 << unit_shift) + rate_per_second / 2) / rate_per_second;
        let tolerance = interval * burst;
        let interval_nanos = (interval * 1_000_000_000) >> unit_shift;
        let table = Table::new(&spec(64, unit_shift));
        let start = monotonic_nanos();
        let deadline = start + run.as_nanos() as u64;
        let hammered: Vec<Hammered> = std::thread::scope(|scope| {
            let handles: Vec<_> = keys
                .iter()
                .map(|&key| {
                    let table = &table;
                    scope.spawn(move || {
                        let (mut admitted, mut away, mut last) = (0, Vec::new(), start);
                        loop {
                            let now = monotonic_nanos();
                            if now - last > interval_nanos {
                                away.push((last, now));
                            }
                            if now >= deadline {
                                return Hammered {
                                    admitted,
                                    end: now,
                                    away,
                                };
                            }
                            if table.admit(key, interval, tolerance) == Admit::Yes {
                                admitted += 1;
                            }
                            last = now;
                        }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let units = |nanos: u64| table.units(nanos - table.origin);
        let mut seen = Vec::new();
        for key in &keys {
            if seen.contains(key) {
                continue;
            }
            seen.push(*key);
            let threads: Vec<&Hammered> = keys
                .iter()
                .zip(&hammered)
                .filter(|&(k, _)| k == key)
                .map(|(_, h)| h)
                .collect();
            let total: u64 = threads.iter().map(|t| t.admitted).sum();
            let end = threads.iter().map(|t| t.end).max().unwrap();
            let allowed = burst + (units(end) - units(start)) / interval;
            assert!(total <= allowed, "{total} admitted, allowed {allowed}");
            let asked = deadline - start - all_away(&threads, start, deadline);
            let expected = burst + table.units(asked) / interval;
            assert!(
                total + 2 >= expected,
                "{total} admitted, expected {expected} for {asked} ns of requests"
            );
        }
    }

    #[test]
    fn four_threads_on_one_key_get_the_burst_plus_the_rate_and_no_more() {
        let table = Table::new(&spec(64, 24));
        let key = colliding(&table, 1)[0];
        hammer(vec![key; 4], 100, 20, Duration::from_secs(2));
    }

    #[test]
    fn four_threads_on_one_key_at_a_high_rate_lose_and_double_no_admission() {
        let table = Table::new(&spec(64, 24));
        let key = colliding(&table, 1)[0];
        hammer(vec![key; 4], 20_000, 2_000, Duration::from_secs(2));
    }

    #[test]
    fn four_clients_on_four_threads_each_get_their_own_allowance() {
        let table = Table::new(&spec(64, 24));
        let keys = colliding(&table, 4);
        hammer(keys, 100, 20, Duration::from_secs(2));
    }

    #[test]
    fn four_threads_on_one_key_within_its_burst_are_all_admitted() {
        let _quiet = crate::runtime::testing::disruptive_section();
        let table = Table::new(&spec(64, 24));
        let key = colliding(&table, 1)[0];
        let (threads, each) = (4, 500);
        let interval = (1 << 24) / 100;
        let tolerance = interval * threads * each;
        let start = std::sync::Barrier::new(threads as usize);
        let refused: usize = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        (0..each)
                            .filter(|_| table.admit(key, interval, tolerance) != Admit::Yes)
                            .count()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(refused, 0, "requests refused within the burst");
    }

    #[test]
    fn real_time_converts_to_the_tables_unit() {
        for k in [0u8, 10, 24, 38] {
            let table = Table::new(&spec(8, k));
            for seconds in [1u64, 90, 3600] {
                let units = table.units(seconds * 1_000_000_000);
                let want = (u128::from(seconds) << k) as u64 & TAT_MASK;
                let off = ahead(units, want).abs();
                assert!(
                    off <= 1,
                    "{seconds} s is {units} units of 2^-{k} s, wanted {want}"
                );
            }
        }
    }

    #[test]
    fn a_reload_keeps_the_buckets_of_an_unchanged_spec_and_resets_a_changed_one() {
        use crate::runtime::testing::plan_from;
        let plan = |rate: &str, key: &str| {
            plan_from(
                1,
                &serde_json::json!({
                    "version": 1,
                    "sites": [{ "name": "a", "hosts": ["a.example"], "routes": [
                        { "limit": { "rate": rate, "burst": 2, "key": key } },
                        { "limit": { "rate": "1/h", "burst": 1, "key": "{remote_host}" } },
                        { "respond": {} },
                    ]}],
                }),
            )
        };
        fn limit_of(plan: &Plan, i: usize) -> &LimitPlan {
            let Action::Limit(limit) = &plan.sites[0].routes.steps[i].action else {
                panic!("a limit step");
            };
            limit
        }
        let first = plan("1/h", "{header.x-key}");
        let limiters = Limiters::carry(&first, None);
        let (a, b) = (limit_of(&first, 0), limit_of(&first, 1));
        let mut ex = exchange("192.0.2.9");
        ex.req.push_field(b"X-Key", b"k");
        assert_eq!(limiters.admit(a, &mut ex), Admit::Yes);
        assert_eq!(limiters.admit(a, &mut ex), Admit::Yes);
        assert_eq!(limiters.admit(a, &mut ex), Admit::Wait(3600));
        assert_eq!(limiters.admit(b, &mut ex), Admit::Yes);
        assert_eq!(limiters.admit(b, &mut ex), Admit::Wait(3600));

        let same = plan("1/h", "{header.x-key}");
        let carried = Limiters::carry(&same, Some((&first, &limiters)));
        assert!(Arc::ptr_eq(&carried.tables()[0], &limiters.tables()[0]));
        assert!(Arc::ptr_eq(&carried.tables()[1], &limiters.tables()[1]));
        let (a, b) = (limit_of(&same, 0), limit_of(&same, 1));
        assert!(
            matches!(carried.admit(a, &mut ex), Admit::Wait(_)),
            "the bucket was still empty after the reload"
        );
        assert!(matches!(carried.admit(b, &mut ex), Admit::Wait(_)));

        let other_key = plan("1/h", "{header.x-other}");
        let reset = Limiters::carry(&other_key, Some((&first, &limiters)));
        assert!(!Arc::ptr_eq(&reset.tables()[0], &limiters.tables()[0]));
        assert!(Arc::ptr_eq(&reset.tables()[1], &limiters.tables()[1]));
        let mut ex = exchange("192.0.2.9");
        ex.req.push_field(b"X-Other", b"k");
        assert_eq!(reset.admit(limit_of(&other_key, 0), &mut ex), Admit::Yes);

        let other_unit = plan("5/s", "{header.x-key}");
        let reset = Limiters::carry(&other_unit, Some((&first, &limiters)));
        assert!(
            !Arc::ptr_eq(&reset.tables()[0], &limiters.tables()[0]),
            "a table in another time unit cannot read the old arrival times"
        );
    }

    #[test]
    fn a_request_without_a_key_is_admitted_and_costs_no_one() {
        let limiters = Limiters {
            tables: Box::new([Arc::new(Table::new(&spec(8, 10)))]),
        };
        let mut vars = Vec::new();
        let mut scope = crate::plan::template::Scope {
            vars: &mut vars,
            captures: crate::plan::template::Captures::Unavailable,
            in_error_route: false,
            uses_captures: false,
            reads: Vec::new(),
        };
        let key = KeyPlan::Template(
            crate::plan::template::Template::parse("{header.x-key}", &mut scope).unwrap(),
        );
        let limit = LimitPlan {
            table: LimitId(0),
            key,
            interval: 1024,
            tolerance: 1024,
            route: RouteSlot(0),
        };
        let mut ex = exchange("192.0.2.1");
        for _ in 0..10 {
            assert_eq!(limiters.admit(&limit, &mut ex), Admit::Yes);
        }
    }

    #[test]
    fn remote_net_groups_an_ipv6_64_and_keeps_addresses_of_other_networks_apart() {
        let limiters = Limiters {
            tables: Box::new([Arc::new(Table::new(&spec(64, 10)))]),
        };
        let limit = LimitPlan {
            table: LimitId(0),
            key: KeyPlan::RemoteNet,
            interval: 3600 * 1024,
            tolerance: 3600 * 1024,
            route: RouteSlot(0),
        };
        let admit = |client: &str| limiters.admit(&limit, &mut exchange(client));
        assert_eq!(admit("2001:db8:1:2::1"), Admit::Yes);
        assert_eq!(
            admit("2001:db8:1:2:ffff:ffff:ffff:ffff"),
            Admit::Wait(3600),
            "another address of the same /64 shares the bucket"
        );
        assert_eq!(
            admit("2001:db8:1:3::1"),
            Admit::Yes,
            "the next /64 does not"
        );
        assert_eq!(admit("192.0.2.1"), Admit::Yes);
        assert_eq!(
            admit("192.0.2.2"),
            Admit::Yes,
            "IPv4 hosts have a bucket each"
        );
        assert_eq!(admit("192.0.2.1"), Admit::Wait(3600));
    }

    #[test]
    fn a_limited_request_allocates_nothing_after_warm_up() {
        use crate::runtime::testing::{
            connect, counted_section_after, free_addr, plan_from, read_response, served,
        };
        use crate::runtime::{Generation, allowed_cpus, spawn_workers, stop};
        use std::io::Write;
        let listen = free_addr();
        let plan = plan_from(
            1,
            &serde_json::json!({
                "version": 1,
                "listen": { "http": [listen], "https": [] },
                "sites": [{
                    "name": "limited",
                    "hosts": ["*"],
                    "routes": [
                        { "limit": { "rate": "1/h", "burst": 1, "key": "{header.x-client}" } },
                        { "respond": { "body": "ok" } },
                    ],
                    "errors": [{ "status": [429], "routes": [
                        { "respond": { "status": 429, "body": "slow down {err.retry_after}" } },
                    ]}],
                }],
            }),
        );
        let generation = Arc::new(Generation::standalone(plan, None, Arc::default()));
        let workers = spawn_workers(&[allowed_cpus()[0]], generation).unwrap();
        let mut conn = connect(listen);
        let mut request = || {
            conn.write_all(b"GET / HTTP/1.1\r\nHost: test\r\nX-Client: 203.0.113.7\r\n\r\n")
                .unwrap();
            read_response(&mut conn).unwrap()
        };
        let (head, _) = request();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        for _ in 0..2_000 {
            let (head, body) = request();
            assert!(head.starts_with("HTTP/1.1 429 "), "{head}");
            assert!(head.contains("\r\nretry-after: "), "{head}");
            assert!(body.starts_with(b"slow down "), "{body:?}");
        }
        let counted = counted_section_after(|| {
            request();
        });
        let before = served(listen.port(), 0).allocations;
        let requests = 20_000;
        for _ in 0..requests {
            request();
        }
        let after = served(listen.port(), 0).allocations;
        drop(counted);
        stop(workers, Instant::now());
        println!(
            "core thread allocations over {requests} limited keep-alive requests: {}",
            after - before
        );
        assert_eq!(after - before, 0, "allocations on the core thread");
    }
}
