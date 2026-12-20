//! Сравнение очереди контрольных TLS-соединений с функциями R2O.
//! В выборке каждой паре «имя, семейство» соответствуют два адреса и один профиль.
use super::*;

mod reference {
    #![allow(dead_code)]
    use super::*;
    const R2O_DISCOVERY_TASK_LIFETIME: Duration = RETAIN;
    const R2O_DISCOVERY_TASK_CAPACITY: usize = 64;
    type R2oDiscoveryTaskKey = (String, u8, bool);
    fn r2o_discovery_transport(t: &Target) -> u8 {
        t.transport
    }
    fn r2o_discovery_task_key(t: &Target) -> R2oDiscoveryTaskKey {
        (t.host.clone(), t.transport, t.endpoint.is_ipv6())
    }
    fn r2o_discovery_matches_task_key(t: &Target, k: &R2oDiscoveryTaskKey) -> bool {
        t.host == k.0 && t.transport == k.1 && t.endpoint.is_ipv6() == k.2
    }
    #[derive(Default)]
    pub(super) struct Queue {
        entries: Vec<R2oDiscoveryQueueEntry>,
        event_sequence: u64,
        catalog_generation: u64,
    }
    struct R2oDiscoveryQueueEntry {
        target: Target,
        trigger_planned: bool,
        queued_at: Instant,
        queued_event: u64,
        hot_event: u64,
    }
    impl R2oDiscoveryQueueEntry {
        fn new(
            target: Target,
            trigger_planned: bool,
            queued_at: Instant,
            queued_event: u64,
            hot_event: u64,
            _generation: u64,
        ) -> Self {
            Self {
                target,
                trigger_planned,
                queued_at,
                queued_event,
                hot_event,
            }
        }
    }
    impl Queue {
        pub(super) fn expire(&mut self, now: Instant) -> usize {
            self.r2o_expire(now).len()
        }
        pub(super) fn push(&mut self, t: Target, now: Instant) {
            self.enqueue_with_planned(t, now, false);
        }
        pub(super) fn take(&mut self, now: Instant) -> Option<Target> {
            self.pop(now).1
        }
    }
    pub(super) struct Original(R2oAdaptiveLimit);
    impl Original {
        pub(super) fn new() -> Self {
            Self(R2oAdaptiveLimit::new(64))
        }
        pub(super) fn mark(&mut self, active: usize) {
            self.0.r2o_mark_slot_demand(active, true)
        }
        pub(super) fn step(&mut self, ms: u64, r: CheckResources, a: usize, q: usize) -> usize {
            let cpu = r.cpu.map(|(busy, total)| R2oCpuCounters {
                busy,
                total,
                iowait: 0,
            });
            let memory = r.memory_kb.map(|(total_kb, available_kb)| R2oMemoryStats {
                total_kb,
                available_kb,
            });
            self.0.r2o_sample(
                ms,
                R2oResourceReading {
                    cpu,
                    memory,
                    ..Default::default()
                },
                a,
                q,
            );
            self.0.limit()
        }
    }
    include!("scheduler_reference.rs");
}

#[test]
fn parity_scheduler_queue() {
    let mut ours = Followup::default();
    let mut original = reference::Queue::default();
    let mut at = Instant::now();
    let mut expired = 0;
    let mut popped = 0;
    let mut rng = 9237u64;
    for i in 0..8192 {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let id = (rng >> 32) % 96 + 1;
        // В пределах одного семейства повторное имя может указывать на другой IP.
        let address = id + ((rng >> 50) & 1) * 96;
        let endpoint = if id % 2 == 0 {
            format!("[2001:db8::{address}]:443")
        } else {
            format!("192.0.2.{address}:443")
        };
        let t = Target {
            network: "A".into(),
            interface: 1,
            endpoint: endpoint.parse().unwrap(),
            host: format!("n{id}.example"),
            transport: 6,
            shape: 1,
            profile: 1,
            backend: 1,
            prefix: false,
        };
        let delay = match i % 1024 {
            0 => 30001,
            1..=200 => 0,
            201 => 15000,
            202 => 15000,
            _ => rng % 480,
        };
        at += Duration::from_millis(delay);
        expired += original.expire(at);
        original.push(t.clone(), at);
        ours.enqueue(Check {
            target: t,
            recipe: Recipe::Direct,
            at,
            generation: 0,
            ticket: 0,
            request: i + 1,
        });
        assert_eq!(expired as u64, ours.expired, "шаг {i}");
        if i % 1024 > 200 && (rng >> 48) % 3 == 0 {
            assert_eq!(
                ours.pop(at).map(|q| q.check.target),
                original.take(at),
                "шаг {i}"
            );
            popped += 1;
        }
    }
    while !ours.queue.is_empty() {
        assert_eq!(ours.pop(at).map(|q| q.check.target), original.take(at));
    }
    assert!(original.take(at).is_none());
    assert!(ours.deferred > 0 && expired > 0 && popped > 0);
    eprintln!(
        "Очередь TLS, событий 8192, выборов до опустошения {popped}, истекло {expired}, переполнение {}",
        ours.deferred
    );
}

#[test]
fn parity_scheduler_limits() {
    let mut ours = limit::Gate::default();
    let mut original = reference::Original::new();
    let base = Instant::now();
    let (mut busy, mut total) = (0, 0);
    let mut highest = 0;
    let mut lowest = 64;
    for i in 0u64..8192 {
        let ms = i * 1000;
        let now = base + Duration::from_millis(ms);
        let a = if i % 7 == 0 { 0 } else { ours.limit() };
        let q = usize::from(i % 5 > 0);
        let available = match i % 173 {
            100 => 16383,
            101 => 16384,
            102 => 18000,
            103 => 24000,
            _ => 640000,
        };
        busy += match i % 173 {
            105..=119 => 85,
            120..=127 => 79,
            128..=131 => 61,
            132..=140 => 60,
            _ => i % 58,
        };
        total += 100;
        let reading = CheckResources {
            cpu: (i % 173 != 149).then_some((busy, total)),
            memory_kb: (i % 173 != 157).then_some((1000000, available)),
        };
        if i % 3 == 0 {
            let slots = ours.limit();
            original.mark(slots);
            assert!(!ours.ready(now, slots));
        }
        let limit = original.step(ms, reading, a, q);
        ours.sample(now, reading, a, q);
        assert_eq!(ours.limit(), limit, "шаг {i}");
        highest = highest.max(limit);
        lowest = lowest.min(limit);
    }
    eprintln!("Лимит TLS, окон 8192, минимум {lowest}, максимум {highest}");
    assert_eq!((lowest, highest), (1, 64));
}
