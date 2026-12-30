use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use serde_json::{Value, json};

use crate::sys;

const MAX: usize = 300;

thread_local! {
    static LIMIT_US: Cell<u64> = const { Cell::new(0) };
    static BASE: Cell<Option<Instant>> = const { Cell::new(None) };
    static PHASE: Cell<&'static str> = const { Cell::new("") };
    static STALLS: RefCell<Vec<Value>> = const { RefCell::new(Vec::new()) };
}

pub fn enable(limit_us: u64, base: Instant) {
    LIMIT_US.with(|l| l.set(limit_us));
    BASE.with(|b| b.set(Some(base)));
}

pub fn phase(name: &'static str) {
    PHASE.with(|p| p.set(name));
}

pub fn take() -> Vec<Value> {
    STALLS.with(|s| std::mem::take(&mut *s.borrow_mut()))
}

fn at_ms(t: Instant) -> f64 {
    BASE.with(|b| b.get())
        .map(|b| (t.saturating_duration_since(b)).as_secs_f64() * 1e3)
        .unwrap_or(0.0)
}

fn push(v: Value) {
    STALLS.with(|s| {
        let mut s = s.borrow_mut();
        if s.len() < MAX {
            s.push(v);
        }
    });
}

pub fn wake(due: Instant, lag_us: u64) {
    if LIMIT_US.with(|l| l.get()) > 0 && lag_us >= LIMIT_US.with(|l| l.get()) {
        push(json!({"kind": "wake", "at_ms": at_ms(due), "lag_us": lag_us}));
    }
}

pub struct Watched<F> {
    label: &'static str,
    fut: Pin<Box<F>>,
}

pub fn watch<F: Future>(label: &'static str, fut: F) -> Watched<F> {
    Watched {
        label,
        fut: Box::pin(fut),
    }
}

impl<F: Future> Future for Watched<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let me = self.get_mut();
        let limit = LIMIT_US.with(|l| l.get());
        if limit == 0 {
            return me.fut.as_mut().poll(cx);
        }
        phase(me.label);
        let t0 = Instant::now();
        let s0 = sys::thread_usage();
        let out = me.fut.as_mut().poll(cx);
        let wall = t0.elapsed().as_micros() as u64;
        if wall >= limit {
            let s1 = sys::thread_usage();
            push(json!({
                "kind": "poll",
                "at_ms": at_ms(t0),
                "task": me.label,
                "phase": PHASE.with(|p| p.get()),
                "wall_us": wall,
                "cpu_us": s1.cpu_us.saturating_sub(s0.cpu_us),
                "voluntary_switches": s1.voluntary - s0.voluntary,
                "involuntary_switches": s1.involuntary - s0.involuntary,
            }));
        }
        out
    }
}
