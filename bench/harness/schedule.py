"""When a run may start: the deadline a session must end by, and how long each kind of run takes.

The bench host is powered off at a fixed time each night, so a session never starts a run that
could end past its deadline. Each run's estimate is its worst case; a run that would not fit is
not started, the session closes cleanly, and a later invocation with the same results directory
picks up what is missing.
"""

import datetime as dt
import time
from dataclasses import dataclass

# Worst-case seconds per run, by kind; `plan` sums the expected ones.
SERVER_START_S = 4.0
QUIET_GATE_S = 2.0
# One rung: a trace drawn, 3 s settle, 8 s measured, and the drain of the sessions still open
# when the trace ends, which the client waits for up to its --drain (10 s). On a delayed path an
# HTTP/1.1 session of many requests outlasts the window by seconds.
RUNG_S = 11.0
# The load that warms up a server started for a narrowing run (client.WARM_S).
WARM_S = 3.0
RUNG_OVERHEAD_S = 2.0
RUNG_DRAIN_EXPECTED_S = 2.0
RUNG_DRAIN_WORST_S = 10.0
# On a path with delay or loss the client's drain grows by up to 40 round trips, and on a lossy
# one by the time the trace's largest response takes at half the loss-limited rate too
# (client.drain_s). The drain ends when the last session does, and that session is expected to
# move at the full rate, so a rung expects half of it.
RESPONSE_MAX_BYTES = 4 * 2**20
NETCHECK_PATH_S = 90.0
IDLE_RUN_S = 40.0
# Filling a cache and proving it full: two or more passes over a scenario's objects.
CACHE_FILL_S = 10.0


def path_drain_s(path) -> float:
    """The most a path adds to a rung's drain; nothing on a path without delay or loss."""
    return path.transfer_s(RESPONSE_MAX_BYTES) if path is not None else 0.0


def rung_s(worst: bool, path=None) -> float:
    return RUNG_S + RUNG_OVERHEAD_S + drain_s(worst, path)


def drain_s(worst: bool, path=None) -> float:
    return (RUNG_DRAIN_WORST_S if worst else RUNG_DRAIN_EXPECTED_S) + path_drain_s(path) * (1 if worst else 0.5)


def climb_s(rungs: float, worst: bool = True, path=None, narrowing: int = 0) -> float:
    """A climb of `rungs` on one server, then `narrowing` runs, each on a server of its own that
    is warmed up."""
    start = QUIET_GATE_S + SERVER_START_S
    warm = WARM_S + RUNG_OVERHEAD_S + drain_s(worst, path)
    return start + rungs * rung_s(worst, path) + narrowing * (start + warm + rung_s(worst, path))


def micro_s(warmup_s: float, duration_s: float, cached: bool = False) -> float:
    return QUIET_GATE_S + SERVER_START_S + (CACHE_FILL_S if cached else 0.0) + warmup_s + duration_s + 2.0


def parse_deadline(text: str, now: dt.datetime | None = None) -> dt.datetime:
    """`HH:MM` is the next time the host's clock reads that, within 24 hours; an ISO date and
    time (`2026-12-13T06:30`) is that instant in host local time, and may already be past."""
    now = now or dt.datetime.now().astimezone()
    try:
        hh, mm = text.split(":")
        at = now.replace(hour=int(hh), minute=int(mm), second=0, microsecond=0)
    except ValueError:
        try:
            at = dt.datetime.fromisoformat(text)
        except ValueError:
            raise SystemExit(f"--deadline {text!r}: give HH:MM or YYYY-MM-DDTHH:MM (host local time)") from None
        return at if at.tzinfo else at.astimezone()
    return at if at > now else at + dt.timedelta(days=1)


@dataclass
class Gate:
    """Lets a run start only if it ends by the deadline. Once one does not fit, no later run
    starts either, so runs are never reordered around the deadline."""

    deadline: float | None = None  # epoch seconds
    clock: object = time.time
    closed: bool = False

    @classmethod
    def until(cls, deadline: dt.datetime | None) -> "Gate":
        return cls(deadline.timestamp() if deadline else None)

    def remaining(self) -> float:
        return float("inf") if self.deadline is None else self.deadline - self.clock()

    def allows(self, seconds: float) -> bool:
        if not self.closed and self.remaining() < seconds:
            self.closed = True
        return not self.closed

    def quiet_wait(self, seconds: float, limit: float) -> float:
        """How long the quiet gate may wait before a run of `seconds`: `limit`, or less, so the
        run still fits after the wait."""
        return max(0.0, min(limit, self.remaining() - seconds))
