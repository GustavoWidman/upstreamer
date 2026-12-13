"""Ladders of offered rates for the mix cells, and the calibration that sets them.

A mix cell (a protocol over a path) climbs a ladder: six offered request rates, each twice the
one before. Every server in the cell climbs the same ladder, so the rungs every server sustains
are equal offered loads and compare directly.

Rates sit on one grid, GRID_BASE * 2^k for integer k. Calibration runs bench/client against its
own sink (`direct`) on each requested (path, protocol), climbing the grid until the client stops
sustaining a rate, in every repetition. The ladder's top rung is the highest grid point the
client sustained in all of them, and the five below halve down from it. A server that sustains
the top rung has a capacity of at least that rung: the client's ceiling censors it.

The ladders live in bench/ladders.json, versioned with the repository, keyed by CPU profile,
path and protocol. A mix run without a ladder for what it is asked refuses, naming the
calibration command, unless it is given explicit rates.
"""

import datetime as dt
import json
import math
import socket
from pathlib import Path

FORMAT = "bench-ladders/1"
RUNGS = 6
GRID_BASE = 1000.0
# Calibration climbs this many grid points above its start at most: 1000 to 1,024,000 req/s.
CALIBRATION_STEPS = 11
NOTES = [
    "Offered request rates for the mix cells, per CPU profile, path and protocol, written by "
    "`bench calibrate`. Each ladder is six rates doubling up to `top`, the highest rate on the "
    "grid 1000 * 2^k that bench/client sustained against its own sink in every calibration "
    "repetition. A server that sustains the top rung is reported as at least that rung.",
    "`floor_p99_ms` is the client's request p99 against its sink at calibration's first rung, the "
    "median over repetitions; `slo_p99_ms` is the request p99 a rung of the cell may reach: 1000 on a "
    "path without delay or loss, twice the floor and at least 1000 on a path with either. A cell whose "
    "entry has none is held to 1000 without delay or loss, and with either each climb takes its first "
    "rung's p99 as the floor.",
]


def grid_floor(rate: float) -> float:
    """The highest grid point at or below `rate`."""
    if rate <= 0:
        raise ValueError(f"rate {rate} is not positive")
    k = math.floor(math.log2(rate / GRID_BASE) + 1e-9)
    return GRID_BASE * 2.0**k


def grid_climb(start: float, steps: int = CALIBRATION_STEPS) -> list[float]:
    """Grid points from `start` (snapped down to the grid) up, `steps` doublings."""
    first = grid_floor(start)
    return [first * 2.0**i for i in range(steps + 1)]


def ladder_from_top(top: float, rungs: int = RUNGS) -> list[float]:
    return [top / 2.0 ** (rungs - 1 - i) for i in range(rungs)]


def client_ceiling(climbs: list[list[tuple[float, bool]]]) -> float | None:
    """The highest rate sustained in every climb, each climb being the (rate, sustained) pairs
    of one repetition in climbing order; a climb counts a rate only if it sustained every rate
    below it too. None when some climb sustained nothing."""
    tops = []
    for climb in climbs:
        top = None
        for rate, ok in climb:
            if not ok:
                break
            top = rate
        if top is None:
            return None
        tops.append(top)
    return min(tops) if tops else None


def default_path(repo: Path) -> Path:
    return repo / "bench" / "ladders.json"


def load(path: Path) -> dict:
    if not path.exists():
        return {"format": FORMAT, "notes": NOTES, "ladders": {}}
    data = json.loads(path.read_text())
    if data.get("format") != FORMAT:
        raise SystemExit(f"{path}: format {data.get('format')!r}, expected {FORMAT!r}")
    return data


def save(path: Path, data: dict) -> None:
    data = {"format": FORMAT, "notes": NOTES, "ladders": data.get("ladders", {})}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    tmp.replace(path)


def entry(data: dict, profile: str, path: str, protocol: str) -> dict | None:
    return data.get("ladders", {}).get(profile, {}).get(path, {}).get(protocol)


def rungs(data: dict, profile: str, path: str, protocol: str) -> list[float] | None:
    e = entry(data, profile, path, protocol)
    return list(e["rungs"]) if e else None


def slo_p99_ms(data: dict, profile: str, path: str, protocol: str) -> float | None:
    """The cell's request p99 limit in ms, None for a cell without a ladder or one written
    before calibration stored a limit."""
    e = entry(data, profile, path, protocol)
    return e.get("slo_p99_ms") if e else None


def put(data: dict, profile: str, path: str, protocol: str, top: float, evidence: dict) -> dict:
    e = {
        "rungs": ladder_from_top(top),
        "top": top,
        "calibrated": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "host": socket.gethostname(),
        **evidence,
    }
    data.setdefault("ladders", {}).setdefault(profile, {}).setdefault(path, {})[protocol] = e
    return e


def missing(data: dict, profile: str, paths: list[str], protocols: list[str]) -> list[tuple[str, str]]:
    return [(p, x) for p in paths for x in protocols if not entry(data, profile, p, x)]


def calibrate_command(profile: str, cells: list[tuple[str, str]]) -> str:
    paths = ",".join(dict.fromkeys(p for p, _ in cells))
    protocols = ",".join(dict.fromkeys(x for _, x in cells))
    return f"nix run .#bench -- calibrate --profile {profile} --paths {paths} --protocols {protocols}"
