"""Runs a program that has to share its CPUs: `python3 burn.py SHARE CPUS PROGRAM ARG...`

A child on each of the CPUs spins for SHARE of every 10 ms, by its own CPU clock, so it takes
that much whatever else wants to run. This process then becomes the program, and the children
end with it. What the program can do on the same CPUs falls by a known part, which is what a
benchmark that measures it must show.
"""

import ctypes
import os
import signal
import sys
import time

PERIOD_S = 0.010
PR_SET_PDEATHSIG = 1


def spin(share: float, cpu: int, parent: int) -> None:
    ctypes.CDLL(None).prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
    if os.getppid() != parent:  # it ended before the line above
        return
    os.sched_setaffinity(0, {cpu})
    start, period = time.monotonic(), 0
    while True:
        period += 1
        while time.process_time() < share * PERIOD_S * period:
            pass
        time.sleep(max(0.0, start + PERIOD_S * period - time.monotonic()))


def main(share: float, cpus: list[int], argv: list[str]) -> None:
    parent = os.getpid()
    for cpu in cpus:
        if os.fork() == 0:
            spin(share, cpu, parent)
            os._exit(0)
    os.execv(argv[0], argv)


if __name__ == "__main__":
    main(float(sys.argv[1]), [int(c) for c in sys.argv[2].split(",")], sys.argv[3:])
