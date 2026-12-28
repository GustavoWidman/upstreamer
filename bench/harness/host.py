"""What a session records of the machine it ran on, read from the machine itself."""

import gzip
import os
import platform
import re
import socket
from pathlib import Path


def _read(path: Path) -> str:
    try:
        return path.read_text()
    except OSError:
        return ""


def _clears_heap(root: Path, release: str) -> bool | None:
    """Whether the kernel zeroes every page and slab object it allocates (init_on_alloc): what
    its command line says, else its build's default; None when neither can be read."""
    if said := re.findall(r"\binit_on_alloc=(\S+)", _read(root / "proc/cmdline")):
        return said[-1].lower() in ("1", "y", "yes", "on", "true")
    config = _read(root / f"boot/config-{release}")
    if not config:
        try:
            config = gzip.decompress((root / "proc/config.gz").read_bytes()).decode()
        except OSError:
            return None
    return "CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y" in config.splitlines()


def describe(root: Path = Path("/"), release: str | None = None) -> dict:
    release = release or platform.release()
    cpu = re.search(r"^model name\s*:\s*(.+)$", _read(root / "proc/cpuinfo"), re.M)
    system = re.search(r'^PRETTY_NAME="?([^"\n]+)', _read(root / "etc/os-release"), re.M)
    governors = {_read(f).strip() for f in (root / "sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_governor")}
    return {
        "hostname": socket.gethostname(),
        "kernel": release,
        "system": system and system[1],
        "cpu": cpu and cpu[1].strip(),
        "nproc": os.cpu_count(),
        "governors": sorted(governors),
        "clears_heap": _clears_heap(root, release),
    }
