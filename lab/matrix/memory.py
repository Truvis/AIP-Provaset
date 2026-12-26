"""Measures what 10, 20 or 40 machines at rest cost, on the lab machine itself."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from incus import MARK, PATIENCE
from machines import NET, Maker, log
from run import FIRST, KEEP_FREE, available_mb


def _meminfo() -> dict[str, int]:
    return {k: int(v) // 1024 for k, v in re.findall(r"^(\w+):\s+(\d+)", Path("/proc/meminfo").read_text(encoding="utf-8"), re.M)}


def measure(maker: Maker, base: str, counts: list[int]) -> list[dict[str, Any]]:
    """Starts copies of one system step by step. It stops before the lab machine runs short."""
    source, names, out = maker.base(base), [], []
    before = _meminfo()
    out.append({"machines": 0, "available_mb": before["MemAvailable"], "each_mb": None})
    try:
        for number in range(max(counts)):
            if available_mb() < KEEP_FREE:
                log(f"stopped at {number} machines: less than {KEEP_FREE} MB are free")
                break
            name = f"memory-{number + 1}"
            maker.incus.delete(name)
            maker.incus.copy(f"{source}/ready", name, {MARK: "memory"})
            names.append(name)
            maker.incus.push(name, "/etc/lab-address", f"{NET}.{FIRST + number}\n")
            maker._start(name)
            if len(names) == 1:
                maker.sealed(name, f"{NET}.{FIRST}")
            if len(names) in counts:
                time.sleep(20 * PATIENCE)  # what was only needed for the start goes away
                now, group = _meminfo(), [maker.incus.memory(n) for n in names]
                out.append({"machines": len(names), "available_mb": now["MemAvailable"], "each_mb": round((before["MemAvailable"] - now["MemAvailable"]) / len(names), 1),
                            **{f"{k}_mb": round(sum(g[k] for g in group) / len(group), 1) for k in ("processes", "of_it_files", "counted")},
                            "kernel_mb": round(sum(now[k] - before[k] for k in ("Slab", "KernelStack", "PageTables", "Percpu")) / len(names), 1)})
                log(f"{len(names)} machines: {out[-1]}")
    finally:
        for name in names:
            maker.incus.delete(name)
    return out
