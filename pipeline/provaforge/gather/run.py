"""A run: the steps of the asked kinds, each in a process of its own, as many at a time as do not wait for another one.

    work/cvelist    the copy of the CVE List (cvelist.py)
    work/notices    the notices of the makers of network systems
    work/feeds      what "provaforge bundle" and the programs about Microsoft download
    work/lists      the lists of the makers of programs
    work/rows       one directory of rows files for each step that makes some
    work/gathered.json   what became of every source in the last run

The run changes nothing outside of work/. "provaforge bundle --gathered work" takes the files into the content, with its
change report and its gate.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Iterable

from ..util import NOW, PipelineError, info, loud_warning, now_at, read_json, rfc3339, utc_now, write_json
from . import steps
from .kinds import KINDS
from .steps import CVE_LIST, KEPT, MISSING, NEW, STEPS, Context, Source, Step

GATHERED = "gathered.json"
FORMAT = 1
AT_ONCE = 6
# These read the copy of the CVE List. Without one there is nothing for them to do.
_NEED_THE_LIST = {"cisco", "panw", "fortinet", "network", "microsoft-windows", "microsoft-products", "programs", "texts"}

# A file of an earlier version names a step by its old name. Two lists of a batch would then have the same one, and no release takes that.
_OLD_NAMES = {"titles": "texts"}


def chosen(kinds: Iterable[str]) -> list[Step]:
    return [step for step in STEPS.values() if set(step.kinds) & set(kinds)]


def perform(step: Step, ctx: Context) -> list[Source]:
    """Do one step here, and turn whatever goes wrong into a sentence."""
    try:
        return step.run(ctx)
    except steps.WRONG as exc:
        return [_failed(step, ctx, steps.why(exc))]


def _failed(step: Step, ctx: Context, why: str) -> Source:
    there = any((ctx.work / where).exists() for where in step.keeps or (f"rows/{step.id}", f"notices/{step.id}"))
    return Source(step.id, step.name, [], KEPT if there else MISSING, why)


class Processes:
    """Runs steps as processes of this program."""

    def __init__(self, ctx: Context, results: Path) -> None:
        self._ctx, self._results, self._running = ctx, results, {}
        self._said = time.monotonic()

    def start(self, step: Step) -> None:
        command = [sys.executable, "-m", "provaforge.gather", step.id, "--work", str(self._ctx.work), "--result", str(self._results / f"{step.id}.json"), "--now", rfc3339(self._ctx.now)]
        command += [*(["--offline"] if self._ctx.offline else []), *(f"--accept-move={name}" for name in self._ctx.accept)]
        self._running[step.id] = subprocess.Popen(command, stdin=subprocess.DEVNULL, env={**os.environ, NOW: str(self._results / f"{step.id}.now")})

    def wait(self) -> tuple[str, list[Source]]:
        """(step, its sources) of the next one that ends."""
        while True:
            for name, process in self._running.items():
                if (code := process.poll()) is not None:
                    del self._running[name]
                    return name, self._read(STEPS[name], code)
            if time.monotonic() - self._said > 5:
                self._said = time.monotonic()
                now_at("; ".join(f"{STEPS[name].name}{self._at(name)}" for name in self._running))
            time.sleep(0.2)

    def _at(self, name: str) -> str:
        """Where a step is: ": 1,200 of 2,970, some 25 minutes more". "" when it does not say."""
        try:
            return ": " + (self._results / f"{name}.now").read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def _read(self, step: Step, code: int) -> list[Source]:
        try:
            return steps.read_result(self._results / f"{step.id}.json")
        except (OSError, ValueError, TypeError):
            why = f"it ended with status {code} and without a result"
            if code == -signal.SIGKILL:
                why = "the system ended it, most likely because the memory was full"
            elif code == errno.ENOSPC:
                why = steps.why(OSError(code, ""))
            return [_failed(step, self._ctx, why)]

    def stop(self) -> None:
        for process in self._running.values():
            process.terminate()
        for process in self._running.values():
            process.wait()


class Here:
    """Runs steps one after the other in this process. For tests."""

    def __init__(self, ctx: Context) -> None:
        self._ctx, self._next = ctx, []

    def start(self, step: Step) -> None:
        self._next.append(step)

    def wait(self) -> tuple[str, list[Source]]:
        step = self._next.pop(0)
        return step.id, perform(step, self._ctx)

    def stop(self) -> None:
        self._next.clear()


def gather(ctx: Context, kinds: Iterable[str], *, runner: Callable[[Context], Any] | None = None) -> dict[str, Any]:
    """Do every step of the kinds. Returns what became of each source, and writes it to work/gathered.json."""
    kinds = [kind for kind in KINDS if kind in set(kinds)]
    waiting = {step.id: step for step in chosen(kinds)}
    running: set[str] = set()
    sources: list[Source] = []
    stopped = False
    try:
        ctx.work.mkdir(parents=True, exist_ok=True)
        lock = open(ctx.work / ".lock", "w", encoding="ascii")
    except OSError as exc:
        raise PipelineError(f"{ctx.work} cannot be used: {steps.why(exc)}") from None
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise PipelineError(f"another run works in {ctx.work}") from None
        for left in ctx.work.glob(".run-*"):  # of a run that was cut off
            shutil.rmtree(left, ignore_errors=True)
        try:
            results = Path(tempfile.mkdtemp(prefix=".run-", dir=ctx.work))
        except OSError as exc:
            raise PipelineError(f"{ctx.work} cannot be used: {steps.why(exc)}") from None
        work = runner(ctx) if runner else Processes(ctx, results)
        try:
            while waiting or running:
                ready = [s for s in waiting.values() if not any(a in waiting or a in running for a in s.after)]
                for step in ready[: AT_ONCE - len(running)]:
                    del waiting[step.id]
                    running.add(step.id)
                    work.start(step)
                ended, found = work.wait()
                running.discard(ended)
                sources += found
                if any(s.id == CVE_LIST and s.status == MISSING for s in found):
                    waiting = {i: step for i, step in waiting.items() if i not in _NEED_THE_LIST}
        except KeyboardInterrupt:
            # Ctrl-C, or the time of a run on GitHub is over. What was made is good, and the rest is named: nobody may
            # take the result of the run before for the one of this run.
            stopped = True
            sources += [_failed(step, ctx, "the run was stopped before this was done, and the next run goes on there") for step in STEPS.values() if step.id in waiting or step.id in running]
        finally:
            work.stop()
            shutil.rmtree(results, ignore_errors=True)
    for source in sources:
        if source.status != NEW:
            what = "What was there before stays in use" if source.status == KEPT else "There is nothing older to use"
            loud_warning(f"gather: {source.name}: {source.message}. {what}.")
    result = {"format": FORMAT, "made_at": rfc3339(utc_now()), "kinds": kinds, "sources": [asdict(source) for source in sources]}
    try:
        write_json(ctx.work / GATHERED, result)
    except OSError as exc:  # the file of the last run is still there and says less than is true
        raise PipelineError(f"what became of the sources could not be written: {steps.why(exc)}") from None
    if stopped:
        raise KeyboardInterrupt
    return result


def read(work: Path) -> dict[str, Any] | None:
    """What the last run said, None when there was none."""
    path = Path(work) / GATHERED
    if not path.is_file():
        return None
    try:
        result = read_json(path)
        if result["format"] != FORMAT:
            raise ValueError("another format")
        for source in result["sources"]:
            source["id"] = _OLD_NAMES.get(source["id"], source["id"])
            Source(**source)
        return result
    except (ValueError, KeyError, TypeError) as exc:
        raise PipelineError(f"{path} is not what provaforge gather writes: {exc}") from None


def main(argv: list[str] | None = None) -> int:
    """python -m provaforge.gather STEP: one step, for the run that started it."""
    from ..util import parse_rfc3339

    parser = argparse.ArgumentParser(prog="python -m provaforge.gather", description=main.__doc__)
    parser.add_argument("step", choices=sorted(STEPS))
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--now", type=parse_rfc3339, default=None)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--accept-move", action="append", default=[])
    args = parser.parse_args(argv)
    # Ctrl-C reaches every process of the terminal. The run that started this one says what happened.
    signal.signal(signal.SIGINT, lambda *_: os._exit(130))
    ctx = Context(args.work, offline=args.offline, accept=tuple(args.accept_move), **({"now": args.now} if args.now else {}))
    began = time.monotonic()
    result = perform(STEPS[args.step], ctx)
    try:
        steps.write_result(args.result, result)
    except OSError as exc:  # a full disk takes this small file as well
        return exc.errno if exc.errno == errno.ENOSPC else 1
    import resource

    info(f"{args.step}: {time.monotonic() - began:.0f} s, {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} MB of memory")
    return 0
