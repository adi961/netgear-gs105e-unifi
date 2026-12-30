#!/usr/bin/env python3
"""Runs all tests side by side, each in a process of its own. `make -C firmware test`.

    all.py                  everything
    all.py lights port      only the tests with one of these words in their name
    JOBS=2 all.py           how many at a time; without it, one for every two processors"""

import ast
import concurrent.futures
import os
import pathlib
import subprocess
import sys
import time

TESTS = pathlib.Path(__file__).resolve().parent
VB = {"GS105E_LOADER": str(TESTS.parent / "vendor/GS105Ev2_loader_V1.4.0.5-VB.bin")}
JOBS = int(os.environ.get("JOBS", 0)) or max(1, (os.cpu_count() or 1) // 2)      # more, and they get too slow for what they wait for
LONG = "locks_it_out", "spanning_tree", "port_settings", "lost_packets", "fixed_address", "without_network"      # first, so they are not what is left at the end


def names(file):
    for c in ast.parse((TESTS / file).read_text()).body:
        if isinstance(c, ast.ClassDef):
            yield from (f"{c.name}.{f.name}" for f in c.body if isinstance(f, ast.FunctionDef) and f.name.startswith("test_"))


def run(job):
    label, file, name, env = job
    began = time.monotonic()
    r = subprocess.run([sys.executable, TESTS / file, *([name] if name else [])], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, errors="replace", env={**os.environ, **env})
    print(f"{'ok' if not r.returncode else 'FAILED':7}{time.monotonic() - began:4.0f} s  {label}", flush=True)
    return label, r.returncode, r.stdout


OLD_CHIP = {"RTL51_CHIPID": "0x6000"}
jobs = []
for kind, unifi, more in (("VA", OLD_CHIP, OLD_CHIP), ("VB", {}, VB)):
    jobs += [(f"unifi {n}, chip {kind}", "unifi.py", n, unifi) for n in names("unifi.py")]
    jobs += [(f"emulator {n}, bootloader {kind}", "emulator.py", n, more) for n in names("emulator.py")]
jobs.append(("crypto", "crypto.py", None, {}))
jobs = [j for j in jobs if len(sys.argv) < 2 or any(w in j[0] for w in sys.argv[1:])]
jobs.sort(key=lambda j: not any(w in j[0] for w in LONG))
start = time.monotonic()
with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
    failed = [(label, out) for label, code, out in pool.map(run, jobs) if code]
for label, out in failed:
    print(f"\n=== {label}\n{out[-4000:]}")
print(f"{len(jobs) - len(failed)} of {len(jobs)} passed in {time.monotonic() - start:.0f} s, {JOBS} at a time")
sys.exit(bool(failed) or not jobs)
