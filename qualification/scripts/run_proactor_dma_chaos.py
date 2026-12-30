"""Live io_uring cases: operations in flight, shared rings, large transfers, connection resets and expired reads.

AddressSanitizer and LeakSanitizer observe every case. Expired reads also run in the release build, because sanitizers
slow a ring down so much that they hide timing defects.
"""
import functools
import json
import os
import re
import signal
import subprocess
import sys
from dataclasses import dataclass

import ledger

SUITE = "proactor_dma_chaos"
DRIVER = "proactor_chaos_driver"
SANITIZED, RELEASE = "clang-asan-ubsan", "clang-release"
# Options from the caller could switch a sanitizer off.
SANITIZER_VARIABLES = ("ASAN_OPTIONS", "LSAN_OPTIONS", "UBSAN_OPTIONS", "TSAN_OPTIONS")
SANITIZER_OPTIONS = {
    "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1:halt_on_error=1",
    "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
}
TIMEOUT_SECONDS = {"quick": 600, "full": 3600}
# The rounds of each case. Bodies and frames are minimums, because each pass covers both ring modes and all sizes.
ROUNDS = {
    "in_flight_event_driven": {"quick": 1000, "full": 10000},
    "in_flight_sqpoll": {"quick": 1000, "full": 10000},
    "shared_ring_routes": {"quick": 1000, "full": 10000},
    "large_https_upload": {"quick": 4, "full": 16},
    "large_wss_frame": {"quick": 4, "full": 16},
    "peer_reset_sigpipe": {"quick": 100, "full": 1000},
    "read_timeout_keeps_socket": {"quick": 100, "full": 1000},
}
# A lost cancellation is rare, so the release build needs more expired reads to show it.
RELEASE_TIMEOUTS = {"quick": 400, "full": 4000}
CONTROL_ROUNDS = 10
# Each deliberate defect with the measurement that has to reveal it.
MUTANTS = {"fd_leak": "fd_delta", "parked_leak": "parked_operations", "timer_leak": "lsan_leaks",
           "freed_buffer_write": "uaf"}


@dataclass(frozen=True)
class Outcome:
    """How a program ended. The code is None if the program exceeded its time limit."""

    code: int | None
    output: str
    log: str

    def explain(self):
        """The most specific reason that the log contains."""
        reason = "exceeded its time limit" if self.code is None else f"exited with {self.code}"
        lines = [line.strip() for line in self.log.splitlines() if line.strip()]
        found = [line for line in lines if re.search(r"SUMMARY: |ERROR: |runtime error: |^\S+:\d+: ", line)] or lines
        return f"{reason}: {found[-1][:300]}" if found else reason


def execute(command, directory, name, timeout, options=None):
    """Run a program with its output in files, and stop its whole process group when it ends or exceeds the limit."""
    env = ledger.clean_env()
    for variable in SANITIZER_VARIABLES:
        env.pop(variable, None)
    paths = [directory / f"{name}.{stream}" for stream in ("out", "log")]
    with paths[0].open("wb") as output, paths[1].open("wb") as errors:
        process = subprocess.Popen([str(part) for part in command], cwd=directory, env=env | (options or {}),
                                   stdin=subprocess.DEVNULL, stdout=output, stderr=errors, start_new_session=True)
        try:
            code = process.wait(timeout)
        except subprocess.TimeoutExpired:
            code = None
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
    return Outcome(code, *(path.read_text(encoding="utf-8", errors="replace") for path in paths))


def reported_metrics(outcome):
    """The JSON object that a driver prints as its last line."""
    lines = outcome.output.splitlines()
    try:
        metrics = json.loads(lines[-1])
    except (IndexError, ValueError):
        metrics = None
    if not isinstance(metrics, dict):
        raise RuntimeError(f"no measurements, {outcome.explain()}")
    return metrics


def measure(outcome):
    """Combine the measurements of the driver with the reports of the sanitizers."""
    metrics = reported_metrics(outcome)
    leaked = re.findall(r"SUMMARY: AddressSanitizer: \d+ byte\(s\) leaked in (\d+) allocation", outcome.log)
    reports = len(re.findall(r"ERROR: AddressSanitizer: heap-use-after-free", outcome.log))
    metrics["lsan_leaks"] = max([metrics.get("lsan_leaks", 0), *map(int, leaked)])
    metrics["uaf"] = metrics.pop("freed_buffer_writes", 0) + reports
    return metrics


@functools.cache
def driver(tree):
    return ledger.build(tree, DRIVER) / "bin" / DRIVER


def launch(ctx, tree, case, rounds, *mutant):
    name = "-".join((case, tree, *mutant))
    return execute([driver(tree), case, rounds, *mutant], ctx.out_dir, name, TIMEOUT_SECONDS[ctx.mode],
                   SANITIZER_OPTIONS if tree == SANITIZED else None)


def run_case(ctx, case, tree=SANITIZED, rounds=None):
    outcome = launch(ctx, tree, case, rounds or ROUNDS[case][ctx.mode])
    metrics = measure(outcome)
    if metrics["parked_operations"]:
        raise RuntimeError(f"{metrics['parked_operations']} operations stayed parked after the last ring closed")
    # A detected leak also changes the exit status, but then the measurement explains the failure better.
    if outcome.code != 0 and not metrics["lsan_leaks"]:
        raise RuntimeError(outcome.explain())
    return metrics


def read_timeouts(ctx):
    """The sum of the sanitized run and of the release run."""
    case = "read_timeout_keeps_socket"
    sanitized = run_case(ctx, case)
    release = run_case(ctx, case, RELEASE, RELEASE_TIMEOUTS[ctx.mode])
    if release["timeouts"] < RELEASE_TIMEOUTS[ctx.mode] and not release["destroyed_sockets"]:
        raise RuntimeError(f"the release build expired only {release['timeouts']} reads")
    return {name: value + release[name] for name, value in sanitized.items()} | {"release_timeouts": release["timeouts"]}


def leak_control(ctx):
    """Inject one defect at a time. Its own measurement must change, and the run without a defect must stay clean."""
    case = "in_flight_event_driven"
    baseline = launch(ctx, SANITIZED, case, CONTROL_ROUNDS, "none")
    clean = measure(baseline)
    accepted = baseline.code == 0 and not any(clean[name] for name in MUTANTS.values())
    rejected = [mutant for mutant, metric in MUTANTS.items()
                if measure(launch(ctx, SANITIZED, case, CONTROL_ROUNDS, mutant))[metric] > 0]
    metrics = {"baseline_accepted": int(accepted), "mutants_rejected": len(rejected)}
    if accepted and len(rejected) == len(MUTANTS):
        return metrics | {"violation": "uring_fd_or_timer_leak_caught"}
    missed = sorted(MUTANTS.keys() - set(rejected))
    print(f"leak control: baseline accepted: {accepted}, missed defects: {missed}", file=sys.stderr)
    return metrics


CASES = {f"{SUITE}.{case}": functools.partial(run_case, case=case) for case in ROUNDS} | {
    f"{SUITE}.read_timeout_keeps_socket": read_timeouts,
    f"{SUITE}.neg_uring_fd_or_timer_leak": leak_control,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
