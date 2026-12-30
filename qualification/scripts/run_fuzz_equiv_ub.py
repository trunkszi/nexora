"""Fuzzing of the decoders, chunk equivalence, injected allocation failures and data races."""
import functools
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

import ledger
from run_proactor_dma_chaos import SANITIZER_OPTIONS, TIMEOUT_SECONDS, execute, reported_metrics

SUITE = "fuzz_equiv_ub"
DRIVER = "equiv_oom_driver"
FUZZERS = ("fuzz_http1", "fuzz_hpack", "fuzz_h2_connection", "fuzz_ws_codec", "fuzz_tls_session", "fuzz_uri_headers")
PROTOCOLS = ("equiv_http1", "equiv_http2", "equiv_websocket", "equiv_tls")
CORPUS = ledger.ROOT / "fuzz/corpus"
# Slow inputs also leave a file, but they are not failures.
ARTIFACTS = ("crash-", "leak-", "oom-", "timeout-")
INPUT_TIMEOUT_SECONDS = 20
RANDOM_SEEDS = {"quick": 16, "full": 256}
INJECTED_FAILURES = {"quick": 100, "full": 1000}
CONCURRENT_ROUNDS = {"quick": 100, "full": 1000}
RACE_EXIT_CODE = 66
RACE_OPTIONS = {"TSAN_OPTIONS": f"halt_on_error=1:exitcode={RACE_EXIT_CODE}"}


@functools.cache
def fuzzers():
    return ledger.build("fuzz", *FUZZERS) / "bin"


@functools.cache
def driver(tree):
    return ledger.build(tree, DRIVER) / "bin" / DRIVER


def executed_units(log):
    """The number of inputs that libFuzzer reports after a completed run."""
    units = re.findall(r"^stat::number_of_executed_units:\s*(\d+)\s*$", log, re.MULTILINE)
    if len(units) != 1:
        raise RuntimeError("libFuzzer reported no completed run")
    return int(units[0])


def fuzz(ctx, target):
    limits = ctx.parameters["fuzz_limits"]
    seconds = limits["seconds"][ctx.mode]
    seeds = sorted((CORPUS / target).iterdir())
    with tempfile.TemporaryDirectory(dir=ctx.out_dir) as directory:
        work = Path(directory)
        for name in ("corpus", "artifacts"):
            (work / name).mkdir()
        # libFuzzer writes new inputs to the first directory, so the committed seeds stay unchanged.
        command = [fuzzers() / target, f"-max_total_time={seconds}", f"-rss_limit_mb={limits['rss_limit_mb']}",
                   f"-timeout={INPUT_TIMEOUT_SECONDS}", "-seed=1", "-print_final_stats=1",
                   f"-artifact_prefix={work}/artifacts/", work / "corpus", CORPUS / target]
        started = time.monotonic()
        outcome = execute(command, ctx.out_dir, target, seconds + 120, SANITIZER_OPTIONS)
        elapsed = time.monotonic() - started
        artifacts = [path for path in sorted((work / "artifacts").iterdir()) if path.name.startswith(ARTIFACTS)]
        for artifact in artifacts:
            shutil.copy(artifact, ctx.out_dir / f"{target}-{artifact.name}")
    if artifacts:
        print(f"{target}: {outcome.explain()}", file=sys.stderr)
    elif outcome.code != 0:
        raise RuntimeError(outcome.explain())
    return {"runs": executed_units(outcome.log), "seconds": round(elapsed, 3), "crashes": len(artifacts),
            "seeds": len(seeds)}


def run_driver(ctx, tree, case, count, *defect, options=None):
    name = "-".join((case, *defect))
    return execute([driver(tree), case, count, *defect], ctx.out_dir, name, TIMEOUT_SECONDS[ctx.mode], options)


def completed(outcome):
    """The measurements of a driver that must succeed."""
    if outcome.code != 0:
        raise RuntimeError(outcome.explain())
    return reported_metrics(outcome)


def equivalence(ctx, protocol):
    outcome = run_driver(ctx, "clang-debug", protocol, RANDOM_SEEDS[ctx.mode])
    metrics = completed(outcome)
    if metrics["mismatches"]:
        print(f"{protocol}: {outcome.log.strip()}", file=sys.stderr)
    return metrics


def allocation_failures(ctx):
    outcome = run_driver(ctx, "clang-debug", "injected_oom", INJECTED_FAILURES[ctx.mode])
    metrics = completed(outcome)
    if metrics["unreported_failures"] or metrics["aborts"]:
        print(f"injected_oom: {outcome.log.strip()}", file=sys.stderr)
    if metrics["leaked_operations"]:
        raise RuntimeError(f"{metrics['leaked_operations']} operations leaked memory after a failure")
    return metrics


def race_reports(outcome):
    return len(re.findall(r"^WARNING: ThreadSanitizer: data race", outcome.log, re.MULTILINE))


def concurrency(ctx):
    tree, case = "clang-tsan", "tsan_runtime"
    # Without this check, a build that lost its instrumentation would also report no race.
    control = run_driver(ctx, tree, case, 5, "data_race", options=RACE_OPTIONS)
    if control.code != RACE_EXIT_CODE or not race_reports(control):
        raise RuntimeError(f"the build did not detect a deliberate race, {control.explain()}")
    outcome = run_driver(ctx, tree, case, CONCURRENT_ROUNDS[ctx.mode], options=RACE_OPTIONS)
    if races := race_reports(outcome):
        print(f"{case}: {outcome.explain()}", file=sys.stderr)
        return {"rounds": 0, "data_races": races}
    metrics = completed(outcome)
    if metrics["threads"] != ctx.parameters["tsan_threads"]:
        raise RuntimeError(f"the driver used {metrics['threads']} threads")
    return metrics | {"data_races": 0}


def corruption_control(ctx):
    """Damage one chunk of each input. Every input of every protocol must then produce other events."""
    accepted, rejected = True, []
    for protocol in PROTOCOLS:
        clean = completed(run_driver(ctx, "clang-debug", protocol, 1))
        damaged = completed(run_driver(ctx, "clang-debug", protocol, 1, "corrupt_chunk"))
        accepted &= clean["mismatches"] == 0
        if damaged["mismatches"] == damaged["inputs"] > 0:
            rejected.append(protocol)
    metrics = {"baseline_accepted": int(accepted), "mutants_rejected": len(rejected)}
    if accepted and len(rejected) == len(PROTOCOLS):
        return metrics | {"violation": "equiv_event_mismatch"}
    missed = sorted(set(PROTOCOLS) - set(rejected))
    print(f"corruption control: baseline accepted: {accepted}, missed: {missed}", file=sys.stderr)
    return metrics


CASES = {
    **{f"{SUITE}.{target}": functools.partial(fuzz, target=target) for target in FUZZERS},
    **{f"{SUITE}.{protocol}": functools.partial(equivalence, protocol=protocol) for protocol in PROTOCOLS},
    f"{SUITE}.injected_oom": allocation_failures,
    f"{SUITE}.tsan_runtime": concurrency,
    f"{SUITE}.neg_equiv_corrupt_chunk": corruption_control,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
