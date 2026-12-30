"""Offline tests of the chaos and fuzz suites. Small stub programs replace the drivers and the fuzz targets."""
import functools
import json
import re
import subprocess
import sys
import time

import ledger
import pytest
import run_fuzz_equiv_ub as fuzz_suite
import run_proactor_dma_chaos as chaos_suite

SPECS = ledger.check_specs()
CHAOS, FUZZ = chaos_suite.SUITE, fuzz_suite.SUITE
CLEAN = {"fd_delta": 0, "lsan_leaks": 0, "freed_buffer_writes": 0, "parked_operations": 0}
RELEASE_CLEAN = {"fd_delta": 0, "parked_operations": 0}
FUZZ_LOG = "stat::number_of_executed_units: 54321\nstat::average_exec_per_sec:     6790\n"
RACE_LOG = ("==================\nWARNING: ThreadSanitizer: data race (pid=1)\n"
            "SUMMARY: ThreadSanitizer: data race probe.hpp:7:3 in Update\n")
LEAK_LOG = ("ERROR: LeakSanitizer: detected memory leaks\n"
            "SUMMARY: AddressSanitizer: 96 byte(s) leaked in 3 allocation(s).\n")
FREED_LOG = ("ERROR: AddressSanitizer: heap-use-after-free on address 0x1\n"
             "SUMMARY: AddressSanitizer: heap-use-after-free a.hpp:1\n")
STUB = """#!{python} -I
import json, os, pathlib, sys
here = pathlib.Path(__file__)
key = " ".join([here.name, *(part for part in sys.argv[1:] if not part.isdigit() and part[0] not in "-/")])
with (here.parent / "calls.jsonl").open("a") as calls:
    calls.write(json.dumps([sys.argv, {{k: v for k, v in os.environ.items() if k.endswith("SAN_OPTIONS")}}]) + "\\n")
code, output, log, artifact = json.loads((here.parent / "replies.json").read_text())[key]
prefix = [part.split("=", 1)[1] for part in sys.argv if part.startswith("-artifact_prefix=")]
if artifact:
    pathlib.Path(prefix[0] + artifact).write_text("input")
print(output)
sys.stderr.write(log)
sys.exit(code)
"""


def reply(metrics=None, code=0, log="", artifact=""):
    return [code, "" if metrics is None else json.dumps(metrics), log, artifact]


def chaos_metrics(case, mode="quick", **changes):
    rounds = chaos_suite.ROUNDS[case][mode]
    counts = {
        "in_flight_event_driven": {"rounds": rounds, "events": 3},
        "in_flight_sqpoll": {"rounds": rounds, "events": 3},
        "shared_ring_routes": {"owners": 4, "completions": rounds, "misrouted_completions": 0},
        "large_https_upload": {"uploads": rounds, "largest_body_bytes": 1048576, "corrupted_bodies": 0},
        "large_wss_frame": {"frames": rounds, "largest_frame_bytes": 4194305, "corrupted_frames": 0},
        "peer_reset_sigpipe": {"resets": rounds, "sigpipes": 0},
        "read_timeout_keeps_socket": {"timeouts": rounds, "destroyed_sockets": 0},
    }
    return counts[case] | CLEAN | changes


def chaos_replies():
    driver = chaos_suite.DRIVER
    control = chaos_metrics("in_flight_event_driven")
    replies = {f"clang-asan-ubsan/{driver} {case}": reply(chaos_metrics(case)) for case in chaos_suite.ROUNDS}
    replies |= {
        f"clang-release/{driver} read_timeout_keeps_socket": reply(
            {"timeouts": 400, "destroyed_sockets": 0} | RELEASE_CLEAN),
        f"clang-asan-ubsan/{driver} in_flight_event_driven none": reply(control),
        f"clang-asan-ubsan/{driver} in_flight_event_driven fd_leak": reply(control | {"fd_delta": 1}),
        f"clang-asan-ubsan/{driver} in_flight_event_driven parked_leak": reply(control | {"parked_operations": 1}),
        f"clang-asan-ubsan/{driver} in_flight_event_driven timer_leak": reply(control, 134, LEAK_LOG),
        f"clang-asan-ubsan/{driver} in_flight_event_driven freed_buffer_write": reply(
            control | {"freed_buffer_writes": 1}),
    }
    return replies


def fuzz_replies():
    driver = fuzz_suite.DRIVER
    same = {"inputs": 14, "plans": 5, "decodes": 280, "mismatches": 0}
    replies = {f"fuzz/{target}": reply(log=FUZZ_LOG) for target in fuzz_suite.FUZZERS}
    replies |= {f"clang-debug/{driver} {protocol}": reply(same) for protocol in fuzz_suite.PROTOCOLS}
    replies |= {f"clang-debug/{driver} {protocol} corrupt_chunk": reply(same | {"mismatches": 14})
                for protocol in fuzz_suite.PROTOCOLS}
    return replies | {
        f"clang-debug/{driver} injected_oom": reply({"paths": 5, "injected_failures": 129, "unreported_failures": 0,
                                                     "leaked_operations": 0, "aborts": 0}),
        f"clang-tsan/{driver} tsan_runtime": reply({"threads": 4, "rounds": 100}),
        f"clang-tsan/{driver} tsan_runtime data_race": reply(code=66, log=RACE_LOG),
    }


@pytest.fixture
def programs(tmp_path, monkeypatch):
    """Replaces every build with stubs that print prepared replies. The returned object can change a reply."""
    trees = {}

    class Programs:
        replies = chaos_replies() | fuzz_replies()

        def build(self, tree, *targets):
            directory = trees[tree] = tmp_path / tree / "bin"
            directory.mkdir(parents=True, exist_ok=True)
            prefix = f"{tree}/"
            (directory / "replies.json").write_text(json.dumps(
                {key.removeprefix(prefix): value for key, value in self.replies.items() if key.startswith(prefix)}))
            for target in targets:
                (directory / target).write_text(STUB.format(python=sys.executable))
                (directory / target).chmod(0o755)
            return directory.parent

        def calls(self, tree):
            return [json.loads(line) for line in (trees[tree] / "calls.jsonl").read_text().splitlines()]

    stubs = Programs()
    monkeypatch.setattr(ledger, "build", stubs.build)
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {}))
    monkeypatch.delenv("QUAL_LOCK_HELD", raising=False)
    # The stubs end at once, but the specification requires a minimum duration of each fuzz run.
    clock = iter(range(0, 1 << 30, 60))
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    clear_builds()
    yield stubs
    clear_builds()


def clear_builds():
    for cached in (chaos_suite.driver, fuzz_suite.driver, fuzz_suite.fuzzers):
        cached.cache_clear()


def run_suite(module, tmp_path, mode="quick"):
    """Run a whole suite and return its exit code and its rows by case name."""
    out = tmp_path / "out"
    code = ledger.suite_main(module.SUITE, module.CASES, ["--mode", mode, "--out-dir", str(out)])
    return code, {row["case_id"].split(".")[1]: row for row in ledger.read_ledger(out / ledger.RESULTS)}


def require_failure(module, tmp_path, case, reason):
    code, rows = run_suite(module, tmp_path)
    assert code == 1
    assert [name for name, row in rows.items() if row["status"] == "FAIL"] == [case]
    assert reason in rows[case]["error"]


@pytest.mark.parametrize("module", [chaos_suite, fuzz_suite])
def test_suites_define_exactly_the_specified_cases(module):
    spec = SPECS[module.SUITE]
    assert module.CASES.keys() == {*spec["cases"], *spec["negative_controls"]}


@pytest.mark.parametrize("module", [chaos_suite, fuzz_suite])
def test_suites_pass_with_correct_programs(programs, tmp_path, module):
    code, rows = run_suite(module, tmp_path)
    assert code == 0
    assert {row["status"] for row in rows.values()} == {"PASS", "NEG_CAUGHT"}


@pytest.mark.parametrize("mode", ledger.MODES)
def test_requested_counts_meet_the_specification(mode):
    for case, rounds in chaos_suite.ROUNDS.items():
        metrics = chaos_metrics(case, mode)
        for name, rule in SPECS[CHAOS]["cases"][f"{CHAOS}.{case}"].items():
            if name not in ("lsan_leaks", "uaf"):
                assert ledger._meets(metrics[name], ledger.rule_for(rule, mode)), (case, name, rounds)
    cases = SPECS[FUZZ]["cases"]
    for case, name, counts in (("injected_oom", "injected_failures", fuzz_suite.INJECTED_FAILURES),
                               ("tsan_runtime", "rounds", fuzz_suite.CONCURRENT_ROUNDS)):
        assert ledger._meets(counts[mode], ledger.rule_for(cases[f"{FUZZ}.{case}"][name], mode))
    assert chaos_suite.RELEASE_TIMEOUTS[mode] >= chaos_suite.ROUNDS["read_timeout_keeps_socket"][mode]


@pytest.mark.parametrize("case, changes, reason", [
    ("in_flight_event_driven", {"fd_delta": 1}, "fd_delta"),
    ("in_flight_sqpoll", {"freed_buffer_writes": 2}, "uaf"),
    ("in_flight_sqpoll", {"rounds": 999}, "rounds"),
    ("in_flight_sqpoll", {"parked_operations": 1}, "stayed parked"),
    ("shared_ring_routes", {"misrouted_completions": 1}, "misrouted_completions"),
    ("large_https_upload", {"corrupted_bodies": 1}, "corrupted_bodies"),
    ("large_https_upload", {"largest_body_bytes": 65536}, "largest_body_bytes"),
    ("large_wss_frame", {"largest_frame_bytes": 4194304}, "largest_frame_bytes"),
    ("peer_reset_sigpipe", {"sigpipes": 1}, "sigpipes"),
    ("peer_reset_sigpipe", {"lsan_leaks": 1}, "lsan_leaks"),
    ("read_timeout_keeps_socket", {"destroyed_sockets": 1}, "destroyed_sockets"),
])
def test_chaos_defects_fail_their_case(programs, tmp_path, case, changes, reason):
    programs.replies[f"clang-asan-ubsan/{chaos_suite.DRIVER} {case}"] = reply(chaos_metrics(case, **changes))
    require_failure(chaos_suite, tmp_path, case, reason)


@pytest.mark.parametrize("answer, reason", [
    (reply(chaos_metrics("shared_ring_routes"), 134, LEAK_LOG), "lsan_leaks"),
    (reply(chaos_metrics("shared_ring_routes"), 1), "exited with 1"),
    (reply(code=134, log="a.hpp:7: binding\n"), "no measurements, exited with 134: a.hpp:7: binding"),
    (reply(code=134, log=FREED_LOG), "heap-use-after-free"),
    (reply(["not", "an", "object"]), "no measurements"),
])
def test_chaos_crashes_fail_their_case(programs, tmp_path, answer, reason):
    programs.replies[f"clang-asan-ubsan/{chaos_suite.DRIVER} shared_ring_routes"] = answer
    require_failure(chaos_suite, tmp_path, "shared_ring_routes", reason)


@pytest.mark.parametrize("changes, reason", [
    ({"destroyed_sockets": 1}, "destroyed_sockets"),
    ({"timeouts": 302, "destroyed_sockets": 2}, "destroyed_sockets"),
    ({"timeouts": 399}, "expired only 399 reads"),
    ({"fd_delta": 1}, "fd_delta"),
])
def test_release_build_must_keep_sockets(programs, tmp_path, changes, reason):
    metrics = {"timeouts": 400, "destroyed_sockets": 0} | RELEASE_CLEAN | changes
    programs.replies[f"clang-release/{chaos_suite.DRIVER} read_timeout_keeps_socket"] = reply(metrics)
    require_failure(chaos_suite, tmp_path, "read_timeout_keeps_socket", reason)


def test_read_timeouts_add_both_builds(programs, tmp_path):
    _, rows = run_suite(chaos_suite, tmp_path)
    metrics = rows["read_timeout_keeps_socket"]["metrics"]
    assert (metrics["timeouts"], metrics["release_timeouts"]) == (500, 400)


@pytest.mark.parametrize("mutant", chaos_suite.MUTANTS)
def test_leak_control_needs_every_defect(programs, tmp_path, capfd, mutant):
    prefix = f"clang-asan-ubsan/{chaos_suite.DRIVER} in_flight_event_driven"
    programs.replies[f"{prefix} {mutant}"] = programs.replies[f"{prefix} none"]
    require_failure(chaos_suite, tmp_path, "neg_uring_fd_or_timer_leak", "violation")
    assert f"missed defects: ['{mutant}']" in capfd.readouterr().err


@pytest.mark.parametrize("answer", [reply(chaos_metrics("in_flight_event_driven", fd_delta=1)),
                                    reply(chaos_metrics("in_flight_event_driven"), 1)])
def test_leak_control_needs_a_clean_baseline(programs, tmp_path, answer):
    programs.replies[f"clang-asan-ubsan/{chaos_suite.DRIVER} in_flight_event_driven none"] = answer
    require_failure(chaos_suite, tmp_path, "neg_uring_fd_or_timer_leak", "baseline_accepted")


def test_caller_cannot_disable_sanitizers(programs, tmp_path, monkeypatch):
    for variable in chaos_suite.SANITIZER_VARIABLES:
        monkeypatch.setenv(variable, "detect_leaks=0:halt_on_error=0")
    assert run_suite(chaos_suite, tmp_path)[0] == 0
    assert run_suite(fuzz_suite, tmp_path)[0] == 0
    for tree in ("clang-asan-ubsan", "fuzz"):
        assert all(options == chaos_suite.SANITIZER_OPTIONS for _, options in programs.calls(tree))
    assert all(options == fuzz_suite.RACE_OPTIONS for _, options in programs.calls("clang-tsan"))
    assert not any(options for tree in ("clang-release", "clang-debug") for _, options in programs.calls(tree))
    assert "detect_leaks=1" in chaos_suite.SANITIZER_OPTIONS["ASAN_OPTIONS"]


@pytest.mark.parametrize("mode", ledger.MODES)
def test_every_fuzz_run_is_bounded(programs, tmp_path, mode):
    run_suite(fuzz_suite, tmp_path, mode)
    limits = SPECS[FUZZ]["parameters"]["fuzz_limits"]
    commands = [arguments for arguments, _ in programs.calls("fuzz")]
    assert [command[0].rsplit("/", 1)[1] for command in commands] == list(fuzz_suite.FUZZERS)
    for command in commands:
        assert f"-rss_limit_mb={limits['rss_limit_mb']}" in command and limits["rss_limit_mb"] == 1024
        assert f"-max_total_time={limits['seconds'][mode]}" in command
        # The committed seeds must be the second directory, because libFuzzer writes to the first one.
        assert command[-1] == str(fuzz_suite.CORPUS / command[0].rsplit("/", 1)[1]) != command[-2]


@pytest.mark.parametrize("answer, reason", [
    (reply(log=FUZZ_LOG, code=77, artifact="crash-1"), "crashes"),
    (reply(log=FUZZ_LOG, artifact="leak-1"), "crashes"),
    (reply(log=FUZZ_LOG, artifact="oom-1"), "crashes"),
    (reply(log=FUZZ_LOG, artifact="timeout-1"), "crashes"),
    (reply(log=FUZZ_LOG + "ERROR: libFuzzer: out-of-memory\n", code=71), "71: ERROR: libFuzzer: out-of-memory"),
    (reply(log="INFO: Loaded 1 modules\n"), "no completed run"),
    (reply(log=FUZZ_LOG.replace("54321", "999")), "runs"),
])
def test_fuzz_failures_fail_their_case(programs, tmp_path, answer, reason):
    programs.replies["fuzz/fuzz_hpack"] = answer
    require_failure(fuzz_suite, tmp_path, "fuzz_hpack", reason)
    assert len(list((tmp_path / "out").glob("fuzz_hpack-*-1"))) == bool(answer[3])


def test_slow_input_is_no_crash(programs, tmp_path):
    programs.replies["fuzz/fuzz_hpack"] = reply(log=FUZZ_LOG, artifact="slow-unit-1")
    assert run_suite(fuzz_suite, tmp_path)[1]["fuzz_hpack"]["metrics"]["crashes"] == 0


def test_early_end_fails_the_fuzz_run(programs, tmp_path, monkeypatch):
    monkeypatch.setattr(time, "monotonic", functools.partial(next, iter(x / 1000 for x in range(1 << 20))))
    code, rows = run_suite(fuzz_suite, tmp_path)
    assert code == 1
    assert all("seconds" in rows[target]["error"] for target in fuzz_suite.FUZZERS)


@pytest.mark.parametrize("log", [
    "", "stat::average_exec_per_sec: 5\n", "#8 stat::number_of_executed_units: 5 cov\n", FUZZ_LOG * 2])
def test_unusable_fuzz_log_is_rejected(log):
    with pytest.raises(RuntimeError, match="no completed run"):
        fuzz_suite.executed_units(log)


def test_every_target_has_compact_seeds():
    names = {path.stem for path in (ledger.ROOT / "fuzz").glob("fuzz_*.cc")}
    assert names == set(fuzz_suite.FUZZERS) == {path.name for path in fuzz_suite.CORPUS.iterdir()}
    for target in fuzz_suite.FUZZERS:
        sizes = [path.stat().st_size for path in (fuzz_suite.CORPUS / target).iterdir()]
        assert len(sizes) >= 5 and 0 < min(sizes) and max(sizes) <= 4096


@pytest.mark.parametrize("changes", [{"mismatches": 1}, {"plans": 4}, {"inputs": 9}])
def test_equivalence_defects_fail_their_case(programs, tmp_path, changes):
    metrics = {"inputs": 14, "plans": 5, "mismatches": 0} | changes
    programs.replies[f"clang-debug/{fuzz_suite.DRIVER} equiv_websocket"] = reply(metrics, log="text in chunks of plan 2")
    code, rows = run_suite(fuzz_suite, tmp_path)
    assert code == 1
    assert next(iter(changes)) in rows["equiv_websocket"]["error"]


@pytest.mark.parametrize("protocol", fuzz_suite.PROTOCOLS)
def test_corruption_control_needs_every_input(programs, tmp_path, capfd, protocol):
    programs.replies[f"clang-debug/{fuzz_suite.DRIVER} {protocol} corrupt_chunk"] = reply(
        {"inputs": 14, "mismatches": 13})
    require_failure(fuzz_suite, tmp_path, "neg_equiv_corrupt_chunk", "violation")
    assert f"missed: ['{protocol}']" in capfd.readouterr().err


@pytest.mark.parametrize("changes, reason", [
    ({"unreported_failures": 1}, "unreported_failures"),
    ({"aborts": 1}, "aborts"),
    ({"paths": 4}, "paths"),
    ({"injected_failures": 99}, "injected_failures"),
    ({"leaked_operations": 2}, "2 operations leaked memory"),
])
def test_allocation_defects_fail_their_case(programs, tmp_path, changes, reason):
    key = f"clang-debug/{fuzz_suite.DRIVER} injected_oom"
    programs.replies[key] = reply(json.loads(programs.replies[key][1]) | changes)
    require_failure(fuzz_suite, tmp_path, "injected_oom", reason)


@pytest.mark.parametrize("suffix, answer, reason", [
    ("", reply(code=66, log=RACE_LOG), "data_races"),
    ("", reply(code=66, log="WARNING: ThreadSanitizer: lock-order-inversion (pid=1)\n"), "exited with 66"),
    ("", reply({"threads": 2, "rounds": 100}), "used 2 threads"),
    ("", reply({"threads": 4, "rounds": 99}), "rounds"),
    (" data_race", reply({"threads": 4, "rounds": 5}), "did not detect a deliberate race"),
    (" data_race", reply(code=66, log="FATAL: ThreadSanitizer: unexpected memory mapping\n"), "did not detect"),
])
def test_race_defects_fail_their_case(programs, tmp_path, suffix, answer, reason):
    programs.replies[f"clang-tsan/{fuzz_suite.DRIVER} tsan_runtime{suffix}"] = answer
    require_failure(fuzz_suite, tmp_path, "tsan_runtime", reason)


def test_time_limit_stops_the_whole_group(tmp_path):
    program = ("import subprocess, time; child = subprocess.Popen(['sleep', '60']); "
               "print(child.pid, flush=True); time.sleep(60)")
    outcome = chaos_suite.execute([sys.executable, "-c", program], tmp_path, "slow", 2)
    assert outcome.code is None and "exceeded its time limit" in outcome.explain()
    command = ["ps", "-o", "stat=", "-p", outcome.output.strip()]
    state = subprocess.run(command, capture_output=True, text=True, check=False).stdout
    assert not state.strip() or state.startswith("Z")


@pytest.mark.parametrize("name", ["proactor_chaos_driver.cc", "equiv_oom_driver.cc"])
def test_runner_names_exist_in_the_driver(name):
    text = (ledger.ROOT / "bins" / name).read_text(encoding="utf-8")
    if name == "proactor_chaos_driver.cc":
        expected = {*chaos_suite.ROUNDS, *chaos_suite.MUTANTS}
    else:
        expected = {*fuzz_suite.PROTOCOLS, "injected_oom", "tsan_runtime", "data_race", "corrupt_chunk"}
    assert expected <= set(re.findall(r'"([a-z0-9_]+)"', text))
