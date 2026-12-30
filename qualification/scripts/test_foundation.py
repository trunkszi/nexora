"""Offline tests of the qualification foundation. They start no workload and need no toolchain, container or network."""
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import ledger
import prepare_host
import pytest
import run

SCRIPTS = Path(ledger.__file__).parent
SPECS = ledger.check_specs()
CASES = {
    "proto_conformance": "ws_autobahn_server ws_autobahn_client h2spec hpack h2_resilience http1_garden",
    "tls_interop": "openssl_client openssl_server go_client go_server rustls_client rustls_server nginx tls12_downgrade "
                   "missing_alpn trailing_dot_sni fatal_alert_flush truncated_eof x509_limbo weak_credentials",
    "proactor_dma_chaos": "in_flight_event_driven in_flight_sqpoll shared_ring_routes large_https_upload "
                          "large_wss_frame peer_reset_sigpipe read_timeout_keeps_socket",
    "fuzz_equiv_ub": "fuzz_http1 fuzz_hpack fuzz_h2_connection fuzz_ws_codec fuzz_tls_session fuzz_uri_headers "
                     "equiv_http1 equiv_http2 equiv_websocket equiv_tls injected_oom tsan_runtime",
    "dns_pool_gateway_resilience": "dns_dual_stack origin_pool redirect_security server_isolation responder_lifecycle",
    "bench_soak_tma": "h1_wrk2 h2_h2load ws_echo ring_modes steady_state codegen_and_pmu mixed_soak",
}
CONTROLS = {
    "proto_conformance.neg_ws_unchecked_utf8": "autobahn_utf8_failure",
    "proto_conformance.neg_h2_zero_window_update": "h2spec_window_update_zero",
    "proto_conformance.neg_h2_continuation_flood": "h2_continuation_flood_unbounded",
    "tls_interop.neg_skip_hostname_check": "tls_hostname_bypass_caught",
    "tls_interop.neg_accept_tls12_downgrade": "tls12_downgrade_caught",
    "proactor_dma_chaos.neg_uring_fd_or_timer_leak": "uring_fd_or_timer_leak_caught",
    "fuzz_equiv_ub.neg_equiv_corrupt_chunk": "equiv_event_mismatch",
    "dns_pool_gateway_resilience.neg_redirect_https_downgrade": "https_downgrade_followed",
    "dns_pool_gateway_resilience.neg_bad_peer_aborts_server": "healthy_peer_dropped",
    "bench_soak_tma.neg_steady_alloc_injected": "steady_heap_allocation_detected",
}
SUITE = "dns_pool_gateway_resilience"
CONTROL = f"{SUITE}.neg_bad_peer_aborts_server"
MATRIX = "gateway_resilience_matrix.json"
NETWORK = {"loopback interface": "up", "IPv4 routes": []}


def passing_metrics(rules, mode):
    """Metrics that meet every rule exactly at its limit."""
    limits = {name: ledger.rule_for(rule, mode) for name, rule in rules.items()}
    return {name: rule.get("min", rule.get("max")) if isinstance(rule, dict) else rule for name, rule in limits.items()}


def passing_rows(suite=SUITE, mode="quick"):
    spec = SPECS[suite]
    rows = [ledger.record(case, mode, "PASS", metrics=passing_metrics(rules, mode))
            for case, rules in spec["cases"].items()]
    return rows + [ledger.record(case, mode, "NEG_CAUGHT", metrics={
        "violation": control["violation"], **passing_metrics(control["metrics"], mode),
    }) for case, control in spec["negative_controls"].items()]


@pytest.fixture(autouse=True)
def isolated_host(tmp_path, monkeypatch):
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: NETWORK))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("QUAL_LOCK_HELD", raising=False)


@pytest.fixture
def spec_copy(tmp_path, monkeypatch):
    """A writable copy of the specifications. The returned function edits one file and renews its checksum."""
    shutil.copytree(ledger.ROOT / "spec", tmp_path / "copy/spec")
    monkeypatch.setattr(ledger, "ROOT", tmp_path / "copy")
    spec = tmp_path / "copy/spec"

    def edit(name, change):
        data = json.loads((spec / name).read_text())
        change(data)
        (spec / name).write_text(json.dumps(data))
        (spec / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in sorted(spec.glob("*.json"))))

    edit.path = spec
    return edit


# Specifications


def test_specs_contain_the_agreed_cases():
    assert list(SPECS) == list(CASES)
    for suite, names in CASES.items():
        assert list(SPECS[suite]["cases"]) == [f"{suite}.{name}" for name in names.split()]
    controls = {case: control["violation"] for spec in SPECS.values() for case, control in spec["negative_controls"].items()}
    assert controls == CONTROLS
    assert {suite: len(spec["negative_controls"]) for suite, spec in SPECS.items()} == ledger.SUITES


def test_agreed_thresholds():
    def rule(case, metric, mode="quick"):
        return ledger.rule_for(SPECS[case.partition(".")[0]]["cases"][case][metric], mode)

    for side in ("server", "client"):
        assert [rule(f"proto_conformance.ws_autobahn_{side}", "executed", mode) for mode in ledger.MODES] == [120, 301]
    assert rule("proto_conformance.h2spec", "executed") == 147
    assert [rule("proto_conformance.hpack", "stories", mode) for mode in ledger.MODES] == [162, 446]
    assert [rule("tls_interop.x509_limbo", "executed", mode) for mode in ledger.MODES] == [186, 9758]
    for rules in SPECS["proactor_dma_chaos"]["cases"].values():
        assert rules["fd_delta"] == rules["lsan_leaks"] == rules["uaf"] == 0
    steady = SPECS["bench_soak_tma"]["cases"]["bench_soak_tma.steady_state"]
    assert steady["operations"] == {"min": 100000} and steady["heap_allocations"] == steady["extra_syscalls"] == 0
    soak = SPECS["bench_soak_tma"]["cases"]["bench_soak_tma.mixed_soak"]
    assert soak["rss_drift_mib"] == {"max": 2} and soak["fd_delta"] == soak["leaked_slots"] == 0


def test_counts_match_parameters():
    proto, tls, chaos, fuzz, gateway, bench = (spec["parameters"] for spec in SPECS.values())
    expected = {
        "proto_conformance.h2_resilience": {"attacks": proto["h2_attacks"], "healthy_after_attack": proto["h2_attacks"]},
        "proto_conformance.http1_garden": {"vectors": proto["http1_garden_vectors"],
                                           "round_trips": proto["http1_round_trips"]},
        "tls_interop.truncated_eof": {"cuts": tls["truncated_eof_cuts"]},
        "tls_interop.weak_credentials": {"attempts": tls["weak_credentials"]},
        "proactor_dma_chaos.in_flight_sqpoll": {"events": chaos["in_flight_events"]},
        "fuzz_equiv_ub.equiv_http1": {"plans": fuzz["chunk_plans"]},
        "fuzz_equiv_ub.injected_oom": {"paths": fuzz["oom_paths"]},
        "dns_pool_gateway_resilience.dns_dual_stack": {"scenarios": gateway["dns_scenarios"]},
        "dns_pool_gateway_resilience.origin_pool": {"scenarios": gateway["pool_scenarios"]},
        "dns_pool_gateway_resilience.redirect_security": {"scenarios": gateway["redirect_scenarios"]},
        "dns_pool_gateway_resilience.server_isolation": {"bad_peers": gateway["bad_peers"]},
        "dns_pool_gateway_resilience.responder_lifecycle": {"scenarios": gateway["responder_scenarios"]},
        "bench_soak_tma.ring_modes": {"modes": bench["ring_modes"]},
        "bench_soak_tma.codegen_and_pmu": {"probes": bench["codegen_probes"]},
    }
    for case, metrics in expected.items():
        for metric, values in metrics.items():
            assert SPECS[case.partition(".")[0]]["cases"][case][metric] == len(values), f"{case} {metric}"
    matrix = tls["matrix"]
    combinations = len(matrix["alpn"]) * len(matrix["mtls"])
    assert SPECS["tls_interop"]["cases"]["tls_interop.go_client"]["handshakes"] == {"min": combinations}
    assert SPECS["tls_interop"]["cases"]["tls_interop.nginx"]["handshakes"] == {
        "min": combinations * len(matrix["ciphers"])}


def test_http1_vectors_are_complete():
    parameters = SPECS["proto_conformance"]["parameters"]
    vectors = parameters["http1_garden_vectors"]
    assert parameters["http1_reject_includes_incomplete"] is True and len({vector["id"] for vector in vectors}) == len(vectors)
    for vector in vectors:
        assert vector["wire"].isascii() and vector["expected"] in ("accept", "reject")
        kind = {"id", "kind", "wire", "expected"} | ({"request_method", "eof"} if vector["kind"] == "response" else set())
        result = {"status"} if vector["kind"] == "response" else {"method", "target"}
        required = kind | (result | {"body_len", "remaining_bytes"} if vector["expected"] == "accept" else set())
        assert required <= vector.keys() <= required | {"connection", "trailers"}, vector["id"]


def test_altered_spec_is_rejected(spec_copy):
    ledger.check_specs()
    path = spec_copy.path / "proto_matrix.json"
    path.write_text(path.read_text().replace("147", "1", 1))
    with pytest.raises(ledger.SpecError, match="checksum mismatch for proto_matrix.json"):
        ledger.check_specs()


def test_unlisted_and_missing_specs_are_rejected(spec_copy):
    (spec_copy.path / "extra.json").write_text("{}")
    with pytest.raises(ledger.SpecError, match="exactly"):
        ledger.check_specs()
    (spec_copy.path / "extra.json").unlink()
    (spec_copy.path / ledger.SCHEMA).unlink()
    with pytest.raises(ledger.SpecError, match="exactly"):
        ledger.check_specs()


@pytest.mark.parametrize("name, change", [
    (MATRIX, lambda s: s.pop(SUITE)),
    (MATRIX, lambda s: s[SUITE].pop("requirements")),
    (MATRIX, lambda s: s[SUITE]["requirements"].pop("images")),
    (MATRIX, lambda s: s[SUITE]["requirements"]["commands"].update(perf="(")),
    (MATRIX, lambda s: s[SUITE]["requirements"]["corpora"].update(x={"url": "https://localhost/x"})),
    (MATRIX, lambda s: s[SUITE]["requirements"]["corpora"].update(x={"repository": "x", "commit": "main"})),
    (MATRIX, lambda s: s[SUITE]["cases"].clear()),
    (MATRIX, lambda s: s[SUITE]["cases"].update({"tls_interop.x": {"n": 1}})),
    (MATRIX, lambda s: s[SUITE]["cases"].update({f"{SUITE}.x": {"n": True}})),
    (MATRIX, lambda s: s[SUITE]["cases"].update({f"{SUITE}.x": {"n": {"at_least": 1}}})),
    (MATRIX, lambda s: s[SUITE]["cases"].update({f"{SUITE}.x": {"errors": 0}})),
    (MATRIX, lambda s: s[SUITE]["cases"].update({f"{SUITE}.x": {"n": {"max": 5}}})),
    (MATRIX, lambda s: s[SUITE]["cases"].update({f"{SUITE}.x": {"n": {"quick": 1, "full": 0}}})),
    (MATRIX, lambda s: s[SUITE]["negative_controls"].popitem()),
    (MATRIX, lambda s: s[SUITE]["negative_controls"][CONTROL].update(violation="")),
    (MATRIX, lambda s: s[SUITE]["negative_controls"][CONTROL].pop("metrics")),
    (ledger.SCHEMA, lambda s: s["properties"]["suite"]["enum"].pop()),
    (ledger.SCHEMA, lambda s: s.clear()),
])
def test_inconsistent_spec_is_rejected(spec_copy, name, change):
    spec_copy(name, change)
    with pytest.raises(ledger.SpecError):
        ledger.check_specs()


# Records and reconciliation


@pytest.mark.parametrize("change", [
    {"schema_version": 2}, {"schema_version": True}, {"repo": "other"}, {"suite": "other"}, {"case_id": ""},
    {"case_id": 1}, {"mode": "soak"}, {"status": "SKIP"}, {"duration_ms": -1}, {"duration_ms": float("nan")},
    {"duration_ms": True}, {"metrics": []}, {"metrics": {"x": float("inf")}}, {"error": 1}, {"extra": 0},
])
def test_schema_rejects(change):
    row = passing_rows()[0]
    ledger.validate_record(row)
    with pytest.raises(ValueError):
        ledger.validate_record(row | change)


def test_schema_requires_every_field():
    row = passing_rows()[0]
    for name in row:
        with pytest.raises(ValueError):
            ledger.validate_record({key: value for key, value in row.items() if key != name})


def test_ledger_round_trip(tmp_path):
    path = tmp_path / "results.jsonl"
    rows = [*passing_rows(), ledger.record(CONTROL, "quick", "FAIL", error="a\u2028b")]
    ledger.write_ledger(path, rows)
    assert ledger.read_ledger(path) == rows
    path.write_text(path.read_text() + "{}\n")
    with pytest.raises(ValueError, match=f"results.jsonl:{len(rows) + 1}"):
        ledger.read_ledger(path)
    path.write_text("")
    with pytest.raises(ValueError, match="empty"):
        ledger.read_ledger(path)


@pytest.mark.parametrize("mode", ledger.MODES)
@pytest.mark.parametrize("suite", ledger.SUITES)
def test_every_metric_is_enforced(suite, mode):
    assert ledger.reconcile(passing_rows(suite, mode), suite, mode, SPECS[suite]) == []
    for position, row in enumerate(passing_rows(suite, mode)):
        for name in row["metrics"]:
            rows = passing_rows(suite, mode)
            del rows[position]["metrics"][name]
            problems = ledger.reconcile(rows, suite, mode, SPECS[suite])
            assert len(problems) == 1 and problems[0].startswith(f"{row['case_id']}: ") and name in problems[0]


@pytest.mark.parametrize("change, reason", [
    (lambda rows: rows.pop(0), "dns_dual_stack: missing"),
    (lambda rows: rows.pop(), "neg_bad_peer_aborts_server: missing"),
    (lambda rows: rows.append(rows[0]), "repeated"),
    (lambda rows: rows.append(ledger.record(f"{SUITE}.other", "quick", "PASS")), "not a quick case"),
    (lambda rows: rows.append(passing_rows("tls_interop")[0]), "not a quick case"),
    (lambda rows: rows[0].update(mode="full"), "not a quick case"),
    (lambda rows: rows[0].update(status="FAIL", error="lost"), "expected PASS, got FAIL (lost)"),
    (lambda rows: rows[0].update(status="NEG_CAUGHT"), "expected PASS, got NEG_CAUGHT"),
    (lambda rows: rows[0].update(status="SKIP"), "invalid record"),
    (lambda rows: rows[-1].update(status="PASS"), "expected NEG_CAUGHT, got PASS"),
    (lambda rows: rows[-1].update(status="FAIL"), "expected NEG_CAUGHT, got FAIL"),
    (lambda rows: rows[-1]["metrics"].pop("violation"), "expected violation healthy_peer_dropped, got None"),
    (lambda rows: rows[-1]["metrics"].update(violation="other"), "expected violation healthy_peer_dropped, got other"),
    (lambda rows: rows[-1]["metrics"].update(baseline_accepted=0), "metric baseline_accepted"),
    (lambda rows: rows[-1]["metrics"].update(mutants_rejected=0), "metric mutants_rejected"),
    (lambda rows: rows[0]["metrics"].update(scenarios=1), "metric scenarios"),
    (lambda rows: rows[0]["metrics"].update(failures=False), "metric failures"),
    (lambda rows: rows[1]["metrics"].update(origins=32), "metric origins"),
])
def test_reconcile_reports(change, reason):
    rows = passing_rows()
    change(rows)
    assert any(reason in problem for problem in ledger.reconcile(rows, SUITE, "quick", SPECS[SUITE]))


@pytest.mark.parametrize("value, accepted", [(-0.5, True), (2.0, True), (2.01, False), (float("nan"), False)])
def test_reconcile_applies_upper_limit(value, accepted):
    suite, rows = "bench_soak_tma", passing_rows("bench_soak_tma")
    next(row for row in rows if "rss_drift_mib" in row["metrics"])["metrics"]["rss_drift_mib"] = value
    assert (ledger.reconcile(rows, suite, "quick", SPECS[suite]) == []) is accepted


# Suite programs


def suite_functions(**replaced):
    functions = {row["case_id"]: lambda _ctx, metrics=row["metrics"]: metrics for row in passing_rows()}
    return functions | {f"{SUITE}.{name}": function for name, function in replaced.items()}


def test_suite_main_records_every_case(tmp_path):
    contexts = []

    def origin_pool(ctx):
        contexts.append(ctx)
        assert os.environ["QUAL_LOCK_HELD"] == "1"
        return passing_metrics(SPECS[SUITE]["cases"][f"{SUITE}.origin_pool"], "quick")

    arguments = ["--out-dir", str(tmp_path), "--cache-dir", str(tmp_path / "cache")]
    assert ledger.suite_main(SUITE, suite_functions(origin_pool=origin_pool), arguments) == 0
    rows = ledger.read_ledger(tmp_path / ledger.RESULTS)
    assert ledger.reconcile(rows, SUITE, "quick", SPECS[SUITE]) == []
    assert contexts == [ledger.RunContext("quick", tmp_path, False, tmp_path / "cache", SPECS[SUITE]["parameters"])]


@pytest.mark.parametrize("name, metrics, error", [
    ("origin_pool", None, "case aborted"),
    ("origin_pool", {"scenarios": 1, "failures": 0, "origins": 33, "fd_delta": 0}, "metric scenarios is 1"),
    ("origin_pool", {"scenarios": float("nan")}, "case aborted"),
    ("neg_bad_peer_aborts_server", {"baseline_accepted": 1, "mutants_rejected": 1}, "expected violation"),
])
def test_suite_main_fails_broken_case(tmp_path, capsys, name, metrics, error):
    functions = suite_functions(**{name: lambda _ctx: metrics})
    assert ledger.suite_main(SUITE, functions, ["--out-dir", str(tmp_path)]) == 1
    rows = {row["case_id"]: row for row in ledger.read_ledger(tmp_path / ledger.RESULTS)}
    assert [case for case, row in rows.items() if row["status"] == "FAIL"] == [f"{SUITE}.{name}"]
    assert error in rows[f"{SUITE}.{name}"]["error"] and error in capsys.readouterr().err


def test_suite_main_discards_results_after_network_change(tmp_path, monkeypatch, capsys):
    snapshots = iter([NETWORK, NETWORK | {"IPv4 routes": ["leaked"]}])
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: next(snapshots)))
    assert ledger.suite_main(SUITE, suite_functions(), ["--out-dir", str(tmp_path)]) == 1
    rows = ledger.read_ledger(tmp_path / ledger.RESULTS)
    assert len(rows) == 7 and {row["status"] for row in rows} == {"FAIL"}
    assert "the host network changed: IPv4 routes" in capsys.readouterr().err


# Host protection


def test_child_environment(monkeypatch):
    monkeypatch.setenv("LD_PRELOAD", "original.so")
    monkeypatch.setenv("CMAKE_BUILD_PARALLEL_LEVEL", "64")
    env = ledger.clean_env({"LD_PRELOAD": "extra.so", "A": "b"})
    assert "LD_PRELOAD" not in env and env["A"] == "b" and os.environ["LD_PRELOAD"] == "original.so"
    assert env["CMAKE_BUILD_PARALLEL_LEVEL"] == env["VCPKG_MAX_CONCURRENCY"] == "3"


def lock_is_free():
    with ledger.LOCK_PATH.open() as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True


def test_nested_lock_does_not_wait():
    with ledger.heavy_lock():
        assert ledger.clean_env()["QUAL_LOCK_HELD"] == "1" and not lock_is_free()
        with ledger.heavy_lock():
            pass
        assert os.environ["QUAL_LOCK_HELD"] == "1" and not lock_is_free()
    assert "QUAL_LOCK_HELD" not in os.environ and lock_is_free()


def test_stale_claim_still_locks(monkeypatch):
    monkeypatch.setenv("QUAL_LOCK_HELD", "1")
    with ledger.heavy_lock():
        assert not lock_is_free()
    assert lock_is_free() and os.environ["QUAL_LOCK_HELD"] == "1"


def test_outer_lock_waits(monkeypatch):
    modes = []
    monkeypatch.setattr(ledger.fcntl, "flock", lambda _descriptor, mode: modes.append(mode))
    with ledger.heavy_lock():
        pass
    assert modes == [fcntl.LOCK_EX]


def test_lock_file_is_never_followed(tmp_path):
    target = tmp_path / "target"
    ledger.LOCK_PATH.symlink_to(target)
    with pytest.raises(OSError), ledger.heavy_lock():
        pass
    assert not target.exists()


@pytest.fixture
def network(monkeypatch):
    """Replace the answers of the ip command. The key is its argument list."""
    answers = {
        "addr show lo": [{"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}]}],
        "route show": [{"dst": "default", "dev": "eth0", "flags": []}],
        "-6 route show": [], "rule show": [{"priority": 0}], "-6 rule show": [{"priority": 0}],
    }
    monkeypatch.undo()
    monkeypatch.setattr(ledger, "_ip", lambda *arguments: answers[" ".join(arguments)])
    return answers


@pytest.mark.parametrize("query, entry, name", [
    ("addr show lo", {"ifname": "lo", "addr_info": [{"local": "127.0.0.2"}]}, "loopback interface"),
    ("route show", {"dst": "192.0.2.0/24", "dev": "veth-leaked"}, "IPv4 routes"),
    ("-6 route show", {"dst": "2001:db8::/32", "dev": "eth0"}, "IPv6 routes"),
    ("rule show", {"priority": 100}, "IPv4 rules"),
    ("-6 rule show", {"priority": 100}, "IPv6 rules"),
])
def test_network_drift_is_rejected(network, query, entry, name):
    with pytest.raises(ledger.HostNetworkError, match=f"changed: {name}$"), ledger.HostNetGuard():
        network[query] = [*network[query], entry]


def test_idle_host_is_no_drift(network):
    with ledger.HostNetGuard():
        network["route show"] = [
            {"dst": "198.51.100.0/24", "dev": "docker0", "flags": ["linkdown"]}, {"dst": "fe80::/64", "dev": "veth0a1b2c3"},
            {"dst": "default", "dev": "eth0", "flags": ["linkdown"], "expires": 5},
        ]


def test_unusable_loopback_is_rejected(network):
    network["addr show lo"] = [{"ifname": "lo", "addr_info": []}]
    with pytest.raises(ledger.HostNetworkError, match="127.0.0.1"), ledger.HostNetGuard():
        pass


def test_network_guard_keeps_termination_code(network):
    with pytest.raises(SystemExit, match="143"), ledger.HostNetGuard():
        network["rule show"] = []
        raise SystemExit(143)


# Builds


@pytest.fixture
def commands(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(ledger, "ROOT", tmp_path / "qualification")
    monkeypatch.setattr(ledger, "REPOSITORY", tmp_path)
    monkeypatch.setattr(ledger.subprocess, "run", lambda argv, **options: calls.append((argv, options)))
    return calls


@pytest.mark.parametrize("tree, options", [
    ("clang-release", ["-DNEXORA_TOOLCHAIN_NAME=clang-glibc", "-DCMAKE_BUILD_TYPE=Release"]),
    ("clang-asan-ubsan", ["-DNEXORA_ENABLE_SANITIZERS=ON"]),
    ("clang-tsan", ["-DNEXORA_QUALIFICATION_ENABLE_TSAN=ON"]),
    ("gcc-debug", ["-DNEXORA_TOOLCHAIN_NAME=gcc-glibc", "-DCMAKE_BUILD_TYPE=Debug"]),
])
def test_build_is_bounded(commands, tmp_path, tree, options):
    directory = tmp_path / "qualification/build" / tree
    assert ledger.build(tree, "tls_driver", "ws_client") == directory
    (configure, _), (compile_targets, _) = commands
    assert set(options) <= set(configure)
    assert compile_targets == ["cmake", "--build", str(directory), "--parallel", "3", "--target", "tls_driver", "ws_client"]
    for _, call in commands:
        env = call["env"]
        assert call["check"] and "LD_PRELOAD" not in env
        assert env["CMAKE_BUILD_PARALLEL_LEVEL"] == env["VCPKG_MAX_CONCURRENCY"] == "3"
        assert Path(env["TMPDIR"]).is_relative_to(directory) and Path(env["TMPDIR"]).is_dir()
        assert Path(env["VCPKG_DEFAULT_BINARY_CACHE"]).is_dir()


@pytest.mark.parametrize("targets", [(), ("all",)])
def test_build_requires_named_targets(commands, targets):
    with pytest.raises(ValueError):
        ledger.build("clang-release", *targets)
    assert commands == []


def test_every_planned_driver_is_registered():
    text = (ledger.ROOT / "CMakeLists.txt").read_text()
    detail, single = re.findall(r"foreach\(driver IN ITEMS ([^)]+)\)", text)
    assert detail.split() == ["h2_server", "ws_server", "ws_client", "hpack_driver", "http1_garden_driver", "tls_driver"]
    assert single.split() == ["proactor_chaos_driver", "equiv_oom_driver", "gateway_resilience_driver", "bench_soak_driver"]


# Host report


@pytest.fixture
def program(tmp_path, monkeypatch):
    """Create fake programs. PATH contains only tmp_path/bin."""
    shell = shutil.which("sh")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    monkeypatch.setenv("TOOLCHAIN_ROOT", str(tmp_path / "sdk"))

    def create(name, output, code=0):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!{shell}\necho '{output}'\nexit {code}\n")
        path.chmod(0o755)
        return path

    return create


def test_find_tool_skips_broken_wrapper(program, tmp_path):
    program("bin/perf", "WARNING: perf not found for kernel", 2)
    working = program("usr/lib/linux-tools-1/perf", "perf version 1.0")
    assert prepare_host.find_tool("perf", "^perf version", tmp_path) == (working, "perf version 1.0")


def test_find_tool_reads_wrk2_usage(program):
    path = program("bin/wrk2", "wrk 4.0.0 [epoll]", 1)
    assert prepare_host.find_tool("wrk2", r"^wrk 4\.") == (path, "wrk 4.0.0 [epoll]")


@pytest.mark.parametrize("name", ["clang-glibc", "gcc-glibc"])
def test_find_tool_uses_toolchain_root(program, name):
    path = program(f"sdk/{name}/{prepare_host.COMPILERS[name]}", "some compiler")
    assert prepare_host.find_tool(name) == (path, "some compiler")


def test_missing_runtime_is_reported(program, tmp_path):
    program("sdk/clang-glibc/bin/clang++", str(tmp_path / "resources"))
    with pytest.raises(prepare_host.Unavailable, match="does not contain"):
        prepare_host.find_runtime("libclang_rt.tsan-x86_64.a")
    library = tmp_path / "resources/lib/linux/libclang_rt.tsan-x86_64.a"
    library.parent.mkdir(parents=True)
    library.touch()
    assert prepare_host.find_runtime(library.name) == library


def test_missing_and_wrong_tools(program, capsys, tmp_path):
    for name, pattern in prepare_host.COMMON_COMMANDS.items():
        output = {"clang-glibc": "clang version 21.0", "gcc-glibc": "g++ (GCC) 16.2.0", "cmake": "cmake version 4.0",
                  "ninja": "1.13"}.get(name) or pattern.removeprefix("^")
        program(f"sdk/{name}/{prepare_host.COMPILERS[name]}" if name in prepare_host.COMPILERS else f"bin/{name}", output)
    program("bin/docker", "Docker version 29")
    program("bin/h2load", "h2load nghttp2/1.59.0")
    program("bin/perf", "perf version 6.8")
    arguments = ["--suite", "bench_soak_tma", "--json", "--cache-dir", str(tmp_path / "cache")]

    def report(*extra):
        code = prepare_host.main([*arguments, *extra])
        return code, json.loads(capsys.readouterr().out)

    code, found = report()
    assert code == 2 and len(found["errors"]) == 1 and found["errors"][0].startswith("wrk2: not found")
    program("bin/wrk2", "wrk 3.0")
    code, found = report("--check")
    assert code == 0 and found["ready"] and "does not match" in found["warnings"][0]
    code, found = report("--strict-tools")
    assert code == 2 and found["warnings"] == [] and "does not match" in found["errors"][0]
    program("bin/wrk2", "wrk 4.0.0")
    assert report("--strict-tools")[0] == 0


def git(path, *arguments):
    identity = ("-c", "user.name=test", "-c", "user.email=test@localhost", "-c", "commit.gpgsign=false")
    return subprocess.run(["git", "-C", str(path), *identity, *arguments], capture_output=True, text=True, check=True).stdout


def test_checkout_comes_from_verified_sibling(tmp_path):
    sibling, path = tmp_path / "sibling", tmp_path / "cache/corpus"
    sibling.mkdir()
    git(sibling, "init", "--quiet")
    (sibling / "story").write_text("1")
    git(sibling, "add", "story")
    git(sibling, "commit", "--quiet", "-m", "story")
    source = {"repository": str(tmp_path / "missing"), "commit": git(sibling, "rev-parse", "HEAD").strip()}
    with pytest.raises(prepare_host.Unavailable, match="no checkout"):
        prepare_host.find_corpus(path, source, sibling)
    assert prepare_host.find_corpus(path, source, sibling, fetch=True) == source["commit"]
    assert (path / "story").read_text() == "1"
    (path / "story").write_text("2")
    with pytest.raises(prepare_host.Unavailable, match="local changes"):
        prepare_host.find_corpus(path, source, sibling, fetch=True)


def test_file_comes_from_verified_source(tmp_path):
    sibling, origin, path = tmp_path / "sibling.json", tmp_path / "origin.json", tmp_path / "cache/corpus.json"
    sibling.write_text("altered")
    origin.write_text("pinned")
    source = {"url": origin.as_uri(), "sha256": hashlib.sha256(b"pinned").hexdigest()}
    assert prepare_host.find_corpus(path, source, sibling, fetch=True) == source["sha256"]
    assert path.read_text() == "pinned"
    path.unlink()
    origin.write_text("altered")
    with pytest.raises(prepare_host.Unavailable, match="does not match"):
        prepare_host.find_corpus(path, source, sibling, fetch=True)
    assert not path.exists()
    sibling.write_text("pinned")
    assert prepare_host.find_corpus(path, source, sibling, fetch=True) == source["sha256"]


# Orchestration


WRITES_ROWS = """
import argparse, os, sys
from pathlib import Path
parser = argparse.ArgumentParser()
parser.add_argument("--mode")
parser.add_argument("--out-dir", type=Path)
parser.add_argument("--cache-dir", type=Path, required=True)
parser.add_argument("--strict-tools", action="store_true")
args = parser.parse_args()
assert args.mode == "quick" and "LD_PRELOAD" not in os.environ and os.environ["QUAL_LOCK_HELD"] == "1"
rows = Path(__file__).with_suffix(".jsonl").read_text()
(args.out_dir / "results.jsonl").write_text(rows)
"""
READY = {"errors": [], "warnings": [], "ready": True}


@pytest.fixture
def programs(tmp_path, monkeypatch):
    """Install fake suite programs in place of the real ones."""
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    monkeypatch.setattr(run, "SCRIPTS", scripts)
    monkeypatch.setattr(prepare_host, "inspect", lambda *_, **__: READY)
    monkeypatch.setenv("LD_PRELOAD", "")

    def install(suite, rows=None, source=WRITES_ROWS):
        (scripts / f"run_{suite}.py").write_text(source)
        (scripts / f"run_{suite}.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in (passing_rows(suite) if rows is None else rows)))

    return install


def test_run_all_passes(programs, tmp_path, capsys):
    for suite in ledger.SUITES:
        programs(suite)
    assert run.main(["--out-dir", str(tmp_path / "out"), "--strict-tools"]) == 0
    rows = ledger.read_ledger(tmp_path / "out/results.jsonl")
    assert len(rows) == 61 and sum(row["status"] == "NEG_CAUGHT" for row in rows) == 10
    assert json.loads((tmp_path / "out/host.json").read_text())["ready"]
    assert "PASS: " in capsys.readouterr().out


@pytest.mark.parametrize("rows, source, reason", [
    (lambda: passing_rows()[1:], WRITES_ROWS, "dns_dual_stack: missing"),
    (lambda: [*passing_rows()[:-1], ledger.record(CONTROL, "quick", "PASS")], WRITES_ROWS, "expected NEG_CAUGHT, got PASS"),
    (lambda: ledger.failed_rows(SUITE, "quick", "broken"), WRITES_ROWS, "expected PASS, got FAIL (broken)"),
    (passing_rows, WRITES_ROWS + "sys.exit(3)\n", "exited with 3"),
    (passing_rows, "", "left no usable results"),
    (lambda: [{"status": "PASS"}], WRITES_ROWS, "left no usable results"),
])
def test_run_reports_broken_suite(programs, tmp_path, capsys, rows, source, reason):
    programs(SUITE, rows(), source)
    assert run.main(["--suite", SUITE, "--out-dir", str(tmp_path / "out")]) == 1
    assert reason in capsys.readouterr().err


def test_run_fails_without_suite_program(programs, tmp_path, capsys):
    assert run.main(["--suite", SUITE, "--out-dir", str(tmp_path / "out")]) == 1
    rows = ledger.read_ledger(tmp_path / "out/results.jsonl")
    assert {row["status"] for row in rows} == {"FAIL"} and len(rows) == 7
    assert f"run_{SUITE}.py does not exist" in capsys.readouterr().err


def test_run_ignores_results_of_earlier_run(programs, tmp_path):
    programs(SUITE)
    arguments = ["--suite", SUITE, "--out-dir", str(tmp_path / "out")]
    assert run.main(arguments) == 0
    programs(SUITE, source="")
    assert run.main(arguments) == 1


def test_run_stops_after_network_change(programs, tmp_path, monkeypatch, capsys):
    for suite in ledger.SUITES:
        programs(suite)
    snapshots = iter([NETWORK, NETWORK, NETWORK, {**NETWORK, "loopback interface": "down"}])
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: next(snapshots)))
    assert run.main(["--out-dir", str(tmp_path / "out")]) == 1
    rows = ledger.read_ledger(tmp_path / "out/results.jsonl")
    assert {row["suite"] for row in rows if row["status"] != "FAIL"} == {"proto_conformance"} and len(rows) == 61
    assert not (tmp_path / "out/proactor_dma_chaos").exists()
    assert "the host network changed: loopback interface" in capsys.readouterr().err


def test_strict_run_stops_without_tools(programs, tmp_path, monkeypatch, capsys):
    programs(SUITE)
    report = {"errors": ["perf: not found"], "warnings": [], "ready": False}
    monkeypatch.setattr(prepare_host, "inspect", lambda *_, **__: report)
    arguments = ["--suite", SUITE, "--out-dir", str(tmp_path / "out")]
    assert run.main([*arguments, "--strict-tools"]) == 2
    assert not (tmp_path / "out/results.jsonl").exists() and "perf: not found" in capsys.readouterr().err
    assert run.main(arguments) == 0


def test_run_rejects_altered_spec(spec_copy, programs, tmp_path):
    programs(SUITE)
    (spec_copy.path / "SHA256SUMS").write_text("")
    assert run.main(["--suite", SUITE, "--out-dir", str(tmp_path / "out")]) == 2
    assert not (tmp_path / "out").exists()


# A suite that starts a process, and whose case must clean up when the suite is stopped.
WAITS = """
import subprocess, sys, time
from pathlib import Path
sys.path.insert(0, {scripts!r})
import ledger
ledger.LOCK_PATH = Path({lock!r})
ledger.HostNetGuard.snapshot = staticmethod(dict)
def case(_ctx):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    Path(__file__ + ".tmp").write_text(str(child.pid))
    Path(__file__ + ".tmp").rename(__file__ + ".pid")
    try:
        time.sleep(60)
    finally:
        Path(__file__ + ".cleaned").touch()
sys.exit(ledger.suite_main({suite!r}, {{"{suite}.origin_pool": case}}))
"""


def is_running(pid):
    with contextlib.suppress(FileNotFoundError):
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    return False


def wait_until(condition):
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.01)


@pytest.fixture
def waiting(programs, tmp_path):
    """Install the waiting suite. The returned function checks that it cleaned up and that its process ended."""
    programs(SUITE, source=WAITS.format(scripts=str(SCRIPTS), lock=str(tmp_path / "lock"), suite=SUITE))
    program = str(tmp_path / f"scripts/run_{SUITE}.py")

    def check():
        assert Path(program + ".cleaned").exists()
        pid = int(Path(program + ".pid").read_text())
        wait_until(lambda: not is_running(pid))
        assert lock_is_free()

    check.started = Path(program + ".pid")
    return check


def test_timeout_stops_the_whole_group(waiting, tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(run.TIMEOUT_SECONDS, "quick", 2)
    assert run.main(["--suite", SUITE, "--out-dir", str(tmp_path / "out")]) == 1
    assert "timed out" in capsys.readouterr().err
    waiting()


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
def test_termination_stops_the_whole_group(waiting, tmp_path, signum):
    main = textwrap.dedent(f"""
        import sys
        from pathlib import Path
        sys.path.insert(0, {str(SCRIPTS)!r})
        import ledger, prepare_host, run
        ledger.LOCK_PATH = Path({str(tmp_path / "lock")!r})
        ledger.HostNetGuard.snapshot = staticmethod(dict)
        run.SCRIPTS = Path({str(tmp_path / "scripts")!r})
        prepare_host.inspect = lambda *_, **__: {READY!r}
        sys.exit(run.main(["--suite", {SUITE!r}, "--out-dir", {str(tmp_path / "out")!r}]))
    """)
    with subprocess.Popen([sys.executable, "-B", "-c", main], env=ledger.clean_env()) as process:
        wait_until(waiting.started.exists)
        process.send_signal(signum)
        assert process.wait(10) == 128 + signum
    waiting()


def test_ignored_hangup_stays_ignored(monkeypatch):
    handlers = []
    monkeypatch.setattr(run, "execute", lambda _args: handlers.append(signal.getsignal(signal.SIGHUP)) or 0)
    previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        assert run.main([]) == 0 and handlers == [signal.SIG_IGN]
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, previous)


# Repository rules

# The patterns must not match their own source text.
FORBIDDEN = {
    "private path": r"/ro[o]t/|/scratc[h]/|worktree[s]-",
    "private address": r"\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01]))(\.\d{1,3}){2}\b",
    "ticket identifier": r"\bN[QF]\d",
    "promotional word": r"(?i)industria[l]|harde[n]|production[-]grade",
    "non-ASCII text": r"[^\x00-\x7F]",
}


def test_files_follow_repository_rules():
    ignored = {"build", "out", "__pycache__", ".pytest_cache"}
    paths = [path for path in ledger.ROOT.rglob("*")
             if path.is_file() and not ignored & set(path.relative_to(ledger.ROOT).parts)]
    assert Path(__file__).resolve() in paths and not [path for path in paths if path.suffix == ".sh"]
    # Fuzz seeds can contain any bytes.
    for path in (path for path in paths if "corpus" not in path.parts):
        text = path.read_text(encoding="utf-8")
        assert len(text.splitlines()) <= 800, path
        for name, pattern in FORBIDDEN.items():
            assert not (match := re.search(pattern, text)), f"{path}: {name}: {match[0]!r}"
