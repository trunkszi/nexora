"""Offline tests for the protocol and TLS runners. They start no server, no container and no compiler."""
import io
import json
import ssl
import subprocess
import xml.etree.ElementTree as ElementTree

import pytest

import ledger
import run_proto_conformance as proto
import run_tls_interop as tls

PROTO = json.loads((ledger.ROOT / "spec/proto_matrix.json").read_text(encoding="utf-8"))["proto_conformance"]
TLS = json.loads((ledger.ROOT / "spec/tls_interop_matrix.json").read_text(encoding="utf-8"))["tls_interop"]
LIMBO = TLS["parameters"]["x509_limbo"]
SOURCES = [path for folder in ("bins/proto_tls_detail", "peers") for path in sorted((ledger.ROOT / folder).rglob("*"))
           if path.suffix in {".cc", ".hpp", ".go", ".rs"}]


@pytest.mark.parametrize(("suite", "implemented"), [
    (PROTO, {f"proto_conformance.{case.__name__}" for case in proto.CASES}),
    (TLS, {f"tls_interop.{name}" for name in tls.CASES})])
def test_suite_implements_every_case(suite, implemented):
    assert implemented == set(suite["cases"]) | set(suite["negative_controls"])


@pytest.mark.parametrize("path", SOURCES, ids=lambda path: path.name)
def test_sources_stay_small_ascii(path):
    text = path.read_text(encoding="utf-8")
    assert text.isascii()
    assert len(text.splitlines()) <= 800


# Negative controls


def test_control_catches_mutant():
    metrics = proto.negative_control("leak", {"good": None, "bad": "leak"}.get, "good", "bad")
    assert metrics == {"violation": "leak", "baseline_accepted": 1, "mutants_rejected": 1}


@pytest.mark.parametrize(("verdicts", "accepted", "rejected"), [
    ({"good": None, "bad": None}, 1, 0),
    ({"good": "leak", "bad": "leak"}, 0, 1),
    ({"good": None, "bad": "other"}, 1, 0)], ids=["mutant passes", "baseline fails", "wrong violation"])
def test_control_rejects_weak_gate(verdicts, accepted, rejected):
    metrics = proto.negative_control("leak", verdicts.get, "good", "bad")
    assert (metrics["baseline_accepted"], metrics["mutants_rejected"]) == (accepted, rejected)


# Autobahn and h2spec


def autobahn_index(*verdicts):
    return {"nexora": {f"1.1.{number}": {"behavior": behavior, "behaviorClose": close}
                       for number, (behavior, close) in enumerate(verdicts)}}


@pytest.mark.parametrize(("behavior", "close", "counter"), [
    ("OK", "OK", None),
    ("INFORMATIONAL", "OK", "informational"),
    ("OK", "INFORMATIONAL", "informational"),
    ("NON-STRICT", "OK", "non_strict"),
    ("NON-STRICT", "INFORMATIONAL", "non_strict"),
    ("FAILED", "OK", "failed"),
    ("OK", "FAILED", "failed"),
    ("INFORMATIONAL", "UNCLEAN", "failed"),
    ("OK", "WRONG CODE", "failed"),
    ("UNIMPLEMENTED", "OK", "failed")])
def test_autobahn_counts_each_verdict(behavior, close, counter):
    metrics, problems = proto.judge_autobahn(autobahn_index((behavior, close)), "nexora")
    expected = {"executed": 1, "failed": 0, "non_strict": 0, "informational": 0}
    assert metrics == (expected | {counter: 1} if counter else expected)
    assert bool(problems) == (counter in {"failed", "non_strict"})


def test_autobahn_missing_agent():
    metrics, _ = proto.judge_autobahn(autobahn_index(("OK", "OK")), "another")
    assert metrics["executed"] == 0


def test_h2spec_counts_each_outcome():
    report = ElementTree.parse(io.StringIO("""<testsuites><testsuite>
        <testcase package="http2/6.9" classname="passes"/>
        <testcase package="http2/6.9" classname="fails"><failure>text</failure></testcase>
        <testcase package="http2/6.9" classname="breaks"><error>text</error></testcase>
        <testcase package="http2/6.9" classname="skips"><skipped/></testcase></testsuite></testsuites>"""))
    metrics, problems = proto.judge_h2spec(report)
    assert metrics == {"executed": 3, "failed": 2, "skipped": 1}
    assert problems == ["http2/6.9: fails", "http2/6.9: breaks", "http2/6.9: skips"]


# HPACK


@pytest.mark.parametrize(("block", "updates"), [
    ("88", []), ("20", [0]), ("3e88", [30]), ("3f00", [31]), ("3fe11f88", [4096]), ("203fe11f82", [0, 4096]), ("8820", [])])
def test_leading_updates(block, updates):
    assert proto.leading_updates(bytes.fromhex(block)) == updates


def test_table_commands_cover_changes():
    sizes = PROTO["parameters"]["hpack_table_sizes"]
    lines, expected = proto.table_commands(sizes)
    assert sum(line.startswith("block") for line in lines) == len(expected)
    assert [f"resize {size}" for size in sizes[1:]] * 2 == [line for line in lines if line.startswith("resize")]
    assert expected[-1] == [min(sizes), sizes[-1]]
    assert sum(map(len, expected)) >= PROTO["cases"]["proto_conformance.hpack"]["table_size_updates"]["min"]


def test_story_selection(tmp_path):
    for encoder in ("go-hpack", "node-http2-hpack", "raw-data"):
        (tmp_path / encoder).mkdir()
        for number in range(8):
            (tmp_path / encoder / f"story_{number:02}.json").write_text("{}", encoding="ascii")
    rules = PROTO["parameters"]["hpack_stories"]
    quick = [path.parent.name for path in proto.select_stories(tmp_path, rules["quick"])]
    assert quick == ["go-hpack"] * 8 + ["node-http2-hpack"] * 6
    assert len(proto.select_stories(tmp_path, rules["full"])) == 16


# HTTP/1.1


REQUEST = {"id": "get", "kind": "request", "expected": "accept", "method": "GET", "target": "/a", "body_len": 0,
           "remaining_bytes": 0}
REJECTED = {"id": "bad", "kind": "request", "expected": "reject"}


@pytest.mark.parametrize(("vector", "observed", "accepted"), [
    (REQUEST, "accept 0 0 keep_alive 0 GET /a - /a", True),
    (REQUEST, "accept 0 0 keep_alive 0 GET /b - /b", False),
    (REQUEST, "accept 3 0 keep_alive 0 GET /a - /a", False),
    (REQUEST, "accept 0 7 keep_alive 0 GET /a - /a", False),
    (REQUEST, "accept 0 0 keep_alive 1 GET /a - /a", False),
    (REQUEST | {"connection": "close"}, "accept 0 0 keep_alive 0 GET /a - /a", False),
    (REQUEST, "incomplete", False),
    (REJECTED, "reject invalid", True),
    (REJECTED, "incomplete", True),
    (REJECTED, "accept 0 0 keep_alive 0 GET /a - /a", False)])
def test_vector_verdict(vector, observed, accepted):
    assert (proto.judge_vector(vector, observed.split(), True) is None) == accepted


def test_incomplete_needs_permission():
    assert proto.judge_vector(REJECTED, ["incomplete"], False) is not None


# Programs and containers


def test_announced_port_requires_number():
    command = ["printf", "ready\\n"]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as process, pytest.raises(proto.WorkloadError):
        proto.announced_port(process, timeout=5)


def test_container_removal_after_failure(monkeypatch, tmp_path):
    commands = []

    @proto.contextlib.contextmanager
    def fake_child(command, log, **options):
        commands.append(command)
        yield None

    monkeypatch.setattr(proto, "child", fake_child)
    monkeypatch.setattr(proto.subprocess, "run", lambda command, **_: commands.append(command))
    with pytest.raises(RuntimeError), proto.container("image:1", "argument", log=tmp_path / "log"):
        raise RuntimeError
    started, removed = commands
    name = started[started.index("--name") + 1]
    assert removed == ["docker", "rm", "-f", name]
    assert started[started.index("--network") + 1] == "host"
    assert started[-2:] == ["image:1", "argument"]


# TLS


@pytest.mark.parametrize(("peer", "count"), [("openssl", 12), ("rustls", 12), ("nginx", 12), ("go", 4)])
def test_matrix_size(peer, count):
    context = ledger.RunContext(mode="quick", out_dir=None, strict_tools=True, cache_dir=None, parameters=TLS["parameters"])
    combos = tls.combinations(context, peer)
    assert len(set(combos)) == count
    assert all((combo.cipher is None) == (peer == "go") for combo in combos)


def test_matrix_counts_failures():
    def session(combo):
        if combo.mtls:
            raise proto.WorkloadError("refused")

    combos = [tls.Combo("TLS_AES_128_GCM_SHA256", mtls=mtls) for mtls in (False, True, True)]
    assert tls.run_matrix(combos, session) == {"handshakes": 1, "failures": 2}


def test_session_check_is_exact():
    report = tls.session_report("stage=complete error=none alpn=h2 received=40000\n")
    tls.check_session(tls.Combo(None), report)
    for change in ({"stage": "closing"}, {"error": "TLS_I/O_error"}, {"alpn": "http/1.1"}, {"received": 39_999}):
        with pytest.raises(proto.WorkloadError):
            tls.check_session(tls.Combo(None), report | change)


@pytest.mark.parametrize(("report", "accepted"), [
    ({"stage": "handshake", "error": "TLS_handshake_failed", "received": 0}, 0),
    ({"stage": "complete", "error": "none", "received": 7}, 1),
    ({"stage": "exchange", "error": "TLS_I/O_error", "received": 0}, 1),
    ({"stage": "handshake", "error": "TLS_peer_certificate_verification_failed", "received": 0}, 1)])
def test_refusal_needs_handshake_error(report, accepted):
    assert tls.count_accepted({"attempt": lambda: (None, report)}) == {"attempts": 1, "accepted": accepted}


@pytest.mark.parametrize("name", ["localhost", "a.example.test"])
def test_server_name_of_client_hello(name):
    outgoing = ssl.MemoryBIO()
    session = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        session.do_handshake()
    assert tls.server_name_of(outgoing.read()) == name


def test_client_hello_without_name():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    outgoing = ssl.MemoryBIO()
    with pytest.raises(ssl.SSLWantReadError):
        context.wrap_bio(ssl.MemoryBIO(), outgoing).do_handshake()
    assert tls.server_name_of(outgoing.read()) is None


# x509-limbo


def limbo_case(name, expected="SUCCESS", **changes):
    return {"id": name, "expected_result": expected, "features": [], "validation_kind": "SERVER", "validation_time": None,
            "max_chain_depth": None, "expected_peer_name": {"kind": "DNS", "value": "a.test"}, "peer_certificate": "leaf",
            "trusted_certs": ["root"], "untrusted_intermediates": []} | changes


def limbo_entry(name="rfc5280::a", **changes):
    return {"case_id": name, "expected": "FAILURE", "actual": "SUCCESS", "verify_error": "ok", "reason": "documented"} | changes


def judge(register, reason="ok"):
    metrics, _ = tls.judge_limbo([limbo_case("rfc5280::a", "FAILURE")], [("rfc5280::a", reason)], register)
    return metrics["registered_divergences"], metrics["unregistered_divergences"], metrics["stale_register_entries"]


def test_register_follows_schema():
    rules = LIMBO["divergence_register"]
    register = json.loads((ledger.ROOT / rules["path"]).read_text(encoding="utf-8"))
    fields = rules["entry"]["properties"]
    for entry in register:
        assert set(entry) == set(rules["entry"]["required"])
        assert all(isinstance(value, str) and value for value in entry.values())
        assert all(entry[name] in fields[name]["enum"] for name in ("expected", "actual"))
        assert entry["expected"] != entry["actual"]
        assert (entry["actual"] == "SUCCESS") == (entry["verify_error"] == "ok")
        assert entry["case_id"].split("::")[0] in LIMBO["namespaces"]["full"]
    names = [entry["case_id"] for entry in register]
    assert names == sorted(set(names))


def test_limbo_accepts_registered_divergence():
    assert judge([limbo_entry()]) == (1, 0, 0)


def test_limbo_reports_new_divergence():
    assert judge([]) == (0, 1, 0)


def test_limbo_reports_stale_entry():
    assert judge([limbo_entry()], reason="certificate has expired") == (0, 0, 1)


def test_limbo_reports_changed_divergence():
    changed = limbo_entry(expected="SUCCESS", actual="FAILURE", verify_error="certificate has expired")
    metrics, _ = tls.judge_limbo([limbo_case("rfc5280::a")], [("rfc5280::a", "invalid CA certificate")], [changed])
    assert (metrics["unregistered_divergences"], metrics["stale_register_entries"]) == (1, 1)


def test_limbo_ignores_unselected_entry():
    assert judge([limbo_entry(), limbo_entry("bettertls::b")]) == (1, 0, 0)


def test_limbo_rejects_duplicate_entry():
    with pytest.raises(proto.WorkloadError):
        judge([limbo_entry(), limbo_entry()])


def test_limbo_requires_every_verdict():
    with pytest.raises(proto.WorkloadError):
        tls.judge_limbo([limbo_case("rfc5280::a"), limbo_case("rfc5280::b")], [("rfc5280::a", "ok")], [])


def test_limbo_selection():
    cases = [limbo_case("rfc5280::a"), limbo_case("bettertls::b"), limbo_case("online::c"),
             limbo_case("rfc5280::d", validation_kind="CLIENT"), limbo_case("rfc5280::e", features=["has-crl"])]
    selected = {mode: [case["id"] for case in tls.select_limbo_cases(cases, LIMBO, mode)] for mode in ("quick", "full")}
    assert selected == {"quick": ["rfc5280::a"], "full": ["rfc5280::a", "bettertls::b"]}


@pytest.mark.parametrize(("changes", "prefix"), [
    ({}, "x - - a.test"),
    ({"validation_time": "2024-04-01T00:00:00.005+00:00", "max_chain_depth": 0}, "x 1711929600 0 a.test"),
    ({"validation_time": "1970-01-01T00:00:01Z", "expected_peer_name": None}, "x 1 - -")])
def test_limbo_line(changes, prefix):
    assert tls.limbo_line(limbo_case("x", **changes)) == f"{prefix} {b'leaf\n'.hex()} {b'root\n'.hex()} -"
