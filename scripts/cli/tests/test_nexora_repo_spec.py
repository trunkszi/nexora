import json
from pathlib import Path

import pytest

from cli import probe_audit, verify_hooks
from cli.cmd_build import _ensure_configured
from cli.engine_contract import VerifyRequest, load_repo_spec
from cli.preset import (
    get_expected_cxx_compiler,
    get_preset_cache_variable,
    get_preset_toolchain_name,
    resolve_preset,
)
from cli.toolchains import COMPILERS, get_toolchain_root
from cli.utils import configured_build_directory, find_clang_tool

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def clean_tool_environment(monkeypatch):
    for name in (
        "TOOLCHAIN_ROOT",
        "UARCH_TOOLCHAIN_ROOT",
        "CLANG_TIDY_BIN",
        "CLANG_FORMAT_BIN",
        "NEXORA_TOOLCHAIN_ROOT",
        "NEXORA_CLANG_TIDY_BIN",
        "NEXORA_CLANG_FORMAT_BIN",
        "DO_BUILD_DIR",
    ):
        monkeypatch.delenv(name, raising=False)


class Output:
    verbose = False

    def __init__(self):
        self.commands = []

    def run_command(self, command, **kwargs):
        self.commands.append((command, kwargs))
        if "--output" in command:
            directory = Path(command[command.index("--output") + 1])
            directory.mkdir(parents=True)
            (directory / "summary.json").write_text("{}")

    def table(self, *args):
        pass


@pytest.mark.parametrize("compiler", ["clang", "gcc"])
@pytest.mark.parametrize("abi", ["glibc", "musl"])
def test_vcpkg_manifest_wiring(compiler, abi):
    preset = f"{compiler}-{abi}-release"
    toolchain = f"{compiler}-{abi}"
    home = Path.home()
    spec = load_repo_spec()
    assert get_preset_cache_variable(preset, "CMAKE_TOOLCHAIN_FILE") == str(
        home / ".vcpkg/scripts/buildsystems/vcpkg.cmake"
    )
    assert (
        get_preset_cache_variable(preset, "VCPKG_TARGET_TRIPLET")
        == f"x64-linux-{toolchain}"
    )
    assert (
        get_preset_cache_variable(preset, "VCPKG_HOST_TRIPLET") == "x64-linux-gcc-glibc"
    )
    assert get_preset_cache_variable(preset, "VCPKG_OVERLAY_PORTS") == str(
        home / ".local/trunkszi/vcpkg"
    )
    assert get_preset_cache_variable(preset, "VCPKG_CHAINLOAD_TOOLCHAIN_FILE").endswith(
        f"cmake/toolchain/{toolchain}.cmake"
    )
    assert get_preset_toolchain_name(preset, spec) == toolchain
    assert get_expected_cxx_compiler(preset, spec).endswith(COMPILERS[toolchain])


@pytest.mark.parametrize("compiler", ["clang", "gcc"])
def test_asan_triplet(compiler):
    preset = f"{compiler}-glibc-asan-ubsan"
    assert (
        get_preset_cache_variable(preset, "VCPKG_TARGET_TRIPLET")
        == f"x64-linux-{compiler}-glibc-asan"
    )
    assert (
        get_preset_cache_variable(preset, "CMAKE_MAP_IMPORTED_CONFIG_DEBUG")
        == "Release;None;"
    )
    presets = json.loads((ROOT / "CMakePresets.json").read_text())
    entry = next(item for item in presets["configurePresets"] if item["name"] == preset)
    assert "CCACHE_PREFIX" not in entry.get("environment", {})


def test_configure_preserves_vcpkg_preset(tmp_path, monkeypatch):
    # CMake presets supply the vcpkg options even when the CLI selects components.
    directory = tmp_path / "build"
    monkeypatch.setattr("cli.cmd_build.configured_build_directory", lambda _: directory)
    out = Output()
    spec = load_repo_spec()
    _ensure_configured(
        "gcc-glibc-release", out, spec, build_dir=directory, components={"tools": True}
    )
    command, options = out.commands[0]
    assert command[:3] == ["cmake", "--preset", "gcc-glibc-release"]
    assert "-DNEXORA_BUILD_TOOLS=ON" in command
    assert not any(
        str(part).startswith(("-DCMAKE_PREFIX_PATH=", "-DCMAKE_TOOLCHAIN_FILE="))
        for part in command
    )
    assert options["env"]["TOOLCHAIN_ROOT"] == str(get_toolchain_root())


def test_foreign_build_is_rejected(tmp_path):
    (tmp_path / "CMakeCache.txt").write_text(
        "CMAKE_HOME_DIRECTORY:INTERNAL=/foreign/source\n"
    )
    with pytest.raises(ValueError, match="different checkout"):
        configured_build_directory(tmp_path)


def test_repo_policy_and_toolchain_root(tmp_path, monkeypatch):
    spec = load_repo_spec()
    assert spec.cmake_options == {
        "tests": "NEXORA_BUILD_TESTS",
        "bench": "NEXORA_BUILD_BENCHES",
        "tools": "NEXORA_BUILD_TOOLS",
    }
    assert spec.sanitizer_cache_var == "NEXORA_ENABLE_SANITIZERS"
    assert spec.verify_hook is verify_hooks.nexora_verify_hook
    with pytest.raises(ValueError):
        resolve_preset(relwithdebinfo=True, spec=spec)
    monkeypatch.setenv("NEXORA_TOOLCHAIN_ROOT", str(tmp_path))
    tool = tmp_path / "clang-glibc/bin/llvm-size"
    tool.parent.mkdir(parents=True)
    tool.write_text("")
    tool.chmod(0o755)
    assert get_toolchain_root(spec.tool_env_overrides["toolchain_root"]) == tmp_path
    assert find_clang_tool("llvm-size", spec) == str(tool)
    assert get_expected_cxx_compiler("gcc-glibc-release", spec) == str(
        tmp_path / "gcc-glibc" / COMPILERS["gcc-glibc"]
    )


@pytest.mark.parametrize(
    ("alias", "gate"),
    [
        ("tier1", "all"),
        ("all", "all"),
        ("abi", "abi-check"),
        ("abi-check", "abi-check"),
        ("asm", "asm-check"),
        ("asm-check", "asm-check"),
        ("mca", "mca-gate"),
        ("mca-gate", "mca-gate"),
        ("size", "size-report"),
        ("size-report", "size-report"),
        ("symbols", "size-report"),
    ],
)
def test_native_probe_aliases(tmp_path, monkeypatch, alias, gate):
    calls = []
    monkeypatch.setattr(
        verify_hooks, "audit_probe_objects", lambda *a, **kw: calls.append(kw) or []
    )
    request = VerifyRequest(
        ROOT,
        tmp_path,
        "clang-glibc-debug",
        alias,
        all_targets=True,
        no_build=True,
        out=Output(),
    )
    result = verify_hooks.nexora_verify_hook(request)
    assert calls[0]["gate"] == gate
    assert result.gate == gate


@pytest.mark.parametrize(
    ("alias", "target", "script"),
    [
        ("gem5", "nexora_gem5_roi_guest", "gem5_verify.py"),
        ("gem5-gate", "nexora_gem5_roi_guest", "gem5_verify.py"),
        ("o3", "nexora_gem5_roi_guest", "gem5_verify.py"),
        ("pmu", "runtime_hsm_bench", "pmu_verify.py"),
        ("pmu-gate", "runtime_hsm_bench", "pmu_verify.py"),
        ("tma", "runtime_hsm_bench", "pmu_verify.py"),
    ],
)
def test_scenario_dispatch(tmp_path, monkeypatch, alias, target, script):
    binary = tmp_path / target
    binary.touch()
    monkeypatch.setattr(
        verify_hooks, "ninja_executable_map", lambda _: {target: binary}
    )
    out = Output()
    request = VerifyRequest(
        ROOT,
        tmp_path,
        "clang-glibc-debug",
        alias,
        all_targets=True,
        no_build=True,
        core=7,
        out=out,
    )
    result = verify_hooks.nexora_verify_hook(request)
    command, _ = out.commands[0]
    assert Path(command[1]).name == script
    assert command[command.index("--binary") + 1] == binary
    if target == "runtime_hsm_bench":
        assert command[command.index("--cpu") + 1] == "7"
    assert result.artifacts == (
        str(Path(command[command.index("--output") + 1]) / "summary.json"),
    )


def test_native_probes_reject_hardware_division():
    leaf = next(iter(probe_audit.PROTOCOL_PROBES))
    listing = f"00000000 <{leaf}>:\n   0: 48 f7 f1  div rcx\n   3: c3  ret\n"
    with pytest.raises(RuntimeError, match="Hardware division"):
        probe_audit.audit_instructions(
            probe_audit.parse_disassembly(listing), Output(), "fixture.o"
        )


@pytest.mark.parametrize("tail", [
    ["call abort"], ["push rax", "call abort"], ["sub rsp, 0x8", "call abort"],
    ["push r12", "callq abort"], ["sub rsp, 8", "call abort"],
])
def test_terminal_abort_alignment(tail):
    probe_audit.audit_abi({"nexora_probe_socket_step": ["ret", *tail]}, Output(), "probe.o")


@pytest.mark.parametrize("code", [
    ["push rax", "call abort", "ret"], ["push rbx", "ret", "call abort"],
    ["ret", "push rax", "call helper"], ["ret", "push rbx", "push r12", "call abort"],
    ["ret", "push rax", "call abort", "nop"], ["ret", "sub rsp, 16", "call abort"],
    ["ret", "pop rax", "call abort"], ["call abort"], ["ret", "call abort_helper"],
    ["ret", "call abort", "ret"], ["ret", "push 1", "call abort"],
])
def test_leaf_rejects_other_frames(code):
    with pytest.raises(RuntimeError):
        probe_audit.audit_abi({"nexora_probe_socket_step": code}, Output(), "probe.o")
