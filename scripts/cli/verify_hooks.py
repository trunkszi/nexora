"""Dispatch verification to native probes or scenario harnesses."""

import sys

from .cmd_build import _build_targets
from .engine_contract import VerifyGateResult, VerifyRequest, load_repo_spec
from .probe_audit import PROBE_SYMBOLS, audit_probe_objects
from .utils import list_ninja_targets, ninja_executable_map, prepare_build_environment

__all__ = ("nexora_verify_hook",)

_ALIASES = {
    "tier1": "all",
    "abi": "abi-check",
    "asm": "asm-check",
    "mca": "mca-gate",
    "size": "size-report",
    "symbols": "size-report",
    "gem5": "gem5-gate",
    "o3": "gem5-gate",
    "pmu": "pmu-gate",
    "tma": "pmu-gate",
}
_STATIC_GATES = {"all", "abi-check", "asm-check", "mca-gate", "size-report"}
_SCENARIOS = {
    "gem5-gate": ("nexora_gem5_roi_guest", "gem5_verify.py"),
    "pmu-gate": ("runtime_hsm_bench", "pmu_verify.py"),
}


def _build(
    request: VerifyRequest, targets: tuple[str, ...], components: tuple[str, ...]
) -> None:
    if request.no_build:
        return
    spec = load_repo_spec()
    directory = request.build_dir
    registered = dict(list_ninja_targets(directory))
    if any(target not in registered for target in targets):
        # Keep the existing preset cache when enabling the optional probe targets.
        request.out.run_command(
            [
                "cmake",
                "-S",
                request.project_root,
                "-B",
                directory,
                *(f"-D{spec.cmake_options[component]}=ON" for component in components),
            ],
            cwd=request.project_root,
            env=prepare_build_environment(directory, spec, request.preset),
        )
    _build_targets(
        directory,
        request.out,
        spec,
        request.preset,
        targets,
        request.jobs,
        request.verbose,
    )


def _run_native(request: VerifyRequest, gate: str) -> VerifyGateResult:
    targets = tuple(dict.fromkeys(request.targets))
    probes = tuple(dict.fromkeys(request.probes))
    if targets and any(target not in PROBE_SYMBOLS for target in targets):
        raise ValueError(f"Select native probe targets from {', '.join(PROBE_SYMBOLS)}")
    if probes:
        available = set().union(*PROBE_SYMBOLS.values())
        if any(probe not in available for probe in probes):
            raise ValueError(
                f"Select native probes from {', '.join(sorted(available))}"
            )
        targets = tuple(
            target
            for target, symbols in PROBE_SYMBOLS.items()
            if symbols.intersection(probes)
        )
    targets = targets or tuple(PROBE_SYMBOLS)
    if request.extra_args:
        raise ValueError("Native verification does not accept extra arguments")
    _build(request, targets, ("tests", "tools"))
    results = audit_probe_objects(
        request.build_dir, request.out, gate=gate, targets=targets, probes=probes
    )
    return VerifyGateResult(
        gate,
        request.preset,
        str(request.build_dir),
        tuple(str(request.build_dir / row["object"]) for row in results),
        {"objects": results},
    )


def _run_scenarios(request: VerifyRequest, gate: str) -> VerifyGateResult:
    selected = tuple(_SCENARIOS) if gate == "tier2" else (gate,)
    targets = tuple(_SCENARIOS[item][0] for item in selected)
    if request.probes or (request.targets and set(request.targets) != set(targets)):
        raise ValueError(
            f"Scenario harnesses run every probe. Select --all or -t {','.join(targets)}"
        )
    if request.extra_args and gate == "tier2":
        raise ValueError("Choose an individual scenario gate to pass harness options")
    forbidden = {"--binary", "--output", "--cpu", "--help", "-h"}
    if any(value.split("=", 1)[0] in forbidden for value in request.extra_args):
        raise ValueError(
            "Use the verification command to select the binary, output, and CPU"
        )
    _build(request, targets, ("bench", "tools"))
    executables = ninja_executable_map(request.build_dir)
    artifacts = []
    for scenario in selected:
        target, script = _SCENARIOS[scenario]
        binary = executables.get(target)
        if binary is None or not binary.is_file():
            raise ValueError(f"Missing scenario executable: {target}")
        directory = request.build_dir / "audit" / scenario
        command = [
            sys.executable,
            request.project_root / "tests/scenario" / script,
            "--binary",
            binary,
            "--output",
            directory,
        ]
        if scenario == "pmu-gate":
            command.extend(("--cpu", str(request.core)))
        request.out.run_command(
            [*command, *request.extra_args], cwd=request.project_root
        )
        report = directory / "summary.json"
        if not report.is_file():
            raise RuntimeError(
                f"Scenario did not write its verification report: {report}"
            )
        artifacts.append(str(report))
    return VerifyGateResult(
        gate, request.preset, str(request.build_dir), tuple(artifacts)
    )


def nexora_verify_hook(request: VerifyRequest) -> VerifyGateResult:
    gate = _ALIASES.get(request.gate, request.gate)
    if gate not in _STATIC_GATES and gate not in _SCENARIOS and gate != "tier2":
        options = _STATIC_GATES | _SCENARIOS.keys() | _ALIASES.keys() | {"tier2"}
        raise ValueError(
            f"Unknown verification gate. Choose from {', '.join(sorted(options))}"
        )
    if request.list_only:
        rows = (
            [
                (target, ", ".join(sorted(symbols)))
                for target, symbols in PROBE_SYMBOLS.items()
            ]
            if gate in _STATIC_GATES
            else [
                (target, script)
                for item, (target, script) in _SCENARIOS.items()
                if gate in (item, "tier2")
            ]
        )
        request.out.table("Verification targets", ["Target", "Probes or harness"], rows)
        return VerifyGateResult(
            gate, request.preset, str(request.build_dir), summary={"targets": rows}
        )
    if request.suite is not None:
        raise ValueError(
            "Select a named verification gate and use --all, -t, or --probe"
        )
    return (
        _run_native(request, gate)
        if gate in _STATIC_GATES
        else _run_scenarios(request, gate)
    )
