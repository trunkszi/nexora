"""Compare matching benchmark ledgers. Ratios above one favor C++."""

import argparse
import json
import math
from pathlib import Path

import ledger

SUITE = "bench_soak_tma"
SPEC = ledger.check_specs()[SUITE]["parameters"]["cross_language"]


def read(path, repo):
    values = {}
    modes = set()
    for line in path.read_text().splitlines():
        row = json.loads(line)
        if (
            not isinstance(row, dict)
            or type(row.get("schema_version")) is not int
            or row["schema_version"] != 1
            or row.get("repo") != repo
            or row.get("suite") != SUITE
        ):
            raise ValueError(f"{path}: incompatible ledger")
        name = row["case_id"].removeprefix(SUITE + ".")
        if row["case_id"] != SUITE + "." + name or row["mode"] not in ledger.MODES:
            raise ValueError(f"{path}: invalid case or mode")
        modes.add(row["mode"])
        if row["status"] not in {"PASS", "NEG_CAUGHT"}:
            raise ValueError(f"{path}: failed case {name}")
        if name not in SPEC["cases"]:
            continue
        if row["status"] != "PASS" or name in values:
            raise ValueError(f"{path}: failed or duplicate {name}")
        values[name] = {}
        for key in SPEC["metrics"]:
            number = row["metrics"][key]
            if (
                type(number) not in (float, int)
                or not math.isfinite(number)
                or number <= 0
            ):
                raise ValueError(f"{path}: invalid {name}.{key}")
            values[name][key] = number
    if len(modes) != 1 or values.keys() != set(SPEC["cases"]):
        raise ValueError(f"{path}: missing cases or mixed modes")
    return modes.pop(), values


def compare(cpp_path, rust_path):
    mode, cpp = read(cpp_path, "nexora")
    other, rust = read(rust_path, SPEC["repo"])
    if mode != other:
        raise ValueError("mode mismatch")
    cases = {}
    for name in SPEC["cases"]:
        cases[name] = {}
        for key in SPEC["metrics"]:
            a, b = cpp[name][key], rust[name][key]
            cases[name][key] = {
                "cpp": a,
                "rust": b,
                "speedup": a / b if key == "throughput_rps" else b / a,
            }
    return {"mode": mode, "cases": cases}


def markdown(report):
    lines = [
        "# C++ speedup over Rust (" + report["mode"] + ")",
        "",
        "|Case|Metric|C++|Rust|Speedup|",
        "|---|---|---:|---:|---:|",
    ]
    for name, metrics in report["cases"].items():
        for key, m in metrics.items():
            lines.append(f"|{name}|{key}|{m['cpp']}|{m['rust']}|{m['speedup']:.6g}x|")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("cpp-ledger", "rust-ledger", "out-json", "out-md"):
        parser.add_argument("--" + flag, required=flag.endswith("ledger"), type=Path)
    args = parser.parse_args()
    try:
        report = compare(args.cpp_ledger, args.rust_ledger)
        text = json.dumps(report, indent=2, allow_nan=False) + "\n"
        if args.out_json:
            ledger.write_text(args.out_json, text)
        if args.out_md:
            ledger.write_text(args.out_md, markdown(report))
        if not args.out_json and not args.out_md:
            print(text, end="")
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        OSError,
    ) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
