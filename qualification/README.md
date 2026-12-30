# Run Nexora qualification

Use a quiet x86-64 Linux host. Run commands from the repository root. The
[results](RESULTS.md) describe two runs on one machine.

## Check the host

Use the project's C++26 reflection toolchains (Clang 21 and GCC 16), CMake 4,
Ninja, vcpkg with the project overlay, ccache, mold, Git, Python 3, uv and
pytest. Install the sanitizer runtimes and libFuzzer. Set `TOOLCHAIN_ROOT` if
the toolchains are outside the default location.

The suites need io_uring with SQPOLL, loopback networking, iproute2, Docker,
perf counter access and permission to trace a child with ptrace. Install h2spec
2.6.0, OpenSSL 3, Go 1.25, Cargo, rustc, wrk2 and h2load. Populate the CLI cache
with `uv sync --project scripts/cli --group dev --frozen` before the offline
probe audit. Stop other builds and load generators before measuring.

```sh
unset LD_PRELOAD QUAL_LOCK_HELD
export PYTHONDONTWRITEBYTECODE=1 CMAKE_BUILD_PARALLEL_LEVEL=3
export VCPKG_MAX_CONCURRENCY=3
(cd qualification/spec && sha256sum -c SHA256SUMS)
pytest -q qualification/scripts/test_*.py
python3 -B qualification/scripts/prepare_host.py --check --strict-tools
```

If images or corpora are missing, run `prepare_host.py` again with `--prepare`
in place of `--check`. This can download the Autobahn and nginx images, HPACK
stories and x509-limbo corpus. The default corpus cache is
`~/.cache/nexora-qual`. If you override it, pass the same `--cache-dir` to the
host check and runner.

## Collect results

Run one command at a time. Choose a fresh directory for each run. The runner
replaces any existing ledger in the selected directory.

```sh
python3 -B qualification/scripts/run.py --suite all \
  --mode quick --strict-tools --out-dir qualification/out/quick
python3 -B qualification/scripts/run.py --suite all \
  --mode full --strict-tools --out-dir qualification/out/full
```

To repeat one suite, substitute its name from the table.

```sh
python3 -B qualification/scripts/run.py --suite proto_conformance \
  --mode quick --strict-tools
```

| Suite | Coverage | Negative controls |
| --- | --- | --- |
| `proto_conformance` | Autobahn in both roles, strict h2spec, HPACK, HTTP/2 limits and HTTP/1 framing | Unchecked UTF-8, zero window update, continuation flood |
| `tls_interop` | TLS peers, negotiation, alerts, EOF and certificate validation | Skipped hostname check, accepted TLS 1.2 downgrade |
| `proactor_dma_chaos` | Ring modes, shared routes, large transfers, resets and timeouts | Descriptor or timer leak |
| `fuzz_equiv_ub` | Six fuzz targets, fragmented input, allocation failure and thread sanitizer | Corrupted chunk |
| `dns_pool_gateway_resilience` | DNS, origin pool, redirects, peer isolation and responder lifetime | HTTPS downgrade, server abort on a bad peer |
| `bench_soak_tma` | HTTP and WebSocket benchmarks, ring modes, primitive counters, code generation, PMU and soak | Injected allocation |

Full mode expands the protocol corpus and increases the mixed soak from 15 to
600 seconds. The standalone builds use separate trees under
`qualification/build/`, with temporary files inside each tree and up to three
parallel build jobs.

The runner holds `/run/lock/nexora-qual.lock` across suites. Leave
`QUAL_LOCK_HELD` unset so only its children inherit the lock marker.
`HostNetGuard` compares loopback addresses, IPv4 and IPv6 routes and routing
rules around each suite. It excludes Docker-generated interfaces from route
comparisons. Network drift fails the run and prevents later measurements.

## HTTP scheduling

The HTTP benchmarks sample CPU activity for half a second and pin the generator
and servers to different physical cores. They choose the least busy eligible
sibling on each core. The runner requests nice `-10` for the generator, Nexora
and nginx processes. If the host denies a request, the process keeps its prior
priority. The runner restores its original priority and CPU affinity when the
HTTP benchmark exits. Keep the host quiet even when priority changes are
permitted.

## Read the ledger

Inspect `host.json`, the combined `results.jsonl` and each suite's output
directory. These local artifacts stay outside Git. Exit 0 means the required
cases passed and each expected violation was detected as `NEG_CAUGHT` (ten
controls for all suites). Exit 1 indicates failed cases or reconciliation
errors. Exit 2 indicates a setup or invocation problem, including missing tools
in strict mode.

## Compare benchmark runs

Use the two **suite** ledgers for `bench_soak_tma` in the same mode. A combined
ledger contains unrelated suites and fails validation. Set `RUST_LEDGER` to the
path of the matching nexora-rs suite ledger.

```sh
python3 -B qualification/scripts/compare_cross_lang.py \
  --cpp-ledger qualification/out/full/bench_soak_tma/results.jsonl \
  --rust-ledger "$RUST_LEDGER" \
  --out-json qualification/out/comparison.json \
  --out-md qualification/out/comparison.md
```

Schema version 1 requires positive, finite throughput and p50, p99 and p99.9
latency values for `h1_wrk2`, `h2_h2load`, `ws_echo` and `ring_modes`. Ratios
above one favor C++.
