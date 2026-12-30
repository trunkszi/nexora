# Qualification results

The final quick and full runs each exited 0 with all six suites passing and ten
negative controls caught. These results describe one Linux host. See the
[reproduction guide](README.md) for commands and prerequisites.

The 600-second full soak completed 130746624 operations with zero errors.
Resident memory changed by -0.1172 MiB. The descriptor count was unchanged,
and no pool slots leaked. In the full SQPOLL comparison, Nexora recorded
1312.7506666666666 us mean p99.9 versus 88.25666666666666 us for nginx.
Passing the checks does not imply a latency advantage.

Earlier attempts are excluded from the tables. Two quick runs before the CPU
selection change exceeded the corrected p99.9 limit. An external cleanup removed
nginx containers during a full run. A subsequent full run recorded 83.71 ms
corrected p99.9 in the ninth wrk2 trial.

After the scheduling change, the benchmarks passed but the HTTP/1 fuzz target
exposed a header-count error. The encoder now counts fields it adds toward the
64-field limit. On the fixed revision an initial quick run recorded 73.02 ms
corrected p99.9 for nginx. We retained that run in `out/final-quick-final/` and
ran full mode followed by a complete quick repeat. The limits stayed at 50 ms
and 90% of target throughput.

## Inputs

Measured revision `fcb2ebeb9993b8d6d559ebdbb9fdbe498b8b9ba9`, tree
`9777326877b4baddeae88d9ecb229ba0780bc715`. The host used an AMD RYZEN AI MAX+
395 w/ Radeon 8060S and Linux `7.3.8-070308-generic`. Each directory below also
contains a local `host.json` and per-suite artifacts.

| Ledger | SHA-256 |
| --- | --- |
| `out/final-quick-clean/results.jsonl` | `89abad1feb7c88a6d3807387f7a8db5ba35c81b27ec753334a488aeee66b6e14` |
| `out/final-full/results.jsonl` | `7127754530b413d24fea83736d71bed5f985bc893949fd8f412a10b3ddf05586` |

| Tool | Version |
| --- | --- |
| `cargo` | `cargo 1.103.0-nightly (09f5d233d 2026-12-22)` |
| `ccache` | `ccache version 4.9.1` |
| `clang-glibc` | `clang version 21.0.0 (https://github.com/bloomberg/clang-p2996 060be17654102019e14810c3f948ef85a490755f)` |
| `cmake` | `cmake version 4.4.5` |
| `docker` | `Docker version 29.9.3, build 5457199` |
| `gcc-glibc` | `x86_64-unknown-linux-gnu-g++ (crosstool-NG UNKNOWN) 16.2.0` |
| `git` | `git version 2.43.0` |
| `go` | `go version go1.25.5 linux/amd64` |
| `h2load` | `h2load nghttp2/1.59.0` |
| `h2spec` | `Version: 2.6.0 (70ac2294010887f48b18e2d64f5cccd48421fad1)` |
| `ip` | `ip utility, iproute2-6.1.0, libbpf 1.3.0` |
| `mold` | `mold 3.0.0 (8de38c35a2df16a25f7ff87ac3ad07156a925beb)` |
| `ninja` | `1.13.2` |
| `openssl` | `OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)` |
| `perf` | `perf version 6.8.12` |
| `rustc` | `rustc 1.103.0-nightly (33686a574 2026-12-24)` |
| `wrk2` | `wrk 4.0.0 [epoll] Copyright (C) 2012 Will Glozer` |

The build used AWS-LC 5.19.0. The rustls peer used 0.23.49. The
[six specification checksums](spec/SHA256SUMS) matched. The x509-limbo corpus
comes from revision `815c1fbd1e84768bfb7d4b830f358a3e234a0901`.

| Input | Revision or SHA-256 |
| --- | --- |
| `hpack-test-case` | `8a1406e7d14bfcb6c046021f13cc15cfb162726d` |
| `x509-limbo/limbo.json` | `5251fb2c621b3d3e46fb2ed618ee4a93097751479eb2d234306d487d99fac540` |
| `crossbario/autobahn-testsuite:latest` | `sha256:519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074` |
| `nginx:1.28.0-alpine` | `sha256:30f1c0d78e0ad60901648be663a710bdadf19e4c10ac6782c235200619158284` |

## Final runs

| Suite | Quick PASS / NEG_CAUGHT / FAIL | Full PASS / NEG_CAUGHT / FAIL |
| --- | --- | --- |
| `proto_conformance` | 6 / 3 / 0 | 6 / 3 / 0 |
| `tls_interop` | 14 / 2 / 0 | 14 / 2 / 0 |
| `proactor_dma_chaos` | 7 / 1 / 0 | 7 / 1 / 0 |
| `fuzz_equiv_ub` | 12 / 1 / 0 | 12 / 1 / 0 |
| `dns_pool_gateway_resilience` | 5 / 2 / 0 | 5 / 2 / 0 |
| `bench_soak_tma` | 7 / 1 / 0 | 7 / 1 / 0 |
| **Total** | 51 / 10 / 0 | 51 / 10 / 0 |

## Negative controls

Each control accepted the baseline and reported the same violation in both
modes. The counts show how many mutants the control rejected.

| Case | Violation | Quick | Full |
| --- | --- | --- | --- |
| `neg_ws_unchecked_utf8` | `autobahn_utf8_failure` | 1 | 1 |
| `neg_h2_zero_window_update` | `h2spec_window_update_zero` | 1 | 1 |
| `neg_h2_continuation_flood` | `h2_continuation_flood_unbounded` | 1 | 1 |
| `neg_skip_hostname_check` | `tls_hostname_bypass_caught` | 1 | 1 |
| `neg_accept_tls12_downgrade` | `tls12_downgrade_caught` | 1 | 1 |
| `neg_uring_fd_or_timer_leak` | `uring_fd_or_timer_leak_caught` | 4 | 4 |
| `neg_equiv_corrupt_chunk` | `equiv_event_mismatch` | 4 | 4 |
| `neg_redirect_https_downgrade` | `https_downgrade_followed` | 1 | 1 |
| `neg_bad_peer_aborts_server` | `healthy_peer_dropped` | 1 | 1 |
| `neg_steady_alloc_injected` | `steady_heap_allocation_detected` | 1 | 1 |

## Case measurements

Case names omit the suite prefix. Read the quick and full values in the order of
the metric names. Units follow the ledger keys.

### Protocol conformance

| Case | Metrics | Quick | Full |
| --- | --- | --- | --- |
| `ws_autobahn_server` | `executed`, `failed`, `non_strict`, `informational` | 120, 0, 0, 3 | 301, 0, 0, 3 |
| `ws_autobahn_client` | `executed`, `failed`, `non_strict`, `informational` | 120, 0, 0, 3 | 301, 0, 0, 3 |
| `h2spec` | `executed`, `failed`, `skipped` | 147, 0, 0 | 147, 0, 0 |
| `hpack` | `stories`, `blocks`, `mismatches`, `table_size_updates` | 162, 10647, 0, 8 | 446, 47142, 0, 8 |
| `h2_resilience` | `attacks`, `rapid_reset_streams`, `healthy_after_attack`, `memory_growth_kib` | 5, 2000, 5, 504 | 5, 2000, 5, 932 |
| `http1_garden` | `vectors`, `round_trips`, `mismatches` | 60, 4, 0 | 60, 4, 0 |

### TLS interoperability

| Case | Metrics | Quick | Full |
| --- | --- | --- | --- |
| `openssl_client` | `handshakes`, `failures` | 12, 0 | 12, 0 |
| `openssl_server` | `handshakes`, `failures` | 12, 0 | 12, 0 |
| `go_client` | `handshakes`, `failures` | 4, 0 | 4, 0 |
| `go_server` | `handshakes`, `failures` | 4, 0 | 4, 0 |
| `rustls_client` | `handshakes`, `failures` | 12, 0 | 12, 0 |
| `rustls_server` | `handshakes`, `failures` | 12, 0 | 12, 0 |
| `nginx` | `handshakes`, `failures` | 12, 0 | 12, 0 |
| `tls12_downgrade` | `attempts`, `accepted` | 3, 0 | 3, 0 |
| `missing_alpn` | `attempts`, `accepted` | 3, 0 | 3, 0 |
| `trailing_dot_sni` | `handshakes`, `names_sent_with_dot`, `failures` | 2, 0, 0 | 2, 0, 0 |
| `fatal_alert_flush` | `provoked_alerts`, `missing_alerts` | 6, 0 | 6, 0 |
| `truncated_eof` | `cuts`, `undetected` | 3, 0 | 3, 0 |
| `x509_limbo` | `executed`, `registered_divergences`, `unregistered_divergences`, `stale_register_entries` | 186, 44, 0, 0 | 9758, 44, 0, 0 |
| `weak_credentials` | `attempts`, `accepted` | 7, 0 | 7, 0 |

The corpus selection covers server validation and excludes CRL and ML-DSA
features. Full mode adds the bettertls namespace. The
[divergence register](bins/proto_tls_detail/x509_limbo_register.json) documents
44 structural differences between AWS-LC verification and x509-limbo
expectations. A passing run still includes those differences. The runner
compares the case ID, expected verdict, actual verdict and verification error. A
new difference, a changed verdict or error, a case that now agrees, or an
unknown registered ID fails the check.

### Proactor and buffer lifetime

| Case | Metrics | Quick | Full |
| --- | --- | --- | --- |
| `in_flight_event_driven` | `rounds`, `events`, `fd_delta`, `lsan_leaks` | 1000, 3, 0, 0 | 10000, 3, 0, 0 |
|  | `parked_operations`, `uaf` | 0, 0 | 0, 0 |
| `in_flight_sqpoll` | `rounds`, `events`, `fd_delta`, `lsan_leaks` | 1000, 3, 0, 0 | 10000, 3, 0, 0 |
|  | `parked_operations`, `uaf` | 0, 0 | 0, 0 |
| `shared_ring_routes` | `owners`, `completions`, `misrouted_completions`, `fd_delta` | 4, 1000, 0, 0 | 4, 10000, 0, 0 |
|  | `lsan_leaks`, `parked_operations`, `uaf` | 0, 0, 0 | 0, 0, 0 |
| `large_https_upload` | `uploads`, `largest_body_bytes`, `corrupted_bodies`, `fd_delta` | 4, 1048576, 0, 0 | 16, 1048576, 0, 0 |
|  | `lsan_leaks`, `parked_operations`, `uaf` | 0, 0, 0 | 0, 0, 0 |
| `large_wss_frame` | `frames`, `largest_frame_bytes`, `corrupted_frames`, `fd_delta` | 4, 4194305, 0, 0 | 16, 4194305, 0, 0 |
|  | `lsan_leaks`, `parked_operations`, `uaf` | 0, 0, 0 | 0, 0, 0 |
| `peer_reset_sigpipe` | `resets`, `sigpipes`, `fd_delta`, `lsan_leaks` | 100, 0, 0, 0 | 1000, 0, 0, 0 |
|  | `parked_operations`, `uaf` | 0, 0 | 0, 0 |
| `read_timeout_keeps_socket` | `timeouts`, `destroyed_sockets`, `fd_delta`, `lsan_leaks` | 500, 0, 0, 0 | 5000, 0, 0, 0 |
|  | `parked_operations`, `uaf`, `release_timeouts` | 0, 0, 400 | 0, 0, 4000 |

### Fuzzing and equivalence

| Case | Metrics | Quick | Full |
| --- | --- | --- | --- |
| `fuzz_http1` | `runs`, `seconds`, `crashes`, `seeds` | 117242, 9.047, 0, 15 | 741768, 61.045, 0, 15 |
| `fuzz_hpack` | `runs`, `seconds`, `crashes`, `seeds` | 612101, 9.045, 0, 9 | 2953610, 61.042, 0, 9 |
| `fuzz_h2_connection` | `runs`, `seconds`, `crashes`, `seeds` | 3484, 9.045, 0, 12 | 24243, 61.048, 0, 12 |
| `fuzz_ws_codec` | `runs`, `seconds`, `crashes`, `seeds` | 48293, 9.038, 0, 12 | 305192, 61.058, 0, 12 |
| `fuzz_tls_session` | `runs`, `seconds`, `crashes`, `seeds` | 8250, 9.069, 0, 15 | 40057, 61.087, 0, 15 |
| `fuzz_uri_headers` | `runs`, `seconds`, `crashes`, `seeds` | 535649, 9.062, 0, 9 | 1902276, 61.067, 0, 9 |
| `equiv_http1` | `inputs`, `plans`, `decodes`, `mismatches` | 15, 5, 300, 0 | 15, 5, 3900, 0 |
| `equiv_http2` | `inputs`, `plans`, `decodes`, `mismatches` | 16, 5, 320, 0 | 16, 5, 4160, 0 |
| `equiv_websocket` | `inputs`, `plans`, `decodes`, `mismatches` | 14, 5, 280, 0 | 14, 5, 3640, 0 |
| `equiv_tls` | `inputs`, `plans`, `decodes`, `mismatches` | 14, 5, 280, 0 | 14, 5, 3640, 0 |
| `injected_oom` | `paths`, `injected_failures`, `unreported_failures`, `leaked_operations` | 5, 129, 0, 0 | 5, 1026, 0, 0 |
|  | `aborts` | 0 | 0 |
| `tsan_runtime` | `threads`, `rounds`, `data_races` | 4, 100, 0 | 4, 1000, 0 |

### DNS, pool and gateway

| Case | Metrics | Quick | Full |
| --- | --- | --- | --- |
| `dns_dual_stack` | `scenarios`, `failures`, `fd_delta` | 10, 0, 0 | 10, 0, 0 |
| `origin_pool` | `scenarios`, `origins`, `failures`, `fd_delta` | 6, 33, 0, 0 | 6, 33, 0, 0 |
| `redirect_security` | `scenarios`, `failures`, `exposed_credentials`, `followed_downgrades` | 6, 0, 0, 0 | 6, 0, 0, 0 |
|  | `fd_delta` | 0 | 0 |
| `server_isolation` | `bad_peers`, `healthy_requests`, `healthy_failures`, `fd_delta` | 6, 100, 0, 0 | 6, 1000, 0, 0 |
| `responder_lifecycle` | `scenarios`, `failures`, `fd_delta` | 4, 0, 0 | 4, 0, 0 |

### Benchmarks and soak

| Case | Metrics | Quick | Full |
| --- | --- | --- | --- |
| `steady_state` | `operations`, `heap_allocations`, `extra_syscalls`, `syscall_counter_self_test` | 100000, 0, 0, 1 | 100000, 0, 0, 1 |
| `codegen_and_pmu` | `probes`, `ir_violations`, `c2c_samples`, `pmu_samples` | 4, 0, 4033, 2 | 4, 0, 4011, 2 |
|  | `cycles`, `instructions` | 5185398358, 6262102871 | 5175401401, 6261536753 |
| `h1_wrk2` | `blocks`, `min_samples`, `errors`, `throughput_rps` | 3, 14990, 0, 4997.843333333333 | 3, 59952, 0, 19988.115 |
|  | `p50_us`, `p99_us`, `p999_us`, `corrected_p999_us` | 9.0, 23.0, 59.166666666666664, 2420.0 | 8.0, 22.666666666666668, 163.5, 8020.0 |
|  | `raw_max_us`, `backlog_us`, `achieved_rps`, `client_cpu` | 2570.0, 2360.8333333333335, 4996.95, 5 | 2820.0, 7856.5, 19984.48, 0 |
|  | `server_cpu` | 6 | 1 |
| `h2_h2load` | `blocks`, `min_samples`, `errors`, `throughput_rps` | 3, 10000, 0, 4997.526666666667 | 3, 20000, 0, 19955.376666666667 |
|  | `p50_us`, `p99_us`, `p999_us`, `corrected_p999_us` | 215.5, 708.3333333333334, 968.6666666666666, 10845.0 | 757.1666666666666, 1599.8333333333333, 2165.3333333333335, 11149.0 |
|  | `raw_max_us`, `backlog_us`, `achieved_rps`, `client_cpu` | 1800, 9876.333333333334, 4996.34, 4 | 2064, 8983.666666666666, 19935.53, 12 |
|  | `server_cpu` | 5 | 13 |
| `ws_echo` | `blocks`, `min_samples`, `errors`, `throughput_rps` | 3, 10000, 0, 5000.309 | 3, 20000, 0, 19999.52866666667 |
|  | `p50_us`, `p99_us`, `p999_us` | 7.627333333333333, 22.8, 37.469500000000004 | 6.3535, 13.985333333333331, 31.248833333333334 |
| `ring_modes` | `modes`, `blocks`, `min_samples`, `errors` | 2, 3, 10000, 0 | 2, 3, 20000, 0 |
|  | `throughput_rps`, `p50_us`, `p99_us`, `p999_us` | 4999.544083333333, 11.516166666666667, 29.18783333333333, 58.94833333333334 | 19993.989083333334, 8.88675, 452.05008333333325, 695.289 |
| `mixed_soak` | `seconds`, `operations`, `rss_drift_mib`, `fd_delta` | 15, 2961920, 0.0078, 0 | 600, 130746624, -0.1172, 0 |
|  | `leaked_slots`, `errors` | 0, 0 | 0, 0 |

The steady-state loop counts allocations and traces syscalls between two marker
calls after warm-up. Each iteration scans for the HTTP header end, decodes an
HTTP/2 frame header, applies a WebSocket mask, selects an endpoint, updates a
socket word and acquires and releases an `OriginPool` slot. The zero counts
exclude setup and full `HttpServer` request and response body copies. The mixed
soak exercises HTTP/1, HTTP/2 and WebSocket handling separately.

## Benchmark comparisons

For HTTP/1 and HTTP/2, the runner sampled CPU load for half a second and
requested nice `-10` for the load generator and both servers. These requests
are best effort. The ledger records CPU assignments, not effective priorities.

The target rates were 5000 requests/s in quick mode and 20000 in full mode. Each
workload ran three blocks in Nexora, nginx, nginx, Nexora order. The table gives
the arithmetic mean of six per-target measurements for each metric. It does not
pool latency samples. The combined `ring_modes` row above averages the two
Nexora modes.

HTTP/1 reports uncorrected wrk2 latency. HTTP/2 measures completion from the
start of each observed h2load burst, including queueing behind the stream limit.
WebSocket and ring clients measure from scheduled send time to response. The
nginx WebSocket endpoint proxies to the Nexora echo server. The ring comparison
varies the client proactor mode.

| Run and target | Requests/s | p50 (us) | p99 (us) | p99.9 (us) |
| --- | --- | --- | --- | --- |
| Quick `h1_wrk2` Nexora | 4997.843333333333 | 9.0 | 23.0 | 59.166666666666664 |
| Quick `h1_wrk2` nginx | 4997.765 | 8.0 | 22.5 | 65.16666666666667 |
| Quick `h2_h2load` Nexora | 4997.526666666667 | 215.5 | 708.3333333333334 | 968.6666666666666 |
| Quick `h2_h2load` nginx | 4997.386666666666 | 270.5 | 721.0 | 1242.1666666666667 |
| Quick `ws_echo` Nexora | 5000.309 | 7.627333333333333 | 22.8 | 37.469500000000004 |
| Quick `ws_echo` nginx | 5000.306333333333 | 17.551333333333336 | 39.23933333333333 | 87.86200000000001 |
| Quick `defer_taskrun` Nexora | 4999.3865 | 10.723166666666666 | 31.9345 | 61.0685 |
| Quick `defer_taskrun` nginx | 4999.549166666667 | 9.478166666666667 | 29.3455 | 61.44233333333333 |
| Quick `sqpoll` Nexora | 4999.701666666667 | 12.309166666666668 | 26.441166666666664 | 56.82816666666667 |
| Quick `sqpoll` nginx | 4999.894166666666 | 10.924166666666666 | 40.428333333333335 | 293.46183333333335 |
| Full `h1_wrk2` Nexora | 19988.115 | 8.0 | 22.666666666666668 | 163.5 |
| Full `h1_wrk2` nginx | 19989.296666666665 | 7.0 | 21.833333333333332 | 125.33333333333333 |
| Full `h2_h2load` Nexora | 19955.376666666667 | 757.1666666666666 | 1599.8333333333333 | 2165.3333333333335 |
| Full `h2_h2load` nginx | 19949.976666666666 | 939.5 | 1693.6666666666667 | 1774.8333333333333 |
| Full `ws_echo` Nexora | 19999.52866666667 | 6.3535 | 13.985333333333331 | 31.248833333333334 |
| Full `ws_echo` nginx | 19999.412833333332 | 12.424666666666667 | 27.026333333333337 | 148.62 |
| Full `defer_taskrun` Nexora | 19993.380833333333 | 9.187666666666667 | 19.6105 | 77.82733333333333 |
| Full `defer_taskrun` nginx | 19994.879666666664 | 7.896333333333334 | 17.3105 | 70.76866666666668 |
| Full `sqpoll` Nexora | 19994.597333333335 | 8.585833333333333 | 884.4896666666665 | 1312.7506666666666 |
| Full `sqpoll` nginx | 19993.8245 | 6.789000000000001 | 12.685333333333332 | 88.25666666666666 |

### HTTP stall checks

Each trial must reach at least 90% of its requested rate and stay at or below
50000 microseconds corrected p99.9. The runner retains the worst corrected
p99.9, maximum raw latency and lowest achieved rate. Backlog is the positive
difference between worst corrected and mean reported p99.9. The HTTP/2
correction includes late starts relative to the schedule.

| Run and target | Corrected p99.9 (us) | Raw max (us) | Backlog (us) | Min requests/s |
| --- | --- | --- | --- | --- |
| Quick `h1_wrk2` Nexora | 2420.0 | 2570.0 | 2360.8333333333335 | 4996.95 |
| Quick `h1_wrk2` nginx | 2130.0 | 1990.0 | 2064.8333333333335 | 4996.7 |
| Quick `h2_h2load` Nexora | 10845.0 | 1800 | 9876.333333333334 | 4996.34 |
| Quick `h2_h2load` nginx | 10942.0 | 1196 | 9699.833333333334 | 4996.84 |
| Full `h1_wrk2` Nexora | 8020.0 | 2820.0 | 7856.5 | 19984.48 |
| Full `h1_wrk2` nginx | 6080.0 | 2820.0 | 5954.666666666667 | 19984.72 |
| Full `h2_h2load` Nexora | 11149.0 | 2064 | 8983.666666666666 | 19935.53 |
| Full `h2_h2load` nginx | 11108.0 | 451 | 9333.166666666666 | 19942.84 |

### Cross-language comparison

The C++ input for [compare_cross_lang.py](scripts/compare_cross_lang.py) is
`out/final-full/bench_soak_tma/results.jsonl`. A matching schema version 1
nexora-rs ledger is still needed. No cross-language ratios are reported.
