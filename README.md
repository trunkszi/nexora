# nexora

[简体中文](README.zh-CN.md)

Single-threaded, completion-driven C++26 Sans-IO and Proactor networking
library for HTTP/1.1, HTTP/2, TLS 1.3, WebSocket, and byte transports.

- **Pure Sans-IO protocol codecs**: HTTP/1.1, HTTP/2, WebSocket, and AWS-LC
  TLS 1.3 state machines operate strictly on caller-supplied byte buffers with
  zero socket or event-loop coupling.
- **Explicit Proactor integration**: Native client and server drivers accept a
  caller-owned `uring::Proactor`, explicit `CompletionRoute` /
  `CompletionRoutes` token tables, and a `cares::Resolver<>`.
- **Compile-time C++26 contracts**: Built with `-fno-exceptions -fno-rtti`,
  P2996 reflection route binding (`ReflectService`), and `consteval`
  header/route validation.

## Quick Start

### Prerequisites

- Linux x86-64
- C++26 compiler with P2996 reflection support (Clang or GCC)
- CMake 4.0+, Ninja, and AWS-LC
- uv for the `./do` command line
- Dependencies are resolved via vcpkg manifest mode and caller-configured
  `VCPKG_OVERLAY_PORTS`.

### Configure and Targeted Build

```sh
./do test -t nexora_smoke_test --preset clang-glibc-debug -j 2
```

### Minimal `HttpClient` Example

```cpp
#include <nexora/nexora.hpp>

int main() {
  auto request = nexora::Request::Get("https://example.com/");
  if (!request) return 1;
  nexora::HttpClient client;
  auto response = client.Execute(*request, 2000);
  return response && response->status.IsSuccess() ? 0 : 2;
}
```

### Minimal `ReflectService` Example

```cpp
#include <nexora/nexora.hpp>

struct GatewayService {
  [[=nexora::HttpRoute{nexora::Method::kGet, "/health"}]]
  nexora::Result<void> Health(nexora::RequestContext&, nexora::Request,
                              nexora::Responder responder) noexcept {
    return responder.Respond(nexora::Response::Ok("healthy"));
  }
};

// Keep GatewayService and ReflectService alive while HttpServer uses Bind().
GatewayService service;
nexora::ReflectService<GatewayService> adapter(service);
nexora::HttpServer server(adapter.Bind());
```

## Architecture & Directory Guide

### Hot Path vs. Cold Path

```text
HOT PATH (Single-Thread RTC, Zero-Exception Byte Flow)
==============================================================================
  uring::Proactor  <-->  dispatch::CompletionRoutes (Late-Completion Drain)
         |
         v
  socket (IoUringSocket / TcpTransport / UnixListener / MemoryPipe)
         |
         v
  transport::SecureStream  <-->  tls::TlsSession (Pure Sans-IO AWS-LC BIO)
         |
         v
  Sans-IO Codecs:  http1  |  http2 (HPACK + Flow Control)  |  websocket
         |
         v
  client (HttpClient / WebSocketClient)  <-->  server (HttpServer / Responder)
         |                                                |
   Detached Publication                             ReflectService<T>
  (ResponseCallback / StreamHook)                  (Compile-Time Dispatch)

COLD PATH / CONTROL PLANE
==============================================================================
  - cares::Resolver<> DNS resolution & pool::EndpointFailover health/cooldown
  - pool::OriginPool admission, idle reuse, and expiry maintenance
  - tls::TlsClientConfig / TlsServerConfig certificate loading & ALPN setup
  - Compile-time ReflectService route validation & consteval header checks
```

### 14-Layer Acyclic Module Graph

`nexora` is organized as a strict 14-layer acyclic dependency graph
(`cmake/NexoraTargets.cmake`). Each layer maps to an independent
`nexora::<layer>` CMake interface target:

| Layer Target | Directory | Responsibility |
| :--- | :--- | :--- |
| `nexora::error` | `include/nexora/error/` | Compact 8-byte `Error`, `Result<T>`, and domain error codes (`ProtoErrorCode`, `Http2ErrorCode`, `RuntimeErrorCode`, errno). |
| `nexora::bytes` | `include/nexora/bytes/` | Zero-copy `BytesView`, `Bytes`, inline `BytesMut<N>`, `ByteBuffer`, big-endian wire codecs, and ASCII/HTTP token scanners. |
| `nexora::http` | `include/nexora/http/` | Inline-first `HeaderText` / `Headers`, `Method`, `Version`, `StatusCode`, `Request`, `Response`, RFC 3986 `Uri`, and reflection declarations. |
| `nexora::tls` | `include/nexora/tls/` | Pure Sans-IO AWS-LC TLS 1.3 `TlsSession`, ALPN negotiation, and `TlsClientConfig` / `TlsServerConfig` with zero socket coupling. |
| `nexora::http1` | `include/nexora/http1/` | Sans-IO HTTP/1.1 client/server codecs, framing validation, chunked transfer, and close-delimited EOF completion (`FinishEof`). |
| `nexora::http2` | `include/nexora/http2/` | Sans-IO RFC 9113 HTTP/2 connection, HPACK + Huffman codec, stream state machine, and connection/stream flow control. |
| `nexora::websocket` | `include/nexora/websocket/` | Sans-IO RFC 6455 WebSocket upgrade handshake, frame/masking codec, and streaming UTF-8 validation. |
| `nexora::inbox` | `include/nexora/inbox/` | Bounded single-threaded `InboxCallback` / `ResponseCallback` wrappers and request/message queues. |
| `nexora::dispatch` | `include/nexora/dispatch/` | Explicit `CompletionRoute` / `CompletionRoutes<N>` token routing, safe late-completion draining, and DMA quarantine. |
| `nexora::socket` | `include/nexora/socket/` | Proactor TCP/Unix socket adapters (`IoUringSocket`, `TcpTransport`, `UnixListener`) and deterministic `MemoryPipePair`. |
| `nexora::transport` | `include/nexora/transport/` | `SecureStream` composing `socket`, pure Sans-IO `tls`, and `dispatch` into a unified plaintext/TLS byte stream. |
| `nexora::pool` | `include/nexora/pool/` | `OriginPool` connection admission, reuse, expiry state machine, and `EndpointFailover` endpoint selection. |
| `nexora::client` | `include/nexora/client/` | `HttpClient` (HTTP/1.1, HTTP/2 multiplexing, redirects, timeouts) and `WebSocketClient`. |
| `nexora::server` | `include/nexora/server/` | `HttpServer` (protocol sniffing, ALPN, WebSocket upgrade), `Responder`, `ReflectService<T>`, `WebSocketServerSession`, and `LoopbackListener`. |

### Repository Layout

- `include/nexora/`: Header-only 14-layer public API and umbrella
  `<nexora/nexora.hpp>`.
- `tests/`: Mirrored `unit/`, `consteval/`, `compile_fail/`, `integration/`,
  `lifecycle/`, `scenario/`, and `e2e/` test suites.
- `examples/`: Self-contained loopback programs
  (`http1_keepalive_and_cares_dns`, `http2_tls_multiplex_and_cancel`,
  `websocket_echo_and_push_timer`, `unified_gateway_server`).
- `cmake/`: Toolchain, sanitizer, target graph, and package export modules.
- `port/`: vcpkg overlay templates (`portfile.cmake.in`, `vcpkg.json.in`) and
  package usage notes.

## Development & Targeted Verification

Use `./do` with named targets for local builds and tests. Pass a preset to select
the toolchain and build mode.

```sh
# Run one unit test
./do test -t bytes_headers_tests --preset clang-glibc-asan-ubsan -j 2

# Run an affected subset and a compile-fail contract
./do test -t bytes_headers_tests -t nexora_uri_test -t http_client_test \
  --preset clang-glibc-asan-ubsan -j 2
./do test -t nexora_invalid_header_name_compile_fail \
  --preset clang-glibc-asan-ubsan -j 2

# Build and run the loopback example
./do build -t unified_gateway_server --preset clang-glibc-asan-ubsan -j 2
ctest --preset clang-glibc-asan-ubsan \
  -R '^unified_gateway_server_loopback$' --output-on-failure --no-tests=error

# Check formatting and run static analysis on selected files
./do format --check include/nexora/http/headers.hpp tests/unit/http/headers_message_test.cc
./do tidy --preset clang-glibc-asan-ubsan -j 2 tests/unit/http/headers_message_test.cc
```

`CMakePresets.json` provides Release, Debug, and ASan/UBSan presets for
`clang-glibc`, `gcc-glibc`, `clang-musl`, and `gcc-musl`.

Routine CI runs core tests on `clang-glibc-debug` and compiles
`gcc-musl-debug`. Documentation-only and CLI-only pull requests run their
respective checks. The weekly run or a manual run with `full_suite` enabled
runs the complete matrix and static analysis.

### Qualification

The [reproduction guide](qualification/README.md) covers six standalone suites
and ten negative controls. See the [measured results](qualification/RESULTS.md)
for the quick and full runs, including certificate divergences and the scope
of the allocation and syscall counts.

## Configuration, Lifecycle & Protocol Contracts

- **Single-thread ownership & detached callback publication**: All mutable
  session objects and bound callbacks belong to one execution thread.
  `HttpClient` publishes `StreamHook` events and `ResponseCallback` completions
  from detached queues after internal drive mutations complete, so callbacks
  may safely reconnect or destroy their `HttpClient`.
- **Shared Proactor completion routing**: Constructing `HttpClient` or
  `WebSocketClient` with a caller-owned `uring::Proactor` requires an explicit
  `CompletionRoute` or `CompletionRoutes` binding. Each socket owner claims
  only its own completion tokens, unregisters on shutdown, and lets late
  completions retire safely on the submitting ring. The default
  `HttpClient::Execute` convenience path creates a private ring and drains any
  parked operations before returning.
- **Timeouts & redirect policy**: `ClientConfig::default_timeout_ms` (default
  `30000`) is honored by both `HttpClient::Connect` and `HttpClient::Execute`
  whenever no per-call timeout is supplied. `Execute` enforces a single
  deadline across DNS lookup, TCP connect (`connect_timeout_ms`), TLS
  handshake, response reads, and redirects. Setting `follow_redirects = false`
  or `max_redirects == 0` returns 3xx responses directly without following.
  Exceeding `max_redirects` returns `RuntimeErrorCode::kTooManyRedirects`;
  HTTPS-to-HTTP downgrades return `RuntimeErrorCode::kInsecureRedirect`.
  Cross-origin redirects strip `Authorization`, `Proxy-Authorization`, and
  `Cookie`.
- **HTTP/1.1 close-delimited EOF & bounded capacities**:
  `Http1ClientCodec::FinishEof()` completes close-delimited HTTP/1.1 responses
  at EOF and returns `ProtoErrorCode::kIncomplete` for truncated framed
  responses, which `HttpClient` maps to `RuntimeErrorCode::kConnectionClosed`
  at transport EOF. Bounded wrappers admit at most 64 pending requests or
  messages, and HTTP/1.1 bodies default to a 16 KiB codec limit (lowerable via
  `ClientConfig` or `ServerConfig`).
- The HTTP/1 encoder counts every header field it adds, including `Host` and
  `Content-Length`, toward the 64-field limit. Exceeding the limit returns
  `ProtoErrorCode::kHttp1MessageTooLarge`.
- An HTTP/2 stream cannot depend on itself. Nexora rejects a self-dependency
  in `HEADERS` or `PRIORITY` with `GOAWAY(PROTOCOL_ERROR)`.
- For `wss://`, `WebSocketClient` offers only `http/1.1` for the session
  without changing the shared TLS configuration.
- `TlsClientConfig::SetCaCertPem` replaces the trust store on success. Pass
  all desired CA certificates in one PEM bundle. Trailing non-whitespace
  garbage invalidates the bundle and leaves the previous store intact.
- **TLS verification & external TLS server drivers**: TLS verifies peer trust
  chains and DNS/IP identity by default (`CreateInsecureForTest()` is reserved
  strictly for self-contained tests/examples), and `Shutdown()` sends TLS
  `close_notify` before closing. `ServerConfig::PreferredAlpn()` returns
  `{h2, http/1.1}` when `allow_http2` is true and `{http/1.1}` otherwise. When
  terminating TLS externally, call `HttpServer::SetDefaultScheme(Scheme::kHttps)`
  and `HttpServer::SetNegotiatedAlpn(alpn)` before feeding HTTP bytes; HTTP/2
  is rejected when `allow_http2 == false` even if TLS negotiated `h2`.
- **Server routing, WebSocket upgrades & `Responder` lifetime**: `HttpServer`
  handles HTTP/1.1, HTTP/2 prefaces, and WebSocket upgrades through the same
  input API. Unbound or unrouted WebSocket upgrade requests return HTTP `404`
  with `Connection: close` and close once flushed. Duplicate `HttpRoute` or
  `WebSocketRoute` entries in `ReflectService` fail at compile time. Retaining
  a move-only `Responder` defers the reply; dropping it without replying queues
  HTTP `500`, and calling `Respond` after stream reset, cancellation, or server
  destruction returns a closed error.
- **Deterministic in-memory testing**: Pass one `MemoryPipe&` end of a
  `MemoryPipePair` to `HttpClient::ExchangeOverPipe` / `ExchangeH2OverPipe`
  (returning `Error::Incomplete()` without resubmitting until the peer
  advances) or drive `Submit` / `Feed` / `PendingOutput` / `ConsumeOutput`
  directly.

## Package Consumption & Navigation

### CMake Consumption

Dependencies are resolved via vcpkg manifest mode and caller-configured
`VCPKG_OVERLAY_PORTS`. Consumers must match the reflection-capable C++26
compiler and standard-library ABI used to build the package.

```cmake
find_package(nexora CONFIG REQUIRED)

# Link the full umbrella interface target
target_link_libraries(my_app PRIVATE nexora::nexora)

# Or link only the required layers
target_link_libraries(my_codec PRIVATE
  nexora::http1 nexora::http2 nexora::transport)
```

Include `<nexora/nexora.hpp>` for the full API, or include layer-specific
headers directly (for example `<nexora/http/headers.hpp>` or
`<nexora/transport/secure_stream.hpp>`).

### Source & Packaging Navigation

- Umbrella header: [include/nexora/nexora.hpp](include/nexora/nexora.hpp)
- Loopback examples: [examples/](examples/)
- Test suites: [tests/](tests/)
- vcpkg overlay templates: [port/](port/) (render `portfile.cmake.in` and
  `vcpkg.json.in` with release version, commit SHA, and archive SHA512)
- License: [LICENSE](LICENSE) (MIT)
