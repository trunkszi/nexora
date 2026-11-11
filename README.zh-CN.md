# nexora

[English](README.md)

面向单线程完成事件驱动的 C++26 Sans-IO 与 Proactor 网络库，覆盖 HTTP/1.1、
HTTP/2、TLS 1.3、WebSocket 与字节传输。

- **纯 Sans-IO 协议编解码**：HTTP/1.1、HTTP/2、WebSocket 与 AWS-LC TLS 1.3
  状态机仅操作调用方提供的字节缓冲区，零套接字与事件循环耦合。
- **显式 Proactor 集成**：原生客户端与服务端驱动接受调用方持有的
  `uring::Proactor`、显式 `CompletionRoute` / `CompletionRoutes` 完成令牌
  路由表及 `cares::Resolver<>`。
- **编译期 C++26 契约**：全栈 `-fno-exceptions -fno-rtti`，提供基于 P2996
  静态反射的路由绑定（`ReflectService`）与 `consteval` 头部/路由校验。

## 快速开始

### 环境要求

- Linux x86-64
- 支持 P2996 静态反射的 C++26 编译器（Clang 或 GCC）
- CMake 4.0+、Ninja 与 AWS-LC
- 依赖通过 vcpkg manifest 模式及用户配置的 `VCPKG_OVERLAY_PORTS` 叠加端口
  解析。

### 配置与定向构建

```sh
cmake --preset clang-glibc-release
cmake --build build/clang-glibc-release \
  --target nexora_smoke_test --parallel 2
ctest --test-dir build/clang-glibc-release \
  -R '^nexora_smoke_test$' --output-on-failure --no-tests=error
```

### 最小 `HttpClient` 示例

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

### 最小 `ReflectService` 示例

```cpp
#include <nexora/nexora.hpp>

struct GatewayService {
  [[=nexora::HttpRoute{nexora::Method::kGet, "/health"}]]
  nexora::Result<void> Health(nexora::RequestContext&, nexora::Request,
                              nexora::Responder responder) noexcept {
    return responder.Respond(nexora::Response::Ok("healthy"));
  }
};

// HttpServer 使用 Bind() 期间必须保持 GatewayService 与 ReflectService 存活。
GatewayService service;
nexora::ReflectService<GatewayService> adapter(service);
nexora::HttpServer server(adapter.Bind());
```

## 架构与目录导览

### 热路径与冷路径

```text
热路径（单线程 RTC，零异常字节流）
==============================================================================
  uring::Proactor  <-->  dispatch::CompletionRoutes（迟到完成安全排空）
         |
         v
  socket (IoUringSocket / TcpTransport / UnixListener / MemoryPipe)
         |
         v
  transport::SecureStream  <-->  tls::TlsSession（纯 Sans-IO AWS-LC BIO）
         |
         v
  Sans-IO 编解码：  http1  |  http2（HPACK + 流控）  |  websocket
         |
         v
  client (HttpClient / WebSocketClient)  <-->  server (HttpServer / Responder)
         |                                                |
    脱离队列发布                                     ReflectService<T>
  (ResponseCallback / StreamHook)                     （编译期分发）

冷路径 / 控制面
==============================================================================
  - cares::Resolver<> 域名解析与 pool::EndpointFailover 健康/冷却择路
  - pool::OriginPool 连接准入、空闲复用与过期淘汰维护
  - tls::TlsClientConfig / TlsServerConfig 证书加载与 ALPN 配置
  - 编译期 ReflectService 路由校验与 consteval 头部校验
```

### 14 层无环模块职责表

`nexora` 采用严格的 14 层无环依赖图（`cmake/NexoraTargets.cmake`），每层对应
独立的 `nexora::<layer>` CMake 接口目标：

| 层级目标 | 目录 | 核心职责 |
| :--- | :--- | :--- |
| `nexora::error` | `include/nexora/error/` | 紧凑 8 字节 `Error`、`Result<T>` 及分层错误码（`ProtoErrorCode`、`Http2ErrorCode`、`RuntimeErrorCode`、errno）。 |
| `nexora::bytes` | `include/nexora/bytes/` | 零拷贝 `BytesView`、`Bytes`、内联 `BytesMut<N>`、`ByteBuffer`、大端线速编解码与 ASCII/HTTP 词法扫描。 |
| `nexora::http` | `include/nexora/http/` | 内联优先 `HeaderText` / `Headers`、`Method`、`Version`、`StatusCode`、`Request`、`Response`、RFC 3986 `Uri` 与反射声明。 |
| `nexora::tls` | `include/nexora/tls/` | 纯 Sans-IO AWS-LC TLS 1.3 `TlsSession`、ALPN 协商与 `TlsClientConfig` / `TlsServerConfig`，零套接字耦合。 |
| `nexora::http1` | `include/nexora/http1/` | Sans-IO HTTP/1.1 客户端/服务端编解码、分帧校验、分块传输与关闭界定 EOF 收束（`FinishEof`）。 |
| `nexora::http2` | `include/nexora/http2/` | Sans-IO RFC 9113 HTTP/2 连接状态机、HPACK + Huffman 编解码、流状态机与连接/流级流控。 |
| `nexora::websocket` | `include/nexora/websocket/` | Sans-IO RFC 6455 WebSocket 升级握手、帧与掩码编解码及流式 UTF-8 校验。 |
| `nexora::inbox` | `include/nexora/inbox/` | 有界单线程 `InboxCallback` / `ResponseCallback` 回调包装与请求/消息队列。 |
| `nexora::dispatch` | `include/nexora/dispatch/` | 显式 `CompletionRoute` / `CompletionRoutes<N>` 令牌路由、迟到完成安全排空与 DMA 隔离。 |
| `nexora::socket` | `include/nexora/socket/` | Proactor TCP/Unix 套接字适配器（`IoUringSocket`、`TcpTransport`、`UnixListener`）与确定性 `MemoryPipePair`。 |
| `nexora::transport` | `include/nexora/transport/` | `SecureStream`，组合 `socket`、纯 Sans-IO `tls` 与 `dispatch` 提供统一明文/TLS 字节流传输。 |
| `nexora::pool` | `include/nexora/pool/` | `OriginPool` 连接准入、复用与过期状态机，以及 `EndpointFailover` 终端择路。 |
| `nexora::client` | `include/nexora/client/` | `HttpClient`（HTTP/1.1、HTTP/2 多路复用、重定向、超时）与 `WebSocketClient`。 |
| `nexora::server` | `include/nexora/server/` | `HttpServer`（协议嗅探、ALPN、WebSocket 升级）、`Responder`、`ReflectService<T>`、`WebSocketServerSession` 与 `LoopbackListener`。 |

### 仓库目录概览

- `include/nexora/`：纯头文件 14 层公开 API 及总头文件 `<nexora/nexora.hpp>`。
- `tests/`：镜像组织的 `unit/`、`consteval/`、`compile_fail/`、`integration/`、
  `lifecycle/`、`scenario/` 与 `e2e/` 测试集。
- `examples/`：自包含回环示例程序（`http1_keepalive_and_cares_dns`、
  `http2_tls_multiplex_and_cancel`、`websocket_echo_and_push_timer`、
  `unified_gateway_server`）。
- `cmake/`：工具链、Sanitizer、目标依赖图与包导出模块。
- `port/`：vcpkg 叠加端口模板（`portfile.cmake.in`、`vcpkg.json.in`）与消费
  说明。

## 开发与定向验证

单目标调试与受影响目标子集验证均应使用定向 `--target` 构建与精确锚定
`-R` 过滤的 CTest 命令：

```sh
# 配置 ASan + UBSan 预设
cmake --preset clang-glibc-asan-ubsan

# 单目标调试：构建并运行单个单元测试目标
cmake --build build/clang-glibc-asan-ubsan \
  --target bytes_headers_tests --parallel 2
ctest --test-dir build/clang-glibc-asan-ubsan \
  -R '^bytes_headers_tests$' --output-on-failure --no-tests=error

# 受影响目标子集验证：构建并运行相关目标及编译失败契约测试
cmake --build build/clang-glibc-asan-ubsan \
  --target bytes_headers_tests nexora_uri_test http_client_test --parallel 2
ctest --test-dir build/clang-glibc-asan-ubsan \
  -R '^(bytes_headers_tests|nexora_uri_test|http_client_test)$' \
  --output-on-failure --no-tests=error -j 2
ctest --test-dir build/clang-glibc-asan-ubsan \
  -R '^nexora_invalid_header_name_compile_fail$' \
  --output-on-failure --no-tests=error

# 构建并运行自包含回环示例
cmake --build build/clang-glibc-asan-ubsan \
  --target unified_gateway_server --parallel 2
ctest --test-dir build/clang-glibc-asan-ubsan \
  -R '^unified_gateway_server_loopback$' --output-on-failure --no-tests=error

# 对修改文件执行定向格式检查与静态分析
clang-format --dry-run --Werror \
  include/nexora/http/headers.hpp tests/unit/http/headers_message_test.cc
./nexora tidy --preset clang-glibc-asan-ubsan -j 2 \
  tests/unit/http/headers_message_test.cc
```

`CMakePresets.json` 提供 `clang-glibc`、`gcc-glibc`、`clang-musl`、`gcc-musl`
的 `release`、`debug`、`asan-ubsan` 配置预设。

## 配置、生命周期与协议契约

- **单线程所有权与脱离队列回调发布**：所有可变会话对象与绑定回调归属于单一
  执行线程。`HttpClient` 在内部状态推进结束后再通过脱离发布队列派发
  `StreamHook` 事件与 `ResponseCallback` 响应回调，回调内可安全执行重连或
  销毁 `HttpClient`。
- **共享 Proactor 完成路由**：使用调用方持有的 `uring::Proactor` 构造
  `HttpClient` 或 `WebSocketClient` 时，必须传入显式 `CompletionRoute` 或
  `CompletionRoutes`。各套接字拥有者仅认领自身完成令牌，关闭时注销并在提交
  环上安全排空隔离的迟到完成事件。默认 `HttpClient::Execute` 便捷入口会创建
  私有环并在返回前排空挂起操作。
- **超时与重定向策略**：未显式传入单次超时参数时，`HttpClient::Connect` 与
  `HttpClient::Execute` 均遵循 `ClientConfig::default_timeout_ms`（默认
  `30000`）。`Execute` 以单一总截止时间覆盖 DNS、TCP 连接
  （`connect_timeout_ms`）、TLS 握手、响应读取与全部重定向。将
  `follow_redirects` 设为 `false` 或 `max_redirects == 0` 时直接返回 3xx 响应
  而不跟随；超过 `max_redirects` 返回 `RuntimeErrorCode::kTooManyRedirects`；
  HTTPS 降级至 HTTP 返回 `RuntimeErrorCode::kInsecureRedirect`。跨源站重定向
  会自动剥离 `Authorization`、`Proxy-Authorization` 与 `Cookie`。
- **HTTP/1.1 关闭界定 EOF 与容量边界**：`Http1ClientCodec::FinishEof()`
  在传输 EOF 处完成关闭界定（close-delimited）HTTP/1.1 响应，对被截断的定长
  或分块响应返回 `ProtoErrorCode::kIncomplete`，由 `HttpClient` 在传输 EOF
  处统一映射为 `RuntimeErrorCode::kConnectionClosed`。有界包装层最多容纳 64
  个待处理请求或消息，HTTP/1.1 正文默认上限为 16 KiB（可通过 `ClientConfig`
  或 `ServerConfig` 调低）。
- **TLS 校验与外部 TLS 服务端驱动**：TLS 默认校验对端证书信任链与 DNS/IP
  身份（`CreateInsecureForTest()` 仅限自包含测试与示例显式调用），
  `Shutdown()` 在关闭连接前发送 TLS `close_notify`。
  `ServerConfig::PreferredAlpn()` 在 `allow_http2 == true` 时返回
  `{h2, http/1.1}`，否则返回 `{http/1.1}`。外部终止 TLS 握手时，须在喂入 HTTP
  字节前调用 `HttpServer::SetDefaultScheme(Scheme::kHttps)` 与
  `HttpServer::SetNegotiatedAlpn(alpn)`；当 `allow_http2 == false` 时即使
  TLS 协商了 `h2` 也会被拒绝。
- **服务端路由、WebSocket 升级与 `Responder` 生命周期**：`HttpServer` 通过同一
  输入接口识别 HTTP/1.1、HTTP/2 前言与 WebSocket 升级。未绑定处理器或未命中
  路由的 WebSocket 升级请求返回 HTTP `404` 及 `Connection: close`，并在冲刷后
  关闭连接。`ReflectService` 中的重复 `HttpRoute` 或 `WebSocketRoute` 会在
  编译期拒绝。保留仅可移动的 `Responder` 可延迟回复；未回复即销毁会排队返回
  HTTP `500`，流重置、取消或服务端销毁后的迟到 `Respond` 返回连接关闭错误。
- **确定性内存管道测试**：向 `HttpClient::ExchangeOverPipe` /
  `ExchangeH2OverPipe` 传入 `MemoryPipePair` 中的单端 `MemoryPipe&`（未完成
  时返回 `Error::Incomplete()` 且不重复提交请求），或直接通过 `Submit` /
  `Feed` / `PendingOutput` / `ConsumeOutput` 自行调度两端。

## 包消费与源码导航

### CMake 消费方式

依赖通过 vcpkg manifest 模式及用户配置的 `VCPKG_OVERLAY_PORTS` 叠加端口解析。
消费方须使用与构建该包一致的支持反射的 C++26 编译器及标准库 ABI。

```cmake
find_package(nexora CONFIG REQUIRED)

# 链接完整总目标
target_link_libraries(my_app PRIVATE nexora::nexora)

# 或仅链接所需的分层目标
target_link_libraries(my_codec PRIVATE
  nexora::http1 nexora::http2 nexora::transport)
```

引入 `<nexora/nexora.hpp>` 可使用完整 API，也可按需直接包含分层头文件（例如
`<nexora/http/headers.hpp>` 或 `<nexora/transport/secure_stream.hpp>`）。

### 源码与打包导航

- 总头文件：[include/nexora/nexora.hpp](include/nexora/nexora.hpp)
- 回环示例：[examples/](examples/)
- 测试套件：[tests/](tests/)
- vcpkg 叠加端口模板：[port/](port/)（发布时将发布版本、提交 SHA 与归档
  SHA512 填入 `portfile.cmake.in` 与 `vcpkg.json.in`）
- 许可证：[LICENSE](LICENSE)（MIT）
