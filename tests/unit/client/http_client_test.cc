#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <nexora/server/listener.hpp>
#include <string>
#include <thread>

#include "../../integration/support.hpp"

struct Deferred {
  std::array<std::optional<nexora::Responder>, 4> pending{};
  std::size_t count{0};
  nexora::Result<void> Call(nexora::RequestContext&, nexora::Request req, nexora::Responder responder) noexcept {
    const auto owned = std::move(req);
    static_cast<void>(owned);
    pending[count++].emplace(std::move(responder));
    return {};
  }
};

namespace {

void Http2FlowControlBytes() noexcept {
  // 含填充的 HTTP/2 DATA 事件须优先按 flow_control_bytes 计入流控额度，否则回退载荷长度。
  constexpr std::array<std::uint8_t, 5> sample{1, 2, 3, 4, 5};
  nexora::Http2Event ev{};
  ev.flow_control_bytes = 11;
  ev.data_view = std::span<const std::uint8_t>(sample).first(2);
  test::Check(ev.FlowControlBytes() == 11);
  ev.flow_control_bytes = 0;
  test::Check(ev.FlowControlBytes() == 2);
  ev.data_view = {};
  ev.data.AssignCopy(sample);
  test::Check(ev.FlowControlBytes() == 5);
}

void QuarantineThenConnect() noexcept {
  std::uint16_t port = 0;
  {
    auto listener = nexora::LoopbackListener::Bind();
    test::Check(listener.has_value());
    port = listener->Port();
  }
  auto ring = uring::Proactor::Create();
  test::Check(ring.has_value());
  auto resolver = cares::Resolver<>::FromSystem(*ring);
  test::Check(resolver.has_value());
  nexora::ClientConfig cfg{
      .pool = {.endpoint_base_cooldown_ns = 10'000'000ULL, .endpoint_max_cooldown_ns = 10'000'000ULL},
      .connect_timeout_ms = 300,
      .prefer_http2 = false,
      .enable_tls = false,
  };
  nexora::HttpClient client(*ring, *resolver, std::move(cfg), nexora::detail::PrivateRingRoute());
  const std::string url = "http://127.0.0.1:" + std::to_string(port) + "/ready";
  auto uri = nexora::Uri::Parse(url);
  test::Check(uri.has_value());
  auto refused = client.Connect(*uri, 1000);
  test::Check(!refused);
  std::this_thread::sleep_for(std::chrono::milliseconds(30));
  auto restored = nexora::LoopbackListener::Bind(port);
  test::Check(restored.has_value() && restored->Port() == port);
  auto recovered = client.Connect(*uri, 1000);
  test::Check(recovered.has_value());
}

struct LoopbackSocket {
  int fd{-1};
  std::uint16_t port{0};
  LoopbackSocket(int type, std::uint32_t address, std::uint16_t bind_port) noexcept
      : fd(::socket(AF_INET, type | SOCK_CLOEXEC, 0)) {
    test::Check(fd >= 0);
    ::sockaddr_in local{.sin_family = AF_INET, .sin_port = htons(bind_port), .sin_addr = {htonl(address)}, .sin_zero = {}};
    ::socklen_t size = sizeof(local);
    test::Check(::bind(fd, reinterpret_cast<const ::sockaddr*>(&local), size) == 0);
    test::Check(::getsockname(fd, reinterpret_cast<::sockaddr*>(&local), &size) == 0);
    port = ntohs(local.sin_port);
  }
  LoopbackSocket(const LoopbackSocket&) = delete;
  LoopbackSocket& operator=(const LoopbackSocket&) = delete;
  ~LoopbackSocket() { static_cast<void>(::close(fd)); }
};

// A lookup that times out must take its c-ares poll and timer operations with it.
void TimedOutLookupLeavesRingIdle() noexcept {
  const LoopbackSocket silent_server(SOCK_DGRAM, INADDR_LOOPBACK, 0);
  auto ring = uring::Proactor::Create();
  test::Check(ring.has_value());
  cares::ChannelOptions options{};
  const auto address = cares::IpAddress::FromV4HostOrder(INADDR_LOOPBACK);
  test::Check(options.AddServer({.ip = address, .port = silent_server.port}).has_value());
  auto resolver = cares::Resolver<>::Create(*ring, options);
  test::Check(resolver.has_value());
  const auto route = nexora::detail::PrivateRingRoute();
  const auto endpoints =
      nexora::detail::ResolveEndpoints(*ring, *resolver, "silent.test", 80, nexora::detail::After(30), route);
  test::Check(!endpoints && endpoints.error() == nexora::Error::Timeout());
  test::Check(ring->InFlight() == 0);

  // An answer without addresses is a lookup failure, not an empty success.
  nexora::detail::EndpointResolution empty(*resolver, route);
  empty.OnResult(cares::EndpointList{});
  test::Check(empty.result.has_value() && !*empty.result);
}

struct LookupStarter {
  static constexpr std::uint8_t kSubsystemId = 9;
  cares::Resolver<>& resolver;
  bool started{false};
  int finished{0};
  [[nodiscard]] static bool CanRoute(std::uint8_t id) noexcept { return id == kSubsystemId || id == cares::kPollSubsystemId; }
  void OnResult(cares::Result<cares::EndpointList>) noexcept { ++finished; }
  [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery> deliveries) noexcept {
    for (const auto& delivery : deliveries) {
      if (uring::Subsystem(delivery.completion.token) == kSubsystemId)
        started = resolver.SubmitEndpoints("second.test", 80, cares::EndpointsCallback::bind<&LookupStarter::OnResult>(*this))
                      .has_value();
      else
        resolver.OnCompletions(std::span(&delivery, 1));
    }
    return {};
  }
};

// A timed-out lookup must not cancel one that a dispatched route started on the same resolver during the wait.
void TimedOutLookupSparesLaterLookup() noexcept {
  const LoopbackSocket silent_server(SOCK_DGRAM, INADDR_LOOPBACK, 0);
  auto ring = uring::Proactor::Create();
  test::Check(ring.has_value());
  cares::ChannelOptions options{};
  static_cast<void>(options.WithTimeoutMs(300).WithTries(1));
  const auto address = cares::IpAddress::FromV4HostOrder(INADDR_LOOPBACK);
  test::Check(options.AddServer({.ip = address, .port = silent_server.port}).has_value());
  auto resolver = cares::Resolver<>::Create(*ring, options);
  test::Check(resolver.has_value());
  LookupStarter starter{*resolver};
  test::Check(ring->Arm(LookupStarter::kSubsystemId, uring::ops::PrepareNop()).has_value());
  const auto endpoints = nexora::detail::ResolveEndpoints(*ring, *resolver, "first.test", 80, nexora::detail::After(60),
                                                          nexora::CompletionRoute::Bind(starter));
  test::Check(!endpoints && endpoints.error() == nexora::Error::Timeout());
  test::Check(starter.started && starter.finished == 0);
  const auto deadline = nexora::detail::After(5000);
  while ((starter.finished == 0 || ring->InFlight() != 0) && nexora::detail::Remaining(deadline) != 0) {
    resolver->StepDriver();
    static_cast<void>(ring->WaitCompletions(1, std::chrono::milliseconds(5), starter));
  }
  test::Check(starter.finished == 1 && ring->InFlight() == 0);
}

// A blackholed first address may not spend the whole deadline.
void SilentEndpointLeavesBudgetForNext() noexcept {
  constexpr std::uint32_t second_address = INADDR_LOOPBACK + 1;
  const LoopbackSocket silent(SOCK_STREAM, INADDR_LOOPBACK, 0);
  const LoopbackSocket serving(SOCK_STREAM, second_address, silent.port);
  test::Check(::listen(silent.fd, 0) == 0 && ::listen(serving.fd, 4) == 0);
  // Fill the accept queue so that further SYNs to the first address are dropped.
  const ::sockaddr_in target{
      .sin_family = AF_INET, .sin_port = htons(silent.port), .sin_addr = {htonl(INADDR_LOOPBACK)}, .sin_zero = {}};
  std::array<int, 4> fillers{};
  for (auto& fd : fillers) {
    fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    test::Check(fd >= 0);
    static_cast<void>(::connect(fd, reinterpret_cast<const ::sockaddr*>(&target), sizeof(target)));
  }

  auto ring = uring::Proactor::Create();
  test::Check(ring.has_value());
  auto resolver = cares::Resolver<>::FromSystem(*ring);
  test::Check(resolver.has_value());
  for (const auto address : {std::uint32_t{INADDR_LOOPBACK}, second_address})
    test::Check(resolver->InsertStaticHost("pair.test", cares::IpAddress::FromV4HostOrder(address)).has_value());
  nexora::HttpClient client(*ring, *resolver, nexora::ClientConfig{.prefer_http2 = false, .enable_tls = false},
                            nexora::detail::PrivateRingRoute());
  auto uri = nexora::Uri::Parse("http://pair.test:" + std::to_string(silent.port) + "/");
  test::Check(uri.has_value());
  test::Check(client.Connect(*uri, 800).has_value());
  for (const int fd : fillers) static_cast<void>(::close(fd));
}

void BadTrailersStayLocal() noexcept {
  Deferred service;
  nexora::HttpServer server(nexora::HttpService::Bind<&Deferred::Call>(service));
  nexora::HttpClient client;
  test::Check(client.UseHttp2().has_value());
  test::Drive(client, server);
  bool sibling_ok = false;
  auto live = nexora::Request::Get("http://localhost/live");
  test::Check(live.has_value());
  test::Check(client
                  .Submit(*live, nexora::ResponseCallback([&](nexora::Result<nexora::Response> res) noexcept {
                    sibling_ok = res.has_value() && res->status.AsU16() == 200 && res->body.AsStringView() == "alive";
                  }))
                  .has_value());
  test::Drive(client, server);
  test::Check(service.count == 1 && client.ActiveCount() == 1);
  const auto reject = [&](nexora::Request req, nexora::Error expected) noexcept {
    const auto before = client.PendingOutput().size();
    const auto active = client.ActiveCount();
    auto submitted = client.Submit(std::move(req), nexora::ResponseCallback([](nexora::Result<nexora::Response>) noexcept {}));
    test::Check(!submitted && submitted.error() == expected);
    test::Check(client.PendingOutput().size() == before && client.ActiveCount() == active);
  };
  auto hop = nexora::Request::Get("http://localhost/hop");
  test::Check(hop.has_value() && hop->trailers.Set("connection", "close").has_value());
  reject(std::move(*hop), nexora::Error::FromProto(nexora::ProtoErrorCode::kHttp2ProtocolError));
  auto te = nexora::Request::Get("http://localhost/te");
  test::Check(te.has_value() && te->trailers.Set("te", "gzip").has_value());
  reject(std::move(*te), nexora::Error::FromProto(nexora::ProtoErrorCode::kHttp2ProtocolError));
  auto edged = nexora::Request::Get("http://localhost/edge");
  test::Check(edged.has_value() && edged->trailers.Set("x-meta", " padded").has_value());
  reject(std::move(*edged), nexora::Error::FromProto(nexora::ProtoErrorCode::kInvalidHeaderValue));
  auto pseudo = nexora::Request::Get("http://localhost/pseudo");
  test::Check(pseudo.has_value() && !pseudo->trailers.Set(":status", "200"));
  test::Check(service.pending[0]->Respond(nexora::Response::Ok("alive")).has_value());
  test::Drive(client, server);
  test::Check(sibling_ok && client.ActiveCount() == 0);
}

void CloseDelimitedHttp1CompletesOnEof() noexcept {
  // HTTP/1 无定界响应在对端关闭写入触发 EOF 时须通过 FinishEof 正常交付响应。
  auto pair = nexora::MemoryPipe::CreatePair();
  test::Check(pair.has_value());
  nexora::HttpClient client;
  auto req = nexora::Request::Get("http://localhost/legacy");
  test::Check(req.has_value());
  auto first = client.ExchangeOverPipe(*req, pair->client);
  test::Check(!first && first.error() == nexora::Error::Incomplete());
  std::array<std::uint8_t, 512> req_wire{};
  auto read_req = pair->server.ReadSome(req_wire, 0);
  test::Check(read_req.has_value() && *read_req > 0);
  test::Check(pair->server.WriteString("HTTP/1.0 200 OK\r\n\r\nclose-delimited").has_value());
  pair->server.CloseWrite();
  auto mid = client.ExchangeOverPipe(*req, pair->client);
  test::Check(!mid && mid.error() == nexora::Error::Incomplete());
  auto done = client.ExchangeOverPipe(*req, pair->client);
  test::Check(done.has_value() && done->status.AsU16() == 200 && done->body.AsStringView() == "close-delimited");
}

void TruncatedHttp1EofReturnsClosed() noexcept {
  // 含显式 Content-Length 的 HTTP/1 响应遭截断并遇 EOF 时须立刻报连接关闭而非进行中。
  auto pair = nexora::MemoryPipe::CreatePair();
  test::Check(pair.has_value());
  nexora::HttpClient client;
  auto req = nexora::Request::Get("http://localhost/truncated");
  test::Check(req.has_value());
  auto first = client.ExchangeOverPipe(*req, pair->client);
  test::Check(!first && first.error() == nexora::Error::Incomplete());
  std::array<std::uint8_t, 512> req_wire{};
  auto read_req = pair->server.ReadSome(req_wire, 0);
  test::Check(read_req.has_value() && *read_req > 0);
  test::Check(pair->server.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc").has_value());
  pair->server.CloseWrite();
  auto mid = client.ExchangeOverPipe(*req, pair->client);
  test::Check(!mid && mid.error() == nexora::Error::Incomplete());
  auto eof = client.ExchangeOverPipe(*req, pair->client);
  test::Check(!eof && eof.error() == nexora::Error::FromRuntime(nexora::RuntimeErrorCode::kConnectionClosed));
}

void ConfigDefaultTimeoutAppliesToExecute() noexcept {
  // 省略超时参数调用 Connect 与 Execute 时须采用 ClientConfig 默认超时而非硬编码值。
  auto listener = nexora::LoopbackListener::Bind();
  test::Check(listener.has_value());
  auto ring = uring::Proactor::Create();
  test::Check(ring.has_value());
  auto resolver = cares::Resolver<>::FromSystem(*ring);
  test::Check(resolver.has_value());
  nexora::ClientConfig cfg{
      .connect_timeout_ms = 500,
      .default_timeout_ms = 0,
      .prefer_http2 = false,
      .enable_tls = false,
  };
  nexora::HttpClient client(*ring, *resolver, std::move(cfg), nexora::detail::PrivateRingRoute());
  const std::string url = "http://127.0.0.1:" + std::to_string(listener->Port()) + "/zero-timeout";
  auto uri = nexora::Uri::Parse(url);
  auto req = nexora::Request::Get(url);
  test::Check(uri.has_value() && req.has_value());
  auto connected = client.Connect(*uri);
  test::Check(!connected && connected.error() == nexora::Error::Timeout());
  auto executed = client.Execute(*req);
  test::Check(!executed && executed.error() == nexora::Error::Timeout());
}

void SmallH2WindowCompletesMultiKb() noexcept {
  // 客户端配置极小 HTTP/2 初始流窗口时须按比例补窗，多 KB 响应不得流控停滞。
  Deferred service;
  nexora::HttpServer server(nexora::HttpService::Bind<&Deferred::Call>(service));
  nexora::ClientConfig cfg{
      .max_body_size = 8192,
      .http2 = nexora::Http2Settings{.initial_window_size = 64},
  };
  nexora::HttpClient client(std::move(cfg));
  test::Check(client.UseHttp2().has_value());
  test::Drive(client, server);

  const std::string expected(4096, 'W');
  bool completed = false;
  auto req = nexora::Request::Get("http://localhost/small-win");
  test::Check(req.has_value());
  test::Check(client
                  .Submit(*req, nexora::ResponseCallback([&](nexora::Result<nexora::Response> res) noexcept {
                    completed = res.has_value() && res->status.AsU16() == 200 && res->body.AsStringView() == expected;
                  }))
                  .has_value());
  test::Drive(client, server);
  test::Check(service.count == 1);
  test::Check(service.pending[0]->Respond(nexora::Response::Ok(expected)).has_value());
  test::Drive(client, server, 128);
  test::Check(completed && client.ActiveCount() == 0);
}

// 显式虚拟时钟驱动 HttpClient::Tick(now) 须按精确截止时间触发超时。
void TickUsesExplicitClock() noexcept {
  nexora::HttpClient client;
  auto req = nexora::Request::Get("http://localhost/tick-clock");
  test::Check(req.has_value());
  const auto t0 = std::chrono::steady_clock::time_point{std::chrono::seconds{1000}};
  const auto deadline = t0 + std::chrono::milliseconds{250};
  std::optional<nexora::Error> observed{};
  auto id = client.Submit(*req, nexora::ResponseCallback([&](nexora::Result<nexora::Response> res) noexcept {
    if (!res) observed = res.error();
  }),
                          deadline);
  test::Check(id.has_value() && client.ActiveCount() == 1);
  client.Tick(deadline - std::chrono::milliseconds{1});
  test::Check(!observed.has_value() && client.ActiveCount() == 1);
  client.Tick(deadline);
  test::Check(observed.has_value() && *observed == nexora::Error::Timeout() && client.ActiveCount() == 0);
}

}  // namespace

int main() {
  Deferred service;
  nexora::HttpServer server(nexora::HttpService::Bind<&Deferred::Call>(service));
  nexora::HttpClient client;
  auto request = nexora::Request::Get("http://localhost/slow");
  test::Check(request.has_value());
  std::vector<unsigned> order;
  for (unsigned id = 0; id < 3; ++id) {
    test::Check(
        client
            .Submit(*request, nexora::ResponseCallback([&order, id](nexora::Result<nexora::Response> response) noexcept {
              test::Check(response.has_value());
              order.push_back(id);
            }))
            .has_value());
  }
  test::Drive(client, server, 7);
  test::Check(service.count == 3 && order.empty());
  test::Check(service.pending[2]->Respond(nexora::Response::Ok("third")).has_value());
  test::Check(service.pending[1]->Respond(nexora::Response::Ok("second")).has_value());
  test::Drive(client, server);
  test::Check(order.empty());
  test::Check(service.pending[0]->Respond(nexora::Response::Ok("first")).has_value());
  test::Drive(client, server);
  test::Check(order == std::vector<unsigned>({0, 1, 2}) && client.ActiveCount() == 0);

  {
    Deferred h2_service;
    nexora::HttpServer h2_server(nexora::HttpService::Bind<&Deferred::Call>(h2_service));
    nexora::HttpClient h2_client;
    test::Check(h2_client.UseHttp2().has_value());
    test::Drive(h2_client, h2_server);

    bool sibling_ok = false;
    auto live_req = nexora::Request::Get("http://localhost/live");
    test::Check(live_req.has_value());
    test::Check(h2_client
                    .Submit(*live_req, nexora::ResponseCallback([&](nexora::Result<nexora::Response> res) noexcept {
                      sibling_ok = res.has_value() && res->status.AsU16() == 200 && res->body.AsStringView() == "alive";
                    }))
                    .has_value());
    test::Drive(h2_client, h2_server);
    test::Check(h2_service.count == 1);

    // 1. Hop-by-hop header rejected locally before OpenStream().
    auto hop_req = nexora::Request::Get("http://localhost/hop");
    test::Check(hop_req.has_value() && hop_req->headers.Set("connection", "keep-alive").has_value());
    auto hop_sub = h2_client.Submit(*hop_req, nexora::ResponseCallback([](nexora::Result<nexora::Response>) noexcept {}));
    test::Check(!hop_sub && h2_client.PendingOutput().empty());

    // 2. Invalid HTTP/2 `te: gzip` header (only `te: trailers` is legal in HTTP/2) rejected locally before OpenStream().
    auto bad_te = nexora::Request::Get("http://localhost/te");
    test::Check(bad_te.has_value() && bad_te->headers.Set("te", "gzip").has_value());
    auto te_sub = h2_client.Submit(*bad_te, nexora::ResponseCallback([](nexora::Result<nexora::Response>) noexcept {}));
    test::Check(!te_sub && h2_client.PendingOutput().empty());

    // 3. Saturated client output buffer rejected locally with BufferOverflow without emitting RST_STREAM on idle stream.
    nexora::detail::HttpClientConnection raw_conn;
    test::Check(raw_conn.UseHttp2().has_value());
    test::Check(raw_conn.ConsumeOutput(raw_conn.PendingOutput().size()).has_value());
    // Fill output buffer via PING responses until < 64 bytes remain.
    auto peer = std::make_unique<nexora::Http2Connection>(nexora::Http2Role::kServer);
    std::array<std::uint8_t, 17> ping_frame{};
    constexpr std::array<std::uint8_t, 8> ping_payload{1, 2, 3, 4, 5, 6, 7, 8};
    const auto encoded_ping = nexora::EncodeFrame(nexora::Http2FrameType::kPing, 0, 0, ping_payload, ping_frame);
    test::Check(encoded_ping.has_value());
    test::Check(raw_conn.Feed(peer->PendingOutput()).has_value());
    test::Check(raw_conn.ConsumeOutput(raw_conn.PendingOutput().size()).has_value());
    for (int i = 0; i < 3860; ++i) {
      if (!raw_conn.Feed(ping_frame)) break;
    }
    const std::size_t before_overflow = raw_conn.PendingOutput().size();
    const auto far_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    auto full_sub = raw_conn.Submit(nexora::RequestId{99}, *live_req,
                                    nexora::ResponseCallback([](nexora::Result<nexora::Response>) noexcept {}), far_deadline);
    test::Check(!full_sub && raw_conn.PendingOutput().size() == before_overflow);

    // Live sibling stream still completes cleanly on h2_server!
    test::Check(h2_service.pending[0]->Respond(nexora::Response::Ok("alive")).has_value());
    test::Drive(h2_client, h2_server);
    test::Check(sibling_ok && h2_client.ActiveCount() == 0);
  }

  // Leftover bytes after a finished HTTP/1 response make the connection non-reusable.
  {
    nexora::detail::HttpClientConnection h1_conn;
    bool got_ok = false;
    auto req = nexora::Request::Get("http://localhost/item");
    test::Check(req.has_value());
    const auto far_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    test::Check(h1_conn
                    .Submit(nexora::RequestId{1}, *req,
                            nexora::ResponseCallback([&](nexora::Result<nexora::Response> res) noexcept {
                              got_ok = res.has_value() && res->body.AsStringView() == "ok";
                            }),
                            far_deadline)
                    .has_value());
    test::Check(h1_conn.ConsumeOutput(h1_conn.PendingOutput().size()).has_value());
    constexpr std::string_view wire = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokUNSOLICITED";
    test::Check(h1_conn.Feed(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(wire.data()), wire.size()))
                    .has_value());
    auto cbs = h1_conn.TakeCallbacks();
    while (cbs) {
      auto cur = std::move(cbs);
      cbs = std::move(cur->next);
      cur->callback(std::move(cur->response));
    }
    test::Check(got_ok && !h1_conn.Reusable());
  }

  // An over-limit HTTP/2 body resets only that stream.
  {
    Deferred dual_service;
    nexora::HttpServer dual_server(nexora::HttpService::Bind<&Deferred::Call>(dual_service));
    nexora::HttpClient limited_client(nexora::ClientConfig{.max_body_size = 32});
    test::Check(limited_client.UseHttp2().has_value());

    std::optional<nexora::Error> err1{};
    bool ok2 = false;
    auto r1 = nexora::Request::Get("http://localhost/oversized");
    auto r2 = nexora::Request::Get("http://localhost/small");
    test::Check(r1.has_value() && r2.has_value());
    test::Check(limited_client
                    .Submit(*r1, nexora::ResponseCallback([&](nexora::Result<nexora::Response> res) noexcept {
                      if (!res) err1 = res.error();
                    }))
                    .has_value());
    test::Check(limited_client
                    .Submit(*r2, nexora::ResponseCallback([&](nexora::Result<nexora::Response> res) noexcept {
                      ok2 = res.has_value() && res->body.AsStringView() == "tiny";
                    }))
                    .has_value());
    test::Drive(limited_client, dual_server);
    test::Check(dual_service.count == 2);
    test::Check(dual_service.pending[0]->Respond(nexora::Response::Ok(std::string(128, 'X'))).has_value());
    test::Check(dual_service.pending[1]->Respond(nexora::Response::Ok("tiny")).has_value());
    test::Drive(limited_client, dual_server);
    test::Check(err1.has_value() && *err1 == nexora::Error::BufferOverflow() && ok2);
  }

  Http2FlowControlBytes();
  QuarantineThenConnect();
  TimedOutLookupLeavesRingIdle();
  TimedOutLookupSparesLaterLookup();
  SilentEndpointLeavesBudgetForNext();
  BadTrailersStayLocal();
  CloseDelimitedHttp1CompletesOnEof();
  TruncatedHttp1EofReturnsClosed();
  ConfigDefaultTimeoutAppliesToExecute();
  SmallH2WindowCompletesMultiKb();
  TickUsesExplicitClock();
}
