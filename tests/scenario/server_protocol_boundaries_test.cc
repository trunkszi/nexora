#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <nexora/client/ws_client.hpp>

#include "../integration/support.hpp"

namespace {

struct Service {
  unsigned calls{0};
  std::string target;
  std::string path;
  std::string uri_host;
  nexora::Result<void> Call(nexora::RequestContext& context, nexora::Request request, nexora::Responder responder) noexcept {
    ++calls;
    const auto owned = std::move(request);
    target = context.target;
    path = owned.uri.Path();
    uri_host = owned.uri.Host();
    return responder.Respond(nexora::Response::Ok("ok"));
  }
};

void AppendHpackLiteral(std::vector<std::uint8_t>& block, std::string_view name, std::string_view value) {
  block.push_back(0x00);
  test::Check(name.size() < 127 && value.size() < 127);
  block.push_back(static_cast<std::uint8_t>(name.size()));
  block.insert(block.end(), reinterpret_cast<const std::uint8_t*>(name.data()),
               reinterpret_cast<const std::uint8_t*>(name.data()) + name.size());
  block.push_back(static_cast<std::uint8_t>(value.size()));
  block.insert(block.end(), reinterpret_cast<const std::uint8_t*>(value.data()),
               reinterpret_cast<const std::uint8_t*>(value.data()) + value.size());
}

std::vector<std::uint8_t> BuildRawHeadersFrame(std::uint32_t stream_id,
                                               std::span<const std::pair<std::string_view, std::string_view>> fields,
                                               bool end_stream = true) {
  std::vector<std::uint8_t> hpack{};
  for (const auto& [k, v] : fields) AppendHpackLiteral(hpack, k, v);
  std::vector<std::uint8_t> out(nexora::kHttp2FrameHeaderSize + hpack.size());
  const auto flags = static_cast<std::uint8_t>(std::to_underlying(nexora::Http2FrameFlags::kEndHeaders) |
                                               (end_stream ? std::to_underlying(nexora::Http2FrameFlags::kEndStream) : 0U));
  const auto n = nexora::EncodeFrame(nexora::Http2FrameType::kHeaders, flags, stream_id, hpack, out);
  test::Check(n.has_value() && *n == out.size());
  return out;
}

std::vector<std::uint8_t> ClientPrefaceAndSettings() {
  std::vector<std::uint8_t> wire(nexora::kHttp2ClientPreface.begin(), nexora::kHttp2ClientPreface.end());
  std::array<std::uint8_t, 16> settings{};
  const auto n = nexora::EncodeFrame(nexora::Http2FrameType::kSettings, 0, 0, {}, settings);
  test::Check(n.has_value());
  wire.insert(wire.end(), settings.begin(), settings.begin() + static_cast<std::ptrdiff_t>(*n));
  return wire;
}

bool OutputHasRstStream(std::span<const std::uint8_t> bytes, std::uint32_t expected_stream, nexora::Http2ErrorCode code) {
  while (bytes.size() >= nexora::kHttp2FrameHeaderSize) {
    auto frame = nexora::DecodeFrame(bytes);
    if (!frame) return false;
    if (frame->header.type == nexora::Http2FrameType::kRstStream && frame->header.stream_id == expected_stream &&
        frame->payload.size() == 4 && nexora::Http2ErrorCodeFromU32(nexora::ReadU32(frame->payload)) == code) {
      return true;
    }
    bytes = bytes.subspan(nexora::kHttp2FrameHeaderSize + frame->header.length);
  }
  return false;
}

void RawRequestRejectedPerStream(std::span<const std::pair<std::string_view, std::string_view>> bad_fields) {
  Service service;
  nexora::HttpServer server(nexora::HttpService::Bind<&Service::Call>(service));
  auto wire = ClientPrefaceAndSettings();
  const auto bad_headers = BuildRawHeadersFrame(1, bad_fields, true);
  wire.insert(wire.end(), bad_headers.begin(), bad_headers.end());

  // Malformed pseudo-header/authority on stream 1 is isolated via RST_STREAM(kProtocolError) without calling service
  // AND without killing sibling stream 3 on the same connection!
  const auto fed = server.Feed(wire);
  test::Check(fed.has_value() && service.calls == 0);
  test::Check(OutputHasRstStream(server.PendingOutput(), 1, nexora::Http2ErrorCode::kProtocolError));
  test::Check(server.ConsumeOutput(server.PendingOutput().size()).has_value());

  const std::array<std::pair<std::string_view, std::string_view>, 4> valid_fields{{
      {":method", "GET"},
      {":scheme", "https"},
      {":authority", "localhost"},
      {":path", "/healthy"},
  }};
  const auto good_headers = BuildRawHeadersFrame(3, valid_fields, true);
  test::Check(server.Feed(good_headers).has_value());
  test::Check(service.calls == 1 && service.path == "/healthy");
}

void AuthorityRejected(std::string_view authority) {
  const std::array<std::pair<std::string_view, std::string_view>, 4> fields{{
      {":method", "GET"},
      {":scheme", "https"},
      {":authority", authority},
      {":path", "/admin"},
  }};
  RawRequestRejectedPerStream(fields);
}

void PseudoRejected(std::string_view scheme, std::string_view authority, std::string_view path) {
  const std::array<std::pair<std::string_view, std::string_view>, 4> fields{{
      {":method", "GET"},
      {":scheme", scheme},
      {":authority", authority},
      {":path", path},
  }};
  RawRequestRejectedPerStream(fields);
}

void HostHeaderFallbackAndMismatch() {
  // RFC 9113 §8.3.1: HTTP/2 request with valid `host` and absent `:authority` succeeds!
  {
    Service service;
    nexora::HttpServer server(nexora::HttpService::Bind<&Service::Call>(service));
    auto wire = ClientPrefaceAndSettings();
    const std::array<std::pair<std::string_view, std::string_view>, 4> host_only{{
        {":method", "GET"},
        {":scheme", "https"},
        {":path", "/via-host"},
        {"host", "example.internal:8443"},
    }};
    const auto frame = BuildRawHeadersFrame(1, host_only, true);
    wire.insert(wire.end(), frame.begin(), frame.end());
    test::Check(server.Feed(wire).has_value());
    test::Check(service.calls == 1 && service.uri_host == "example.internal" && service.path == "/via-host");
  }

  // Mismatched `:authority` vs `host` is rejected per-stream with RST_STREAM(kProtocolError).
  {
    const std::array<std::pair<std::string_view, std::string_view>, 5> mismatched{{
        {":method", "GET"},
        {":scheme", "https"},
        {":authority", "a.example"},
        {":path", "/conflict"},
        {"host", "b.example"},
    }};
    RawRequestRejectedPerStream(mismatched);
  }
}

void MaxInflightAndBadHandlerHeaderIsolation() {
  // 1. max_inflight = 1 resets excess concurrent stream 3 with REFUSED_STREAM while stream 1 completes 200 OK.
  {
    struct HoldService {
      std::optional<nexora::Responder> held{};
      unsigned calls{0};
      nexora::Result<void> Call(nexora::RequestContext&, nexora::Request req, nexora::Responder responder) noexcept {
        ++calls;
        const auto owned = std::move(req);
        static_cast<void>(owned);
        held.emplace(std::move(responder));
        return {};
      }
    } hold;
    nexora::HttpServer server(nexora::HttpService::Bind<&HoldService::Call>(hold), nexora::ServerConfig{.max_inflight = 1});
    auto wire = ClientPrefaceAndSettings();
    const std::array<std::pair<std::string_view, std::string_view>, 4> f1{{
        {":method", "POST"},
        {":scheme", "https"},
        {":authority", "localhost"},
        {":path", "/hold"},
    }};
    // Open stream 1 without end_stream so it occupies the single inflight slot.
    const auto s1 = BuildRawHeadersFrame(1, f1, false);
    const auto s3 = BuildRawHeadersFrame(3, f1, true);
    wire.insert(wire.end(), s1.begin(), s1.end());
    wire.insert(wire.end(), s3.begin(), s3.end());
    test::Check(server.Feed(wire).has_value());
    test::Check(OutputHasRstStream(server.PendingOutput(), 3, nexora::Http2ErrorCode::kRefusedStream));
    test::Check(server.ConsumeOutput(server.PendingOutput().size()).has_value());

    // Finish stream 1 with empty DATA(END_STREAM) -> dispatches and responds cleanly!
    std::array<std::uint8_t, 9> end_data{};
    test::Check(nexora::EncodeFrame(nexora::Http2FrameType::kData, std::to_underlying(nexora::Http2FrameFlags::kEndStream), 1,
                                    {}, end_data)
                    .has_value());
    test::Check(server.Feed(end_data).has_value() && hold.calls == 1);
    test::Check(hold.held->Respond(nexora::Response::Ok("done")).has_value());
    test::Check(server.Pump().has_value() && !server.PendingOutput().empty());
  }

  // 2. Handler setting hop-by-hop response header (`connection: close`) on HTTP/2 resets only that stream (kInternalError).
  {
    struct BadHeaderService {
      unsigned calls{0};
      nexora::Result<void> Call(nexora::RequestContext&, nexora::Request req, nexora::Responder responder) noexcept {
        ++calls;
        const auto owned = std::move(req);
        auto resp = nexora::Response::Ok("ok");
        if (owned.uri.Path() == "/bad-resp") {
          test::Check(resp.headers.Set("connection", "close").has_value());
        }
        return responder.Respond(std::move(resp));
      }
    } svc;
    nexora::HttpServer server(nexora::HttpService::Bind<&BadHeaderService::Call>(svc));
    nexora::HttpClient client;
    test::Check(client.UseHttp2().has_value());
    bool failed1 = false;
    bool ok2 = false;
    auto r1 = nexora::Request::Get("http://localhost/bad-resp");
    auto r2 = nexora::Request::Get("http://localhost/good-resp");
    test::Check(r1.has_value() && r2.has_value());
    test::Check(client
                    .Submit(*r1, nexora::ResponseCallback(
                                     [&](nexora::Result<nexora::Response> res) noexcept { failed1 = !res.has_value(); }))
                    .has_value());
    test::Check(client
                    .Submit(*r2, nexora::ResponseCallback([&](nexora::Result<nexora::Response> res) noexcept {
                      ok2 = res.has_value() && res->status.AsU16() == 200;
                    }))
                    .has_value());
    test::Drive(client, server);
    test::Check(failed1 && ok2);
  }
}

void OptionsAsteriskPreserved() {
  Service service;
  nexora::HttpServer server(nexora::HttpService::Bind<&Service::Call>(service));
  auto client = std::make_unique<nexora::Http2Connection>(nexora::Http2Role::kClient);
  test::Check(client->InitiateHandshake().has_value());
  const auto stream = client->OpenStream();
  test::Check(stream.has_value());
  test::Check(client->SubmitRequestHeaders(*stream, nexora::Method::kOptions, "https", "localhost", "*", {}, true).has_value());
  test::Check(server.Feed(client->PendingOutput()).has_value());
  test::Check(service.calls == 1 && service.target == "*" && service.path == "/");
}
void InvalidUpgradeLeavesNoSession() {
  struct DummyWs {
    bool allow{true};
    unsigned calls{0};
    [[nodiscard]] bool HasWebSocketRoute(std::string_view) const noexcept { return allow; }
    [[nodiscard]] nexora::Result<void> DispatchWebSocket(std::string_view, nexora::WebSocketServerSession&,
                                                         nexora::WebSocketMessage message) noexcept {
      const auto owned = std::move(message);
      static_cast<void>(owned);
      ++calls;
      return {};
    }
  } ws;
  nexora::HttpServer server;
  server.BindWebSocket(ws);
  constexpr std::string_view request =
      "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
      "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: invalid\r\n\r\n";
  const auto result = server.Feed(std::span(reinterpret_cast<const std::uint8_t*>(request.data()), request.size()));
  test::Check(!result && server.WebSocket() == nullptr);
}

struct OneShot {
  std::optional<nexora::Responder> held;
  std::uint16_t status{200};
  nexora::Result<void> Call(nexora::RequestContext& ctx, nexora::Request, nexora::Responder r) noexcept {
    if (ctx.target == "/held") {
      held.emplace(std::move(r));
      return {};
    }
    if (ctx.target == "/fail") return std::unexpected(nexora::Error::InvalidArgument());
    auto resp = nexora::Response::WithStatus(status);
    if (ctx.version != nexora::Version::kHttp2)
      test::Check(resp.headers.Set("connection", ctx.target == "/stop" ? "close" : "keep-alive").has_value());
    return r.Respond(std::move(resp));
  }
};
void ResponseTrailersFollowFraming() {
  struct Handler {
    bool chunked;
    std::uint16_t status;
    nexora::Result<void> Call(nexora::RequestContext&, nexora::Request, nexora::Responder responder) noexcept {
      auto response = nexora::Response::WithStatus(status);
      if (status == 200) response.body = nexora::Bytes::CopyFromString("ok");
      if (chunked) test::Check(response.headers.Set("transfer-encoding", "chunked").has_value());
      test::Check(response.trailers.Add("x-end", "done").has_value());
      return responder.Respond(std::move(response));
    }
  };
  auto check = [](std::string_view request, Handler handler, std::string_view status, std::string_view body) {
    nexora::HttpServer server(nexora::HttpService::Bind<&Handler::Call>(handler));
    auto fed = server.Feed(std::span(reinterpret_cast<const std::uint8_t*>(request.data()), request.size()));
    auto bytes = server.PendingOutput();
    if (!fed || bytes.empty()) return false;
    std::string_view wire(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    auto end = wire.find("\r\n\r\n");
    return wire.starts_with(status) && end != wire.npos && !wire.substr(0, end).contains("x-end") &&
           wire.substr(end + 4) == body;
  };
  constexpr std::string_view get = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
  const bool fixed = check(get, {false, 200}, "HTTP/1.1 200 ", "ok");
  const bool head = check("HEAD / HTTP/1.1\r\nHost: x\r\n\r\n", {true, 200}, "HTTP/1.1 200 ", "");
  test::Check(head);
  test::Check(fixed);
  test::Check(check(get, {true, 200}, "HTTP/1.1 200 ", "2\r\nok\r\n0\r\nx-end: done\r\n\r\n"));
  test::Check(check(get, {false, 204}, "HTTP/1.1 204 ", ""));
  test::Check(check(get, {false, 304}, "HTTP/1.1 304 ", ""));
}

void ReplyLifetime() {
  OneShot service;
  auto handler = nexora::HttpService::Bind<&OneShot::Call>(service);
  auto span = [](std::string_view wire) { return std::span(reinterpret_cast<const std::uint8_t*>(wire.data()), wire.size()); };
  {
    nexora::HttpServer server(handler);
    test::Check(server.Feed(span("GET /stop HTTP/1.1\r\nHost: x\r\n\r\nGET /held HTTP/1.1\r\nHost: x\r\n\r\n")).has_value());
    test::Check(service.held && service.held->IsClosed());
    test::Check(server.ConsumeOutput(server.PendingOutput().size()).has_value() && server.PendingOutput().empty());
  }
  {
    nexora::HttpServer server(handler);
    test::Check(server.Feed(span("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")).has_value());
    auto wire = server.PendingOutput();
    test::Check(std::string_view(reinterpret_cast<const char*>(wire.data()), wire.size()).contains("connection: close"));
  }
  {
    nexora::HttpServer server(handler);
    auto pipe = nexora::MemoryPipe::CreatePair();
    test::Check(pipe && pipe->client.WriteAll(span("GET /fail HTTP/1.1\r\nHost: x\r\n\r\n")));
    test::Check(!server.ServeOnce(pipe->server));
    std::array<std::uint8_t, 256> wire{};
    auto n = pipe->client.ReadSome(wire);
    test::Check(n && std::string_view(reinterpret_cast<const char*>(wire.data()), *n).starts_with("HTTP/1.1 500"));
  }
  constexpr std::array<std::pair<std::string_view, std::string_view>, 4> fields{
      {{":method", "POST"}, {":scheme", "http"}, {":authority", "localhost"}, {":path", "/"}}};
  for (auto status : {101, 103, 200}) {
    service.status = static_cast<std::uint16_t>(status);
    nexora::HttpServer server(handler, {.max_body_size = 1});
    auto wire = ClientPrefaceAndSettings();
    auto frame = BuildRawHeadersFrame(1, fields, status != 200);
    wire.insert(wire.end(), frame.begin(), frame.end());
    if (status == 200) {
      std::array<std::uint8_t, 11> data{};
      constexpr std::array<std::uint8_t, 2> body{1, 2};
      test::Check(nexora::EncodeFrame(nexora::Http2FrameType::kData, 1, 1, body, data).has_value());
      wire.insert(wire.end(), data.begin(), data.end());
    }
    test::Check(server.Feed(wire).has_value());
    test::Check(OutputHasRstStream(server.PendingOutput(), 1,
                                   status == 200 ? nexora::Http2ErrorCode::kCancel : nexora::Http2ErrorCode::kInternalError));
  }
  {
    service.status = 103;
    nexora::HttpServer server(handler);
    test::Check(server.Feed(span("GET / HTTP/1.1\r\nHost: x\r\n\r\n")).has_value());
    auto wire = server.PendingOutput();
    test::Check(std::string_view(reinterpret_cast<const char*>(wire.data()), wire.size()).starts_with("HTTP/1.1 500"));
  }
  nexora::HttpServer tls;
  tls.SetDefaultScheme(nexora::Scheme::kHttps);
  test::Check(tls.SetNegotiatedAlpn(nexora::AlpnProtocol::kNone).has_value());
  test::Check(!tls.Feed(ClientPrefaceAndSettings()));
  auto listener = nexora::LoopbackListener::Bind();
  test::Check(listener.has_value());
  const int flags = ::fcntl(listener->RawFd(), F_GETFL);
  test::Check(flags >= 0 && (flags & O_NONBLOCK) != 0);
}

void AlpnPolicy() {
  nexora::HttpServer disabled({}, nexora::ServerConfig{.allow_http2 = false});
  auto selected = disabled.SetNegotiatedAlpn(nexora::AlpnProtocol::kHttp2);
  test::Check(!selected && selected.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kHttp2ProtocolError));
  Service service;
  nexora::HttpServer http1(nexora::HttpService::Bind<&Service::Call>(service));
  test::Check(http1.SetNegotiatedAlpn(nexora::AlpnProtocol::kHttp11).has_value());
  auto client = std::make_unique<nexora::Http2Connection>(nexora::Http2Role::kClient);
  test::Check(client->InitiateHandshake().has_value());
  test::Check(!http1.Feed(client->PendingOutput()) && service.calls == 0);
}

struct ClosingService {
  std::unique_ptr<nexora::HttpServer>& server;
  bool destroy{false};
  unsigned calls{0};
  bool close_on_route{false};

  void Stop() noexcept {
    ++calls;
    if (destroy)
      server.reset();
    else
      server->Close();
  }

  nexora::Result<void> Call(nexora::RequestContext&, nexora::Request req, nexora::Responder) noexcept {
    const auto owned = std::move(req);
    static_cast<void>(owned);
    Stop();
    return {};
  }

  bool HasWebSocketRoute(std::string_view) noexcept {
    if (close_on_route) Stop();
    return true;
  }

  nexora::Result<void> DispatchWebSocket(std::string_view, nexora::WebSocketServerSession&,
                                         nexora::WebSocketMessage msg) noexcept {
    const auto owned = std::move(msg);
    static_cast<void>(owned);
    Stop();
    return {};
  }
};

void HandlerStopsHttpDrive(bool http2, bool destroy) {
  // HTTP 回调关闭或析构会终止输入推进及 ServeOnce 外层驱动。
  std::unique_ptr<nexora::HttpServer> server;
  ClosingService service{server, destroy};
  server = std::make_unique<nexora::HttpServer>(nexora::HttpService::Bind<&ClosingService::Call>(service));
  auto pipe = nexora::MemoryPipe::CreatePair();
  test::Check(pipe.has_value());
  if (http2) {
    auto wire = ClientPrefaceAndSettings();
    constexpr std::array<std::pair<std::string_view, std::string_view>, 4> fields{{
        {":method", "GET"},
        {":scheme", "http"},
        {":authority", "localhost"},
        {":path", "/stop"},
    }};
    for (const auto id : {1U, 3U}) {
      const auto frame = BuildRawHeadersFrame(id, fields);
      wire.insert(wire.end(), frame.begin(), frame.end());
    }
    test::Check(pipe->client.WriteAll(wire).has_value());
  } else {
    constexpr std::string_view wire =
        "GET /stop HTTP/1.1\r\nHost: localhost\r\n\r\n"
        "GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n";
    test::Check(pipe->client.WriteAll(std::span(reinterpret_cast<const std::uint8_t*>(wire.data()), wire.size())).has_value());
  }
  const auto served = server->ServeOnce(pipe->server);
  const auto closed = nexora::Error::FromRuntime(nexora::RuntimeErrorCode::kConnectionClosed);
  test::Check(!served && served.error() == closed && service.calls == 1);
  if (!destroy) test::Check(server->PendingOutput().empty());
}

void CallbackStopsWebSocket(bool route, bool destroy) {
  // WS 回调关闭或析构后，升级不能复活连接，积压帧也不能继续派发。
  std::unique_ptr<nexora::HttpServer> server = std::make_unique<nexora::HttpServer>();
  ClosingService service{server, destroy, 0, route};
  server->BindWebSocket(service);
  nexora::WebSocketClient client;
  auto uri = nexora::Uri::Parse("ws://localhost/stop");
  test::Check(uri.has_value() && client.Start(*uri).has_value());
  if (!route) {
    test::Check(test::Transfer(client, *server) && test::Transfer(*server, client));
    test::Check(client.SendText("first").has_value() && client.SendText("second").has_value());
  }
  const auto fed = server->Feed(client.PendingOutput());
  const auto closed = nexora::Error::FromRuntime(nexora::RuntimeErrorCode::kConnectionClosed);
  test::Check(!fed && fed.error() == closed && service.calls == 1);
  if (!destroy) {
    test::Check(server->PendingOutput().empty());
    if (route) test::Check(server->WebSocket() == nullptr);
  }
}

void UnboundUpgradeReturnsNotFound() {
  // 未绑定 WebSocket 处理器的服务端收到升级请求时，必须回复 404 并拒绝切换协议。
  nexora::HttpServer server;
  nexora::WebSocketClient client;
  auto uri = nexora::Uri::Parse("ws://localhost/unbound");
  test::Check(uri.has_value() && client.Start(*uri).has_value());
  test::Check(server.Feed(client.PendingOutput()).has_value());
  test::Check(server.WebSocket() == nullptr);
  nexora::Http1ClientCodec<> codec;
  auto resp = codec.DecodeResponse(server.PendingOutput(), nexora::Method::kGet);
  test::Check(resp.has_value() && resp->has_value());
  test::Check((**resp).message.status.AsU16() == 404);
  test::Check((**resp).keep_alive == nexora::Http1KeepAlive::kClose);
}

void PreferredAlpnFollowsAllowHttp2() {
  // ServerConfig 派生 ALPN 列表必须与 allow_http2 开关保持一致，禁用 HTTP/2 时回落 HTTP/1.1。
  constexpr nexora::ServerConfig with_h2{.allow_http2 = true};
  constexpr nexora::ServerConfig h1_only{.allow_http2 = false};
  const auto both = with_h2.PreferredAlpn();
  const auto single = h1_only.PreferredAlpn();
  test::Check(both.size() == 2 && both[0] == nexora::AlpnProtocol::kHttp2 && both[1] == nexora::AlpnProtocol::kHttp11);
  test::Check(single.size() == 1 && single[0] == nexora::AlpnProtocol::kHttp11);

  auto srv_tls = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto cli_tls = nexora::TlsClientConfig::CreateInsecureForTest();
  test::Check(srv_tls.has_value() && cli_tls.has_value());
  test::Check(srv_tls->SetAlpn(single).has_value());
  auto cli = nexora::TlsSession::CreateClient(*cli_tls, "localhost");
  auto srv = nexora::TlsSession::CreateServer(*srv_tls);
  test::Check(cli.has_value() && srv.has_value());
  std::array<std::uint8_t, 16384> buf{};
  for (int i = 0; i < 16 && (!cli->IsHandshakeComplete() || !srv->IsHandshakeComplete()); ++i) {
    if (auto n = cli->TakeCiphertext(buf); n && *n > 0) test::Check(srv->FeedCiphertext(std::span(buf).first(*n)).has_value());
    if (auto n = srv->TakeCiphertext(buf); n && *n > 0) test::Check(cli->FeedCiphertext(std::span(buf).first(*n)).has_value());
  }
  test::Check(cli->IsHandshakeComplete() && srv->IsHandshakeComplete());
  test::Check(srv->NegotiatedAlpn() == nexora::AlpnProtocol::kHttp11);
  nexora::HttpServer server({}, h1_only);
  test::Check(server.SetNegotiatedAlpn(srv->NegotiatedAlpn()).has_value());
}

void RstFailureDrainsServerConn() {
  // HTTP/2 服务端无法写出 RST_STREAM 时须置停读与刷完即关标志而不得静默吞错。
  Service service;
  nexora::HttpServer server(nexora::HttpService::Bind<&Service::Call>(service));
  auto wire = ClientPrefaceAndSettings();
  test::Check(server.Feed(wire).has_value());
  test::Check(server.ConsumeOutput(server.PendingOutput().size()).has_value());

  std::array<std::uint8_t, 17> ping_frame{};
  constexpr std::array<std::uint8_t, 8> ping_payload{1, 2, 3, 4, 5, 6, 7, 8};
  test::Check(nexora::EncodeFrame(nexora::Http2FrameType::kPing, 0, 0, ping_payload, ping_frame).has_value());
  for (int i = 0; i < 3855; ++i) {
    test::Check(server.Feed(ping_frame).has_value());
  }
  test::Check(server.PendingOutput().size() == 65535);

  constexpr std::array<std::pair<std::string_view, std::string_view>, 4> bad_fields{{
      {":method", "GET"},
      {":scheme", "ftp"},
      {":authority", "localhost"},
      {":path", "/bad"},
  }};
  const auto bad_headers = BuildRawHeadersFrame(1, bad_fields, true);
  test::Check(server.Feed(bad_headers).has_value());

  auto pair = nexora::MemoryPipe::CreatePair(131072);
  test::Check(pair.has_value());
  auto served = server.ServeOnce(pair->server, 100);
  test::Check(!served && served.error() == nexora::Error::FromRuntime(nexora::RuntimeErrorCode::kConnectionClosed));
}

void TlsServerReportsHttpsScheme() {
  // TLS 回环服务须将 HTTP/1 请求解析为 https 方案并在 Close 后复位默认方案。
  {
    nexora::HttpServer plain;
    test::Check(plain.DefaultScheme() == nexora::Scheme::kHttp);
    plain.SetDefaultScheme(nexora::Scheme::kHttps);
    test::Check(plain.DefaultScheme() == nexora::Scheme::kHttps);
    plain.Close();
    test::Check(plain.DefaultScheme() == nexora::Scheme::kHttp);
  }

  auto listener = nexora::LoopbackListener::Bind();
  auto srv_tls = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto cli_tls = nexora::TlsClientConfig::CreateInsecureForTest();
  test::Check(listener.has_value() && srv_tls.has_value() && cli_tls.has_value());
  constexpr nexora::ServerConfig srv_cfg{.allow_http2 = false};
  test::Check(srv_tls->SetAlpn(srv_cfg.PreferredAlpn()).has_value());

  const auto child = ::fork();
  test::Check(child >= 0);
  if (child == 0) {
    struct SchemeEcho {
      nexora::Scheme seen{nexora::Scheme::kHttp};
      nexora::Result<void> Call(nexora::RequestContext&, nexora::Request req, nexora::Responder responder) noexcept {
        const auto owned = std::move(req);
        seen = owned.uri.Scheme();
        return responder.Respond(nexora::Response::Ok(seen == nexora::Scheme::kHttps ? "https" : "http"));
      }
    } svc;
    nexora::HttpServer server(nexora::HttpService::Bind<&SchemeEcho::Call>(svc), srv_cfg);
    const auto served = server.ListenAndServeLoopback(*listener, 8, &*srv_tls, 2000);
    const bool closed_ok =
        served.has_value() || served.error() == nexora::Error::FromRuntime(nexora::RuntimeErrorCode::kConnectionClosed);
    std::_Exit((svc.seen == nexora::Scheme::kHttps && closed_ok) ? 0 : 1);
  }

  nexora::ClientConfig cli_cfg{
      .prefer_http2 = false,
      .enable_tls = true,
      .tls_config = &*cli_tls,
      .tls_server_name = "localhost",
  };
  nexora::HttpClient client(std::move(cli_cfg));
  auto req = nexora::Request::Get("https://127.0.0.1:" + std::to_string(listener->Port()) + "/secure");
  test::Check(req.has_value());
  auto res = client.Execute(*req, 2000);
  test::Check(res.has_value() && res->status.AsU16() == 200 && res->body.AsStringView() == "https");
  int status = 0;
  test::Check(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

}  // namespace

int main() {
  ResponseTrailersFollowFraming();
  ReplyLifetime();
  UnboundUpgradeReturnsNotFound();
  PreferredAlpnFollowsAllowHttp2();
  RstFailureDrainsServerConn();
  TlsServerReportsHttpsScheme();
  for (const bool destroy : {false, true}) {
    for (const bool http2 : {false, true}) HandlerStopsHttpDrive(http2, destroy);
    for (const bool route : {false, true}) CallbackStopsWebSocket(route, destroy);
  }
  AlpnPolicy();
  for (const auto authority : {"a/health?", "a#", "user@host", "a\\b", "a b"}) AuthorityRejected(authority);
  PseudoRejected("ftp", "localhost", "/admin");
  PseudoRejected("https", "", "/admin");
  PseudoRejected("https", "localhost", "admin");
  PseudoRejected("https", "localhost", "/a#b");
  PseudoRejected("https", "localhost", "/a\tb");
  PseudoRejected("https", "localhost", "/a\x01b");
  PseudoRejected("https", "localhost", "/a\x80");
  HostHeaderFallbackAndMismatch();
  MaxInflightAndBadHandlerHeaderIsolation();
  OptionsAsteriskPreserved();
  InvalidUpgradeLeavesNoSession();
}
