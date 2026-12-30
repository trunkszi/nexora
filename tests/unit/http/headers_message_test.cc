#include <array>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <nexora/client/detail/http_connection.hpp>
#include <nexora/client/ws_client.hpp>
#include <nexora/http/headers.hpp>
#include <nexora/http/message.hpp>
#include <nexora/http1/http1_body.hpp>
#include <nexora/server/http_server.hpp>
#include <nexora/socket/memory_pipe.hpp>
#include <nexora/websocket/codec.hpp>
#include <source_location>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include "../http2/link.hpp"

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define NEXORA_ASAN_INTERCEPTS_NEW 1
#endif
#endif

#if !defined(__SANITIZE_ADDRESS__) && !defined(NEXORA_ASAN_INTERCEPTS_NEW)
namespace {
thread_local int remaining = -1;
thread_local bool include_throwing = false;
thread_local long live = 0;
struct FailAllocation {
  int previous;
  bool previous_throwing;
  explicit FailAllocation(int skip = 0, bool all = false) noexcept
      : previous(std::exchange(remaining, skip)), previous_throwing(std::exchange(include_throwing, all)) {}
  ~FailAllocation() {
    remaining = previous;
    include_throwing = previous_throwing;
  }
};
[[gnu::noinline]] void* Allocate(std::size_t n, bool throwing) noexcept {
  if ((!throwing || include_throwing) && remaining >= 0 && remaining-- == 0) return nullptr;
  void* p = std::malloc(n ? n : 1);
  if (p) ++live;
  return p;
}
[[gnu::noinline]] void Release(void* p) noexcept {
  if (p) --live;
  std::free(p);
}
}  // namespace
void* operator new(std::size_t n, const std::nothrow_t&) noexcept { return Allocate(n, false); }
void* operator new(std::size_t n) {
  if (auto* p = Allocate(n, true)) return p;
  std::abort();
}
void* operator new[](std::size_t n) { return ::operator new(n); }
void* operator new[](std::size_t n, const std::nothrow_t& tag) noexcept { return ::operator new(n, tag); }
void operator delete(void* p) noexcept { Release(p); }
void operator delete(void* p, std::size_t) noexcept { Release(p); }
void operator delete[](void* p) noexcept { Release(p); }
void operator delete[](void* p, std::size_t) noexcept { Release(p); }
#endif

namespace {

void Check(bool condition, std::source_location where = std::source_location::current()) noexcept {
  if (!condition) {
    std::fprintf(stderr, "failed at %u\n", where.line());
    std::abort();
  }
}

#if !defined(__SANITIZE_ADDRESS__) && !defined(NEXORA_ASAN_INTERCEPTS_NEW)
void ExpectOom(auto&& op) {
  FailAllocation fail;
  auto r = op();
  Check(!r && r.error() == nexora::Error::FromErrno(ENOMEM));
}
// Stop only when the complete successful path runs without hitting the fault.
void Sweep(const char* label, auto make, auto run) {
  for (int index = 0;; ++index) {
    const auto before = live;
    bool injected = false;
    {
      auto endpoint = make();
      FailAllocation fail(index, true);
      auto result = run(endpoint);
      injected = remaining < 0;
      Check(injected ? (!result && result.error() == nexora::Error::FromErrno(ENOMEM)) : result.has_value());
    }
    Check(live == before);
    if (!injected) {
      Check(index > 0);
      std::printf("%s: %d allocation failures\n", label, index);
      return;
    }
  }
}

struct Echo {
  bool received = false;
  nexora::Result<void> Call(nexora::RequestContext& ctx, nexora::Request request, nexora::Responder responder) noexcept {
    Check(ctx.target.size() == 301 && request.body.Size() == 300);
    Check(request.headers.Get("x-large").value_or("").size() == 300);
    Check(request.trailers.Get("x-tail").value_or("").size() == 300);
    received = true;
    return responder.Respond(nexora::Response::WithStatus(nexora::StatusCode{200}));
  }
};

void ExchangeFailures() {
  // CPU discovery is process setup. Only exchange allocations belong to the fault sweep.
  (void)nexora::detail::ActiveScanTier();
  using namespace nexora;
  const std::string large(300, 'x');
  const auto suffix = "X-Large: " + large + "\r\nConnection: close\r\nContent-Length: 3\r\n\r\nabc";
  const auto request = "POST / HTTP/1.1\r\nHost: example.org\r\n" + suffix;
  const auto response = "HTTP/1.1 200 OK\r\n" + suffix;
  auto validate = [&](auto decoded) -> Result<void> {
    if (!decoded) return std::unexpected(decoded.error());
    Check(decoded->has_value() && (**decoded).keep_alive == Http1KeepAlive::kClose);
    Check((**decoded).message.headers.Get("x-large") == large && (**decoded).message.body.AsStringView() == "abc");
    return {};
  };
  Sweep(
      "request", [] { return Http1ServerCodec<>{}; },
      [&](auto& codec) { return validate(codec.DecodeRequest(Bytes::FromString(request).Span())); });
  Sweep(
      "response", [] { return Http1ClientCodec<>{}; },
      [&](auto& codec) { return validate(codec.DecodeResponse(Bytes::FromString(response).Span())); });
  Headers<> headers, trailers;
  Check(headers.Add("x-large", large) && trailers.Add("x-tail", large));
  auto uri = Uri::Parse("ws://example.org/");
  Check(uri.has_value());
  Sweep("upgrade", [] { return WebSocketClient{}; }, [&](auto& ws) { return ws.Start(*uri, headers); });
  Http2Connection client(Http2Role::kClient);
  Check(client.InitiateHandshake().has_value());
  auto id = client.OpenStream();
  Check(id && client.SubmitRequestHeaders(*id, Method::kPost, "https", "example.org", "/" + large, headers, false));
  auto sent = client.SubmitData(*id, Bytes::FromString(large).Span(), false);
  Check(sent && *sent == large.size() && client.SubmitTrailers(*id, trailers));
  Echo echo;
  Sweep(
      "http2",
      [&] {
        echo.received = false;
        return HttpServer(HttpService::Bind<&Echo::Call>(echo));
      },
      [&](auto& server) {
        auto result = server.Feed(client.PendingOutput());
        auto out = server.PendingOutput();
        while (!out.empty()) {
          auto frame = DecodeFrame(out);
          Check(frame && frame->header.type != Http2FrameType::kRstStream);
          out = out.subspan(kHttp2FrameHeaderSize + frame->header.length);
        }
        Check(!result || echo.received);
        return result;
      });
}
void StorageFailures() {
  using namespace nexora;
  auto bytes = Bytes::CopyFromString("abc");
  ExpectOom([&] { return Bytes::TryCopyFromSlice(bytes.Span()); });
  ExpectOom([] { return Bytes::TryCopyFromString("abc"); });
  ExpectOom([&] { return bytes.TryClone(); });
  ExpectOom([&] { return bytes.TrySplitTo(1); });
  ExpectOom([&] { return bytes.TrySplitOff(1); });
  Check(bytes.AsStringView() == "abc");
  ByteBuffer buf(3);
  Check(buf.TryAppendString("abc").has_value());
  ExpectOom([&] { return buf.TryReserve(1); });
  ExpectOom([&] { return buf.TryAppend(bytes.Span()); });
  ExpectOom([&] { return buf.TryFreeze(); });
  ExpectOom([&] { return buf.TrySplitTo(1); });
  Check(buf.AsStringView() == "abc");
  std::string large(256, 'A');
  auto value = HeaderValueText::TryFrom(large);
  Check(value.has_value());
  ExpectOom([&] { return value->TryClone(); });
  large.push_back('B');
  ExpectOom([&] { return value->TryAssign(large); });
  ExpectOom([&] { return value->TryAssignLower(large); });
  Check(value->View() == std::string_view(large).substr(0, 256));
  Headers<> fields;
  Check(fields.Add("key", "old").has_value());
  ExpectOom([&] { return fields.Add("other", large); });
  ExpectOom([&] { return fields.Set("key", large); });
  Check(fields.Size() == 1 && fields.Get("key") == "old");
  Check(fields.Set("key", large).has_value());
  ExpectOom([&] { return fields.TryClone(); });
  ExpectOom([] { return Request::Post("https://example.org/", "test"); });
  ExpectOom([] { return MemoryPipe::CreatePair(); });
  auto pair = MemoryPipe::CreatePair(8);
  Check(pair.has_value());
  ExpectOom([&] { return pair->client.WriteString("abc"); });
  Check(pair->client.WriteString("abc").has_value());
}
void CodecFailures() {
  using namespace nexora;
  http1_detail::BodyFeed<32, 128> body;
  Check(body.Begin({http1_detail::Framing::Kind::kLength, 3}, 0, 128).has_value());
  const auto data = Bytes::FromString("abc");
  ExpectOom([&] { return body.Push(data.Span()); });
  Check(body.Begin({http1_detail::Framing::Kind::kUntilClose, 0}, 0, 128) && body.Push(data.Span()));
  ExpectOom([&] { return body.FinishEof(); });
  auto ws = WebSocketCodec<128>::Client();
  constexpr std::array<std::uint8_t, 3> text{0x81, 1, 'a'};
  ExpectOom([] { return TryMakeWebSocketText("abc"); });
  ExpectOom([&] { return ws.DecodeMessage(text); });
  ws.Reset();
  ExpectOom([&] { return ws.EncodeMessage({.kind = WebSocketMessageKind::kClose, .close_code = 1000}); });
}
void EndpointFailures() {
  using namespace nexora;
  ExpectOom([] {
    detail::HttpClientConnection conn;
    return conn.UseHttp2();
  });
  ExpectOom([] {
    HttpServer server;
    return server.Pump();
  });
  {
    detail::HttpClientConnection conn;
    ExpectOom([&] { return conn.UseHttp2(); });
    Check(!conn.IsHttp2());
  }
  {
    HttpServer server;
    ExpectOom([&] { return server.SetNegotiatedAlpn(AlpnProtocol::kHttp2); });
  }
  WebSocketClient ws;
  auto uri = Uri::Parse("wss://localhost/");
  Check(uri.has_value());
  ExpectOom([&] { return ws.Connect(*uri); });
  ExpectOom([&] { return ws.SendText("test"); });
}
void Http2Failures() {
  using namespace nexora;
  for (int i = 0; i < 8; ++i) {
    FailAllocation fail(i);
    Http2Connection conn(Http2Role::kClient);
    auto start = conn.InitiateHandshake();
    Check(!start && start.error().SysErrno() == ENOMEM);
    auto ping = conn.SubmitPing(0);
    Check(!ping && ping.error().SysErrno() == ENOMEM);
    Check(conn.FeedBytes({}).ErrorValue().SysErrno() == ENOMEM);
  }
  Headers<> headers;
  Check(headers.Add("x-large", std::string(256, 'a')).has_value());
  {
    test::Link link;
    Check(link.Handshake() == 0);
    auto id = link.client.OpenStream();
    Check(id.has_value());
    ExpectOom([&] { return link.client.SubmitRequestHeaders(*id, Method::kGet, "https", "example.org", "/", headers, true); });
    Check(link.client.ActiveStreamCount() == 0 && link.client.PendingOutput().empty());
  }
  for (int i = 0; i < 2; ++i) {
    test::Link link;
    Check(link.Handshake() == 0);
    auto id = link.client.OpenStream();
    Check(id && link.client.SubmitRequestHeaders(*id, Method::kGet, "https", "example.org", "/", headers, true));
    FailAllocation fail(i);
    auto result = link.server.FeedBytes(link.client.PendingOutput());
    Check(!result.Ok() && result.ErrorValue().SysErrno() == ENOMEM);
  }
  for (int i = 0; i < 2; ++i) {
    test::Link link;
    Check(link.Handshake() == 0);
    auto id = link.client.OpenStream();
    Check(id && link.client.SubmitRequestHeaders(*id, Method::kPost, "https", "example.org", "/", {}, false));
    Check(link.Pump() == 0);
    Check(link.client.SubmitData(*id, Bytes::FromString("abc").Span(), true).has_value());
    FailAllocation fail(i);
    auto result = link.server.FeedBytes(link.client.PendingOutput());
    Check(!result.Ok() && result.ErrorValue().SysErrno() == ENOMEM);
  }
}
#endif
static_assert([] {
  auto text = nexora::HeaderText<2, 8>::TryFrom("abc");
  auto data = nexora::Bytes::TryCopyFromString("abc");
  if (!text || !data) return false;
  auto copy = text->TryClone();
  auto tail = data->TrySplitOff(1);
  return copy && copy->View() == "abc" && tail && tail->Size() == 2 && data->Size() == 1;
}());
void TestHeaderReplacementAndRemoval() noexcept {
  nexora::ByteBuffer buf(3);
  Check(buf.AppendString("abc").has_value());
  buf.Consume(1);
  Check(buf.TryAppend(buf.ReadableSpan()).has_value() && buf.AsStringView() == "bcbc");
  Check(buf.TryAppendString(buf.AsStringView()).has_value() && buf.AsStringView() == "bcbcbcbc");

  nexora::Headers<8> headers;
  Check(headers.Append("X-Token", "old").has_value());
  Check(headers.Append("Set-Cookie", "a=1").has_value());
  Check(headers.Append("x-TOKEN", "duplicate").has_value());
  Check(headers.Append("SET-COOKIE", "b=2").has_value());

  const auto cookies = headers.GetAll("set-COOKIE");
  Check(cookies.size() == 2 && cookies[0] == "a=1" && cookies[1] == "b=2");

  Check(headers.Insert("X-TOKEN", "new").has_value());
  const auto tokens = headers.GetAll("x-token");
  Check(tokens.size() == 1 && tokens[0] == "new");
  Check(headers.Get("X-TOKEN") == "new");

  const auto fields = headers.Fields();
  Check(fields.size() == 3);
  Check(fields[0].name == "x-token");
  Check(fields[1].name == "set-cookie");
  Check(fields[2].name == "set-cookie");

  const auto removed = headers.Remove("SET-cookie");
  Check(removed.has_value() && *removed == "a=1");
  Check(!headers.Contains("set-cookie"));
  Check(headers.Size() == 1);
  Check(headers.ByteSize() == std::string_view("x-token").size() + std::string_view("new").size());
  Check(!headers.Remove("absent").has_value());

  const nexora::Headers<8> retained = headers;
  headers.Clear();
  Check(headers.Empty());
  Check(retained.Get("x-token") == "new");

  Check(!headers.Add("Bad Name", "val").has_value());
  Check(!headers.Add("x-ok", "bad\r\nval").has_value());

  // Large real-world headers: 2048-byte JWT Authorization and 4096-byte Cookie header.
  const std::string jwt_val = "Bearer " + std::string(2041, 'J');
  const std::string cookie_val = "session=" + std::string(4088, 'C');
  Check(jwt_val.size() == 2048);
  Check(cookie_val.size() == 4096);
  Check(headers.Set("Authorization", jwt_val).has_value());
  Check(headers.Add("Cookie", cookie_val).has_value());
  Check(headers.Get("authorization") == jwt_val);
  Check(headers.Get("COOKIE") == cookie_val);
  nexora::Headers<8> moved_hdrs = std::move(headers);
  Check(moved_hdrs.Get("authorization") == jwt_val);
  Check(moved_hdrs.Get("cookie") == cookie_val);

  // Exceeding 8192-byte value limit returns kBufferOverflow.
  const std::string oversize_val(8193, 'X');
  Check(!moved_hdrs.Add("X-Too-Big", oversize_val).has_value());

  nexora::Headers<2> small;
  Check(small.Add("a", "1").has_value());
  Check(small.Add("b", "2").has_value());
  Check(!small.Add("c", "3").has_value());
}

void TestContentLengthValidation() noexcept {
  nexora::Headers<> headers;
  auto empty_cl = headers.ContentLength();
  Check(empty_cl.has_value() && !empty_cl->has_value());

  Check(headers.Append("Content-Length", " 5,\t005 ").has_value());
  Check(!headers.ContentLength());
  headers.Clear();
  Check(headers.Append("CONTENT-LENGTH", "5").has_value());
  auto valid_cl = headers.ContentLength();
  Check(valid_cl.has_value() && valid_cl->has_value() && **valid_cl == 5U);

  Check(headers.Append("content-length", "6").has_value());
  Check(!headers.ContentLength().has_value());

  constexpr std::array<std::string_view, 9> malformed{{
      "",
      " ",
      "+5",
      "-1",
      "0x10",
      "1 2",
      "1,",
      ",1",
      "99999999999999999999999999999999999999",
  }};
  for (std::string_view bad : malformed) {
    nexora::Headers<> h;
    Check(h.Append("content-length", bad).has_value());
    Check(!h.ContentLength().has_value());
  }
}

void TestTransferCodingChunked() noexcept {
  nexora::Headers<> headers;
  constexpr std::array<std::string_view, 5> not_chunked{{
      "xchunked",
      "chunkedx",
      "chunked;foo=bar",
      "chunked, gzip",
      "chunked,",
  }};
  for (std::string_view v : not_chunked) {
    Check(headers.Set("Transfer-Encoding", v).has_value());
    Check(!headers.IsChunked());
  }
  Check(headers.Set("TRANSFER-ENCODING", "gzip").has_value());
  Check(headers.Append("transfer-encoding", "\tChUnKeD ").has_value());
  Check(headers.IsChunked());
  Check(headers.Append("transfer-encoding", "identity").has_value());
  Check(!headers.IsChunked());
}

void TestMessagesAndStatusCodes() noexcept {
  for (nexora::Method m :
       {nexora::Method::kGet, nexora::Method::kPost, nexora::Method::kPut, nexora::Method::kDelete, nexora::Method::kHead,
        nexora::Method::kOptions, nexora::Method::kPatch, nexora::Method::kConnect, nexora::Method::kTrace}) {
    auto parsed = nexora::ParseMethod(nexora::MethodAsStr(m));
    Check(parsed.has_value() && *parsed == m);
  }
  Check(!nexora::ParseMethod("get").has_value());

  Check(nexora::StatusCode::FromU16(200).has_value());
  Check(!nexora::StatusCode::FromU16(99).has_value());
  Check(!nexora::StatusCode::FromU16(600).has_value());
  Check(nexora::StatusCode{101}.IsInformational());
  Check(nexora::StatusCode{204}.IsSuccess());
  Check(nexora::StatusCode{302}.IsRedirection());
  Check(nexora::StatusCode{404}.IsClientError());
  Check(nexora::StatusCode{503}.IsServerError());
  Check(nexora::StatusCode{200}.Code() == 200);
  Check(nexora::StatusCode{200}.ReasonPhrase() == "OK");

  auto req = nexora::Request::Post("https://example.test/v1/write?db=public", "payload");
  Check(req.has_value());
  Check(req->SetHeader("X-Request-Id", "42").has_value());
  Check(req->method == nexora::Method::kPost);
  Check(req->uri.PathAndQuery() == "/v1/write?db=public");
  Check(req->headers.Get("x-request-id") == "42");
  Check(req->body.AsStringView() == "payload");

  nexora::Response resp = nexora::Response::Ok("accepted");
  Check(resp.SetHeader("Content-Type", "text/plain").has_value());
  Check(resp.status == nexora::StatusCode{200});
  Check(resp.body.AsStringView() == "accepted");

  const auto checked_hdrs = nexora::MakeHeaders({
      {"x-service", "nexora"},
      {"content-type", "application/grpc"},
  });
  Check(checked_hdrs.has_value());
  Check(checked_hdrs->Get("X-Service") == "nexora");

  const auto overflow_hdrs = nexora::MakeHeaders<1>({
      {"x-service", "nexora"},
      {"content-type", "application/grpc"},
  });
  Check(!overflow_hdrs.has_value());
  Check(overflow_hdrs.error().code == static_cast<std::int32_t>(std::to_underlying(nexora::ProtoErrorCode::kBufferOverflow)));

  const auto h2_hdrs = nexora::MakeHttp2Headers({
      {":method", "POST"},
      {":path", "/greptime.v1.GreptimeDatabase/Handle"},
  });
  Check(h2_hdrs.has_value());
  Check(h2_hdrs->size() == 2 && (*h2_hdrs)[0].name == ":method");

  const auto overflow_h2 = nexora::MakeHttp2Headers<1>({
      {":method", "POST"},
      {":path", "/greptime.v1.GreptimeDatabase/Handle"},
  });
  Check(!overflow_h2.has_value());
  Check(overflow_h2.error().code == static_cast<std::int32_t>(std::to_underlying(nexora::ProtoErrorCode::kBufferOverflow)));
}

}  // namespace

static_assert(std::is_nothrow_copy_constructible_v<nexora::HeaderNameText>);
static_assert(std::is_nothrow_copy_assignable_v<nexora::HeaderNameText>);
static_assert(std::is_nothrow_move_constructible_v<nexora::HeaderNameText>);
static_assert(std::is_nothrow_move_assignable_v<nexora::HeaderNameText>);
static_assert(std::is_nothrow_copy_constructible_v<nexora::HeaderField>);
static_assert(std::is_nothrow_copy_assignable_v<nexora::HeaderField>);
static_assert(std::is_nothrow_copy_constructible_v<nexora::Headers<>>);
static_assert(std::is_nothrow_copy_assignable_v<nexora::Headers<>>);
static_assert(std::is_nothrow_move_constructible_v<nexora::Headers<>>);
static_assert(std::is_nothrow_move_assignable_v<nexora::Headers<>>);
static_assert(noexcept(std::declval<nexora::HeaderNameText&>().TryAssign(std::string_view{})));
static_assert(noexcept(std::declval<nexora::HeaderNameText&>().TryAssignLower(std::string_view{})));
static_assert(noexcept(std::declval<nexora::Headers<>&>().Add(std::string_view{}, std::string_view{})));
static_assert(noexcept(std::declval<nexora::Headers<>&>().Append(std::string_view{}, std::string_view{})));
static_assert(noexcept(std::declval<nexora::Headers<>&>().Set(std::string_view{}, std::string_view{})));
static_assert(noexcept(std::declval<nexora::Headers<>&>().Insert(std::string_view{}, std::string_view{})));
static_assert(noexcept(nexora::MakeHeaders({})));
static_assert(noexcept(nexora::MakeHttp2Headers({})));
static_assert(noexcept(nexora::Request::Post(std::string_view{}, std::string_view{})));
static_assert(noexcept(nexora::Request::Post(nexora::Uri{}, std::string_view{})));
static_assert(noexcept(nexora::Request::Get(std::string_view{})));
static_assert(noexcept(nexora::Response::Ok(std::string_view{})));
static_assert(nexora::MethodAsStr(nexora::Method::kGet) == "GET");
static_assert(nexora::MethodAsStr(nexora::Method::kTrace) == "TRACE");
static_assert(nexora::VersionAsStr(nexora::Version::kHttp11) == "HTTP/1.1");
static_assert(nexora::VersionAsStr(nexora::Version::kHttp10) == "HTTP/1.0");
static_assert(nexora::VersionAsStr(nexora::Version::kHttp2) == "HTTP/2.0");

int main() {
#if !defined(__SANITIZE_ADDRESS__) && !defined(NEXORA_ASAN_INTERCEPTS_NEW)
  ExchangeFailures();
  StorageFailures();
  CodecFailures();
  EndpointFailures();
  Http2Failures();
#endif
  TestHeaderReplacementAndRemoval();
  TestContentLengthValidation();
  TestTransferCodingChunked();
  TestMessagesAndStatusCodes();
  return 0;
}
