#include <array>
#include <cstdio>
#include <cstring>
#include <nexora/http1/http1_codec.hpp>
#include <nexora/websocket/handshake.hpp>
#include <string_view>
#include <utility>

namespace {

int g_fails = 0;

void Check(bool ok, const char* message) {
  if (!ok) {
    std::fprintf(stderr, "FAIL %s\n", message);
    ++g_fails;
  }
}

bool Eq(std::span<const std::uint8_t> bytes, std::string_view text) {
  return bytes.size() == text.size() && (text.empty() || std::memcmp(bytes.data(), text.data(), text.size()) == 0);
}

bool Proto(const nexora::Error& err, nexora::ProtoErrorCode code) {
  return err.domain == nexora::ErrorDomain::kProto && err.code == static_cast<std::int32_t>(std::to_underlying(code));
}

void TestRoundTrip() {
  auto built = nexora::Request::Post("http://example.com/v1", "hi");
  Check(built.has_value(), "build post");
  if (!built.has_value()) {
    return;
  }
  nexora::Http1ClientCodec<> client;
  auto wire = client.EncodeRequest(*built);
  Check(wire.has_value(), "encode post");
  if (!wire.has_value()) {
    return;
  }
  nexora::Http1ServerCodec<> server;
  auto request = server.DecodeRequest(wire->ReadableSpan());
  Check(request.has_value() && request->has_value(), "decode post");
  if (!(request.has_value() && request->has_value())) {
    return;
  }
  Check((*request)->message.method == nexora::Method::kPost, "post method");
  Check((*request)->message.uri.Path() == "/v1", "post path");
  Check(Eq((*request)->message.body.Span(), "hi"), "post body");
  Check((*request)->keep_alive == nexora::Http1KeepAlive::kKeepAlive, "post keep");
  auto response = nexora::Response::Ok("ok");
  auto down = server.EncodeResponse(response);
  Check(down.has_value(), "encode ok");
  if (!down.has_value()) {
    return;
  }
  auto decoded = client.DecodeResponse(down->ReadableSpan(), nexora::Method::kPost);
  Check(decoded.has_value() && decoded->has_value(), "decode ok");
  if (decoded.has_value() && decoded->has_value()) {
    Check(Eq((*decoded)->message.body.Span(), "ok"), "ok body");
    Check((*decoded)->keep_alive == nexora::Http1KeepAlive::kKeepAlive, "ok keep");
  }
}

void TestRequestHeaderBudget(nexora::Version version, std::size_t fields, bool explicit_length, bool fits) {
  auto req = nexora::Request::Get("http://localhost/");
  Check(req.has_value(), "build header budget request");
  if (!req) return;
  req->version = version;
  if (version == nexora::Version::kHttp11) Check(req->headers.Add("Host", "localhost").has_value(), "add host");
  if (explicit_length) Check(req->headers.Add("Content-Length", "0").has_value(), "add request length");
  for (auto i = req->headers.Size(); i < fields; ++i) Check(req->headers.Add("x", "v").has_value(), "add request field");

  nexora::Http1ClientCodec<> client;
  auto wire = client.EncodeRequest(*req);
  if (!fits) {
    Check(!wire && Proto(wire.error(), nexora::ProtoErrorCode::kHttp1MessageTooLarge) && !client.EncodeClosed(),
          version == nexora::Version::kHttp10 ? "reject 63 fields plus host and length" : "reject 64 fields plus length");
    return;
  }
  Check(wire.has_value(), "encode full request");
  if (!wire) return;
  nexora::Http1ServerCodec<> peer;
  auto decoded = peer.DecodeRequest(wire->ReadableSpan());
  Check(decoded && *decoded && (*decoded)->consumed == wire->Size() && (*decoded)->message.headers.Size() == 64 &&
            (*decoded)->message.headers.Get("host") == "localhost" && (*decoded)->message.headers.Get("content-length") == "0",
        "round trip 64 request fields");
}

void TestResponseHeaderBudget(nexora::StatusCode status, std::size_t fields, bool explicit_length, bool fits) {
  nexora::Response resp(status);
  if (explicit_length) Check(resp.headers.Add("Content-Length", "0").has_value(), "add response length");
  for (auto i = resp.headers.Size(); i < fields; ++i) Check(resp.headers.Add("x", "v").has_value(), "add response field");

  nexora::Http1ServerCodec<> server;
  auto wire = server.EncodeResponse(resp);
  if (!fits) {
    Check(!wire && Proto(wire.error(), nexora::ProtoErrorCode::kHttp1MessageTooLarge) && !server.EncodeClosed(),
          "reject 64 response fields plus length");
    return;
  }
  Check(wire.has_value(), "encode full response");
  if (!wire) return;
  nexora::Http1ClientCodec<> peer;
  auto decoded = peer.DecodeResponse(wire->ReadableSpan(), nexora::Method::kGet);
  Check(decoded && *decoded && (*decoded)->consumed == wire->Size() && (*decoded)->message.status == status &&
            (*decoded)->message.headers.Size() == 64 &&
            (*decoded)->message.headers.Get("content-length").has_value() == (status.AsU16() == 200),
        "round trip 64 response fields");
}

void TestChunkedAndClose() {
  auto built = nexora::Request::Get("http://example.com/");
  Check(built.has_value(), "get");
  if (!built.has_value()) {
    return;
  }
  Check(built->SetHeader("transfer-encoding", "chunked").has_value(), "set chunked");
  Check(built->SetHeader("connection", "close").has_value(), "set close");
  built->body = nexora::Bytes::CopyFromString("xy");
  nexora::Http1ClientCodec<> client;
  auto wire = client.EncodeRequest(*built);
  Check(wire.has_value(), "encode chunked");
  Check(client.EncodeClosed(), "close request closes encode");
  if (!wire.has_value()) {
    return;
  }
  Check(wire->AsStringView().find("2\r\nxy\r\n0\r\n\r\n") != std::string_view::npos, "chunk framing");
  nexora::Http1ServerCodec<> server;
  auto request = server.DecodeRequest(wire->ReadableSpan());
  Check(request.has_value() && request->has_value(), "decode chunked");
  if (request.has_value() && request->has_value()) {
    Check(Eq((*request)->message.body.Span(), "xy"), "chunked body");
    Check((*request)->keep_alive == nexora::Http1KeepAlive::kClose, "request close");
    Check(server.DecodeClosed(), "server decode closed");
  }
  nexora::Response interim(nexora::StatusCode{100});
  auto interim_wire = server.EncodeResponse(interim);
  Check(interim_wire.has_value(), "100 after close request");
  Check(!server.EncodeClosed(), "100 leaves encode open");
  auto final_response = nexora::Response::Ok("");
  Check(final_response.SetHeader("connection", "close").has_value(), "response close");
  auto final_wire = server.EncodeResponse(final_response);
  Check(final_wire.has_value(), "final after 100");
  Check(server.EncodeClosed(), "final closes encode");
  Check(!server.EncodeResponse(final_response).has_value(), "second final rejected");
}

void TestHeadAndEmpty() {
  constexpr std::string_view head = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
  nexora::BytesMut<1024> buf;
  Check(buf.AppendString(head).has_value(), "head wire");
  nexora::Http1ClientCodec<> client;
  auto decoded = client.DecodeResponse(buf.ReadableSpan(), nexora::Method::kHead);
  Check(decoded.has_value() && decoded->has_value() && (*decoded)->message.body.Empty(), "head bodyless");
  if (decoded.has_value() && decoded->has_value()) {
    Check((*decoded)->consumed == head.size(), "head consumed headers only");
  }
}

void TestHeadEncode() {
  nexora::Http1ServerCodec<> server;
  auto response = nexora::Response::Ok("abcd");
  auto wire = server.EncodeResponse(response, nexora::Method::kHead);
  Check(wire.has_value(), "encode head");
  if (!wire.has_value()) {
    return;
  }
  const auto text = wire->AsStringView();
  Check(text.find("content-length: 4") != std::string_view::npos, "head keeps length");
  Check(text.find("abcd") == std::string_view::npos, "head suppresses body");
  Check(text.ends_with("\r\n\r\n"), "head ends at header");
}

void TestHtabValue() {
  constexpr std::string_view wire = "HTTP/1.1 200 OK\r\nX-Note: a\tb\r\nContent-Length: 0\r\n\r\n";
  nexora::BytesMut<1024> buf;
  Check(buf.AppendString(wire).has_value(), "htab wire");
  nexora::Http1ClientCodec<> client;
  auto decoded = client.DecodeResponse(buf.ReadableSpan(), nexora::Method::kGet);
  Check(decoded.has_value() && decoded->has_value(), "htab decode");
  if (decoded.has_value() && decoded->has_value()) {
    const auto note = (*decoded)->message.headers.Get("x-note");
    Check(note.has_value() && *note == "a\tb", "htab value");
  }
}

nexora::BytesMut<1024> Wire204() {
  nexora::BytesMut<1024> buf;
  Check(buf.AppendString("HTTP/1.1 204 No Content\r\n\r\n").has_value(), "204 wire");
  return buf;
}

void Test204() {
  auto buf = Wire204();
  nexora::Http1ClientCodec<> client;
  auto decoded = client.DecodeResponse(buf.ReadableSpan(), nexora::Method::kGet);
  Check(decoded.has_value() && decoded->has_value() && (*decoded)->message.body.Empty(), "204 empty");
}

void TestIncompleteAndLimit() {
  nexora::BytesMut<1024> buf;
  Check(buf.AppendString("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHi").has_value(), "short");
  const auto before = buf.Size();
  nexora::Http1ClientCodec<> client;
  auto decoded = client.DecodeResponse(buf.ReadableSpan(), nexora::Method::kGet);
  Check(decoded.has_value() && !decoded->has_value(), "incomplete");
  Check(buf.Size() == before, "incomplete unchanged");
  nexora::BytesMut<16> rest;
  Check(rest.AppendString("!!!").has_value(), "rest");
  auto done = client.DecodeResponse(rest.ReadableSpan(), nexora::Method::kGet);
  Check(done.has_value() && done->has_value() && Eq((*done)->message.body.Span(), "Hi!!!"), "incomplete completes");
  client.Reset();
  nexora::BytesMut<128> huge;
  Check(huge.AppendString("HTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n").has_value(), "huge");
  auto overflow = client.DecodeResponse(huge.ReadableSpan(), nexora::Method::kGet);
  Check(!overflow.has_value() && Proto(overflow.error(), nexora::ProtoErrorCode::kHttp1MessageTooLarge), "body limit");
}

void TestOptionsAndConnect() {
  auto options = nexora::Request::Build(nexora::Method::kOptions, "http://example.com/*");
  Check(options.has_value(), "options");
  if (!options.has_value()) {
    return;
  }
  nexora::Http1ClientCodec<> client;
  auto wire = client.EncodeRequest(*options);
  Check(wire.has_value(), "encode options");
  if (!wire.has_value()) {
    return;
  }
  Check(wire->AsStringView().starts_with("OPTIONS * HTTP/1.1\r\n"), "options star");
  nexora::Http1ServerCodec<> server;
  auto decoded = server.DecodeRequest(wire->ReadableSpan());
  Check(decoded.has_value() && decoded->has_value() && (*decoded)->message.uri.Path() == "/*", "options path");
  auto connect = nexora::Request::Build(nexora::Method::kConnect, "http://example.com:443/");
  Check(connect.has_value(), "connect");
  if (!connect.has_value()) {
    return;
  }
  auto tunnel = client.EncodeRequest(*connect);
  Check(tunnel.has_value(), "encode connect");
  if (tunnel.has_value()) {
    Check(tunnel->AsStringView().starts_with("CONNECT example.com:443 HTTP/1.1\r\n"), "connect target");
  }
}

void TestUpgradeHandoff() {
  constexpr std::string_view key = "dGhlIHNhbXBsZSBub25jZQ==";
  auto uri = nexora::Uri::Parse("http://example.com/chat");
  Check(uri.has_value(), "chat uri");
  if (!uri.has_value()) {
    return;
  }
  auto request = nexora::WebSocketHandshake::BuildUpgradeRequest(*uri, key);
  Check(request.has_value(), "upgrade request");
  if (!request.has_value()) {
    return;
  }
  auto validated = nexora::WebSocketHandshake::ValidateUpgradeRequest(*request);
  Check(validated.has_value() && validated->View() == key, "validate request");
  if (!validated.has_value()) {
    return;
  }
  nexora::Http1ClientCodec<> client;
  auto up = client.EncodeRequest(*request);
  Check(up.has_value(), "encode upgrade");
  if (!up.has_value()) {
    return;
  }
  nexora::Http1ServerCodec<> server;
  auto decoded = server.DecodeRequest(up->ReadableSpan());
  Check(decoded.has_value() && decoded->has_value(), "decode upgrade");
  if (!(decoded.has_value() && decoded->has_value())) {
    return;
  }
  Check((*decoded)->keep_alive == nexora::Http1KeepAlive::kUpgrade, "upgrade keep");
  Check((*decoded)->message.body.Empty(), "upgrade bodyless");
  auto response = nexora::WebSocketHandshake::BuildUpgradeResponse(validated->View());
  Check(response.has_value(), "101 response");
  if (!response.has_value()) {
    return;
  }
  auto down = server.EncodeResponse(*response);
  Check(down.has_value(), "encode 101");
  if (!down.has_value()) {
    return;
  }
  constexpr std::array<std::uint8_t, 7> frame{0x81, 0x05, 'H', 'e', 'l', 'l', 'o'};
  Check(down->Append(frame).has_value(), "append frame");
  auto back = client.DecodeResponse(down->ReadableSpan(), nexora::Method::kGet);
  Check(back.has_value() && back->has_value() && (*back)->keep_alive == nexora::Http1KeepAlive::kUpgrade, "decode 101");
  if (back.has_value() && back->has_value()) {
    Check(Eq(down->ReadableSpan().subspan((*back)->consumed), std::string_view("\x81\x05Hello", 7)), "coalesced frame");
  }
}

void CloseDelimitedCompletesOnEof() {
  // 无 Content-Length 与 Transfer-Encoding 的响应须累计至干净 EOF 并执行最大体长限制。
  nexora::Http1ClientCodec<1024, 16> client;
  nexora::BytesMut<256> part1;
  nexora::BytesMut<64> part2;
  Check(part1.AppendString("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello ").has_value(), "close part1");
  Check(part2.AppendString("world").has_value(), "close part2");
  auto step1 = client.DecodeResponse(part1.ReadableSpan(), nexora::Method::kGet);
  Check(step1.has_value() && !step1->has_value(), "close waits eof 1");
  auto step2 = client.DecodeResponse(part2.ReadableSpan(), nexora::Method::kGet);
  Check(step2.has_value() && !step2->has_value(), "close waits eof 2");
  auto done = client.FinishEof();
  Check(done.has_value() && done->has_value(), "close eof ready");
  if (done.has_value() && done->has_value()) {
    Check((*done)->message.status.AsU16() == 200, "close status");
    Check(Eq((*done)->message.body.Span(), "hello world"), "close body");
    Check((*done)->keep_alive == nexora::Http1KeepAlive::kClose, "close disposition");
    Check(client.DecodeClosed(), "close marks decode closed");
  }

  client.Reset();
  nexora::BytesMut<256> too_big;
  Check(too_big.AppendString("HTTP/1.1 200 OK\r\n\r\n0123456789abcdefX").has_value(), "close oversized");
  auto overflow = client.DecodeResponse(too_big.ReadableSpan(), nexora::Method::kGet);
  Check(!overflow.has_value() && Proto(overflow.error(), nexora::ProtoErrorCode::kHttp1MessageTooLarge), "close max body");

  client.Reset();
  nexora::BytesMut<256> truncated;
  Check(truncated.AppendString("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhi").has_value(), "truncated cl");
  auto partial = client.DecodeResponse(truncated.ReadableSpan(), nexora::Method::kGet);
  Check(partial.has_value() && !partial->has_value(), "truncated partial");
  auto eof_err = client.FinishEof();
  Check(!eof_err.has_value() && Proto(eof_err.error(), nexora::ProtoErrorCode::kIncomplete), "truncated eof incomplete");
}

void ServerDecodeInjectsHttpsScheme() {
  // 服务端解码原点形式请求时必须尊重调用方注入的传输层协议方案而非硬编码 http。
  nexora::BytesMut<256> wire;
  Check(wire.AppendString("GET /secure?x=1 HTTP/1.1\r\nHost: api.example\r\n\r\n").has_value(), "https req wire");
  nexora::Http1ServerCodec<> tls_server;
  auto https_req = tls_server.DecodeRequest(wire.ReadableSpan(), nexora::Scheme::kHttps);
  Check(https_req.has_value() && https_req->has_value(), "decode https");
  if (https_req.has_value() && https_req->has_value()) {
    Check((*https_req)->message.uri.Scheme() == nexora::Scheme::kHttps, "injected https scheme");
    Check((*https_req)->message.uri.IsTls(), "injected https is tls");
    Check((*https_req)->message.uri.PathAndQuery() == "/secure?x=1", "injected https path");
  }

  nexora::Http1ServerCodec<> plain_server;
  auto http_req = plain_server.DecodeRequest(wire.ReadableSpan());
  Check(http_req.has_value() && http_req->has_value() && (*http_req)->message.uri.Scheme() == nexora::Scheme::kHttp,
        "default http scheme");
}

}  // namespace

void TestPipelinedClose() {
  auto first = nexora::Request::Get("http://example.com/a");
  auto second = nexora::Request::Get("http://example.com/b");
  Check(first.has_value() && second.has_value(), "pipeline build");
  if (!first.has_value() || !second.has_value()) {
    return;
  }
  Check(second->SetHeader("connection", "close").has_value(), "pipeline close");
  nexora::Http1ClientCodec<> client;
  auto encoded_a = client.EncodeRequest(*first);
  auto encoded_b = client.EncodeRequest(*second);
  Check(encoded_a.has_value() && encoded_b.has_value(), "pipeline encode");
  if (!encoded_a.has_value() || !encoded_b.has_value()) {
    return;
  }
  Check(encoded_a->Append(encoded_b->ReadableSpan()).has_value(), "pipeline join");
  nexora::Http1ServerCodec<> server;
  auto decoded_a = server.DecodeRequest(encoded_a->ReadableSpan());
  Check(decoded_a.has_value() && decoded_a->has_value(), "pipeline request a");
  if (!(decoded_a.has_value() && decoded_a->has_value())) {
    return;
  }
  Check((*decoded_a)->keep_alive == nexora::Http1KeepAlive::kKeepAlive, "request a keep");
  auto decoded_b = server.DecodeRequest(encoded_a->ReadableSpan().subspan((*decoded_a)->consumed));
  Check(decoded_b.has_value() && decoded_b->has_value(), "pipeline request b");
  if (!(decoded_b.has_value() && decoded_b->has_value())) {
    return;
  }
  Check((*decoded_b)->keep_alive == nexora::Http1KeepAlive::kClose, "request b close");
  Check(server.DecodeClosed(), "decode closed after b");
  Check(!server.EncodeClosed(), "encode still open");
  auto response_a = nexora::Response::Ok("A");
  auto wire_a = server.EncodeResponse(response_a);
  Check(wire_a.has_value(), "encode response a");
  Check(!server.EncodeClosed(), "keep-alive response stays open");
  auto response_b = nexora::Response::Ok("B");
  auto wire_b = server.EncodeResponse(response_b);
  Check(wire_b.has_value(), "encode response b");
}

void CheckFramingBoundaries() {
  {
    auto req = nexora::Request::Build(nexora::Method::kConnect, "http://x/");
    nexora::Http1ClientCodec<> client;
    nexora::Http1ServerCodec<> server;
    auto sent = client.EncodeRequest(*req);
    Check(sent && sent->AsStringView().contains("host: x:80") && server.DecodeRequest(sent->ReadableSpan()).has_value(),
          "default tunnel port");
    auto wire = server.EncodeResponse(nexora::Response::Ok(), nexora::Method::kConnect);
    Check(wire && server.EncodeClosed() && !wire->AsStringView().contains("content-length"), "tunnel handoff");
  }
  for (auto target : {"GET http://x/a", "CONNECT x:443"}) {
    nexora::Http1ServerCodec<> server;
    nexora::BytesMut<256> buf;
    Check(buf.AppendString(target).has_value() && buf.AppendString(" HTTP/1.1\r\nHost: y\r\n\r\n").has_value(), "target");
    Check(!server.DecodeRequest(buf.ReadableSpan()), "authority mismatch");
  }
  for (auto line :
       {"GET / HTTP/1.1\r\n", "POST / HTTP/1.1\r\nConnection: upgrade\r\n", "GET / HTTP/1.0\r\nConnection: upgrade\r\n"}) {
    nexora::Http1ServerCodec<> server;
    nexora::BytesMut<256> buf;
    Check(buf.AppendString(line).has_value() && buf.AppendString("Host: x\r\nUpgrade: websocket\r\n\r\n").has_value(),
          "headers");
    auto decoded = server.DecodeRequest(buf.ReadableSpan());
    Check(decoded && *decoded && (**decoded).keep_alive != nexora::Http1KeepAlive::kUpgrade, "ordinary route");
  }
  {
    nexora::Http1ServerCodec<> server;
    nexora::Response resp;
    Check(
        resp.headers.Add("Content-Length", "42").has_value() && server.EncodeResponse(resp, nexora::Method::kHead).has_value(),
        "head metadata");
    resp.headers.Clear();
    auto req = nexora::Request::Post("http://x/", "ok");
    nexora::Http1ClientCodec<> client;
    for (auto* h : {&req->headers, &resp.headers}) Check(h->Add("Transfer-Encoding", "chunked").has_value(), "chunked");
    for (auto* h : {&req->trailers, &resp.trailers}) Check(h->Add("x-end", "ok").has_value(), "trailers");
    auto a = client.EncodeRequest(*req);
    auto b = server.EncodeResponse(resp);
    Check(a && b && a->AsStringView().ends_with("0\r\nx-end: ok\r\n\r\n") &&
              b->AsStringView().ends_with("0\r\nx-end: ok\r\n\r\n"),
          "trailer wire");
    Check(resp.trailers.Add("Authorization", "x").has_value() && !server.EncodeResponse(resp), "forbidden trailer");
  }
  {
    nexora::Http1ClientCodec<64, 128> client;
    nexora::BytesMut<512> wire;
    Check(wire.AppendString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").has_value(), "head");
    for (int i = 0; i < 48; ++i) Check(wire.AppendString("1\r\nz\r\n").has_value(), "chunk");
    Check(wire.AppendString("0\r\n\r\n").has_value(), "end");
    auto r = client.DecodeResponse(wire.ReadableSpan(), nexora::Method::kGet);
    Check(r && *r && (**r).message.body.Size() == 48, "chunk overhead");
  }
}
int main() {
  CheckFramingBoundaries();
  TestRoundTrip();
  TestRequestHeaderBudget(nexora::Version::kHttp10, 63, false, false);
  TestRequestHeaderBudget(nexora::Version::kHttp11, 64, false, false);
  TestRequestHeaderBudget(nexora::Version::kHttp10, 62, false, true);
  TestRequestHeaderBudget(nexora::Version::kHttp11, 64, true, true);
  TestResponseHeaderBudget(200, 64, false, false);
  TestResponseHeaderBudget(200, 63, false, true);
  TestResponseHeaderBudget(200, 64, true, true);
  TestResponseHeaderBudget(204, 64, false, true);
  TestChunkedAndClose();
  Test204();
  TestIncompleteAndLimit();
  TestOptionsAndConnect();
  TestUpgradeHandoff();
  TestHeadAndEmpty();
  TestHeadEncode();
  TestHtabValue();
  TestPipelinedClose();
  CloseDelimitedCompletesOnEof();
  ServerDecodeInjectsHttpsScheme();
  return g_fails == 0 ? 0 : 1;
}
