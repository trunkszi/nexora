/** @file @brief HTTP/1 message streams and the decoder that turns them into events. */
#pragma once
#include <memory>
#include <nexora/http1/http1_codec.hpp>

#include "equiv_trace.hpp"

namespace equiv {

template <typename Fields>
[[nodiscard]] std::string FieldText(const Fields& headers) {
  std::string text;
  for (const auto& field : headers) text += " [" + std::string(field.name.View()) + '=' + std::string(field.value.View()) + ']';
  return text;
}

template <typename Message>
void AddHttp1Message(const nexora::Http1Decoded<Message>& decoded, std::vector<std::string>& events) {
  const auto& message = decoded.message;
  std::string head;
  if constexpr (requires { message.uri; })
    head = "request " + std::string(nexora::MethodAsStr(message.method)) + ' ' + std::string(message.uri.AsStr());
  else
    head = "response " + std::to_string(message.status.AsU16());
  constexpr std::array<std::string_view, 3> kPersistence{" close", " keep", " upgrade"};
  head += ' ' + std::string(nexora::VersionAsStr(message.version));
  head += kPersistence[static_cast<std::size_t>(decoded.keep_alive)];
  events.push_back(head + FieldText(message.headers));
  if (!message.body.Empty()) events.push_back("body " + AsText(message.body.Span()));
  if (!message.trailers.Empty()) events.push_back("trailers" + FieldText(message.trailers));
}

/// Feeds each chunk until the codec keeps the rest of it, and then reports how the stream ends.
[[nodiscard]] inline Transcript DecodeHttp1(bool to_server, std::span<const std::uint8_t> wire,
                                            std::span<const std::size_t> ends) {
  Transcript out;
  const auto run = [&](auto& codec, auto&& decode, auto&& finish) {
    std::size_t start = 0;
    for (const auto end : ends) {
      auto part = wire.subspan(start, end - start);
      start = end;
      while (!part.empty()) {
        auto decoded = decode(codec, part);
        if (!decoded) return out.events.push_back(ErrorEvent(decoded.error()));
        // Without a message, the codec keeps the whole chunk.
        if (!decoded->has_value()) break;
        Require((*decoded)->consumed <= part.size(), "a codec consumed more than its input");
        AddHttp1Message(**decoded, out.events);
        // The bytes after an upgrade belong to another protocol.
        if ((*decoded)->keep_alive == nexora::Http1KeepAlive::kUpgrade) return;
        part = part.subspan((*decoded)->consumed);
      }
    }
    finish(codec);
  };
  if (to_server) {
    const auto codec = std::make_unique<nexora::Http1ServerCodec<>>();
    run(*codec, [](auto& server, auto part) { return server.DecodeRequest(part); }, [](auto&) {});
  } else {
    const auto codec = std::make_unique<nexora::Http1ClientCodec<>>();
    run(
        *codec, [](auto& client, auto part) { return client.DecodeResponse(part); },
        [&out](auto& client) {
          if (client.DecodeClosed()) return;
          const auto last = client.FinishEof();
          if (!last) return out.events.push_back(ErrorEvent(last.error()));
          if (last->has_value()) AddHttp1Message(**last, out.events);
        });
  }
  return out;
}

[[nodiscard]] inline std::vector<Case> Http1Cases() {
  std::vector<Trace> traces;
  const auto add = [&](std::string name, bool to_server, const std::string& wire, std::vector<std::string> expected) {
    Trace trace{.name = std::move(name), .to_server = to_server, .expected = std::move(expected)};
    for (std::size_t end = 0; end < wire.size();) {
      const auto start = end;
      const auto line = wire.find("\r\n", start);
      end = line == wire.npos ? wire.size() : line + 2;
      trace.Append(AsBytes(std::string_view(wire).substr(start, end - start)));
    }
    traces.push_back(std::move(trace));
  };
  const std::string large(5000, 'z');
  add("get", true, "GET /a?b=c HTTP/1.1\r\nHost: example.test\r\n\r\n",
      {"request GET http://example.test/a?b=c HTTP/1.1 keep [host=example.test]"});
  add("header_whitespace", true, "GET / HTTP/1.1\r\nHost:h\r\nX-A: \t one two \t\r\nX-Empty:\r\n\r\n",
      {"request GET http://h/ HTTP/1.1 keep [host=h] [x-a=one two] [x-empty=]"});
  add("fixed_body", true, "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\nhello\r\nbody",
      {"request POST http://h/p HTTP/1.1 keep [host=h] [content-length=11]", "body hello\r\nbody"});
  add("empty_body", true, "PUT / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
      {"request PUT http://h/ HTTP/1.1 close [host=h] [content-length=0] [connection=close]"});
  add("chunked_request", true,
      "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
      "4;name=value\r\nwiki\r\nA\r\n0123456789\r\n0\r\nX-Trailer: t\r\n\r\n",
      {"request POST http://h/ HTTP/1.1 keep [host=h] [transfer-encoding=chunked]", "body wiki0123456789",
       "trailers [x-trailer=t]"});
  add("pipeline", true,
      "GET /1 HTTP/1.1\r\nHost: h\r\n\r\nPOST /2 HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"
      "GET /3 HTTP/1.1\r\nHost: h\r\n\r\n",
      {"request GET http://h/1 HTTP/1.1 keep [host=h]", "request POST http://h/2 HTTP/1.1 keep [host=h] [content-length=3]",
       "body abc", "request GET http://h/3 HTTP/1.1 keep [host=h]"});
  add("http10_keep_alive", true, "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
      {"request GET http://localhost/ HTTP/1.0 keep [connection=keep-alive]"});
  add("websocket_upgrade", true, "GET /w HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
      {"request GET http://h/w HTTP/1.1 upgrade [host=h] [connection=Upgrade] [upgrade=websocket]"});
  add("conflicting_lengths", true, "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
      {ErrorEvent(nexora::ProtoErrorCode::kHttp1ConflictingFraming)});
  add("large_body", false, "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + large,
      {"response 200 HTTP/1.1 keep [content-length=5000]", "body " + large});
  add("chunked_response", false,
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1388\r\n" + large + "\r\n1\r\n!\r\n0\r\n\r\n",
      {"response 200 HTTP/1.1 keep [transfer-encoding=chunked]", "body " + large + "!"});
  add("until_close", false, "HTTP/1.1 200 OK\r\nServer: s\r\n\r\nuntil the peer closes",
      {"response 200 HTTP/1.1 close [server=s]", "body until the peer closes"});
  add("no_content", false, "HTTP/1.1 204 No Content\r\nX-A: 1\r\n\r\nHTTP/1.1 304 Not Modified\r\nETag: \"e\"\r\n\r\n",
      {"response 204 HTTP/1.1 keep [x-a=1]", "response 304 HTTP/1.1 keep [etag=\"e\"]"});
  add("interim_response", false,
      "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
      {"response 100 HTTP/1.1 keep", "response 103 HTTP/1.1 keep [link=x]", "response 200 HTTP/1.1 keep [content-length=2]",
       "body ok"});
  add("truncated_body", false, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort",
      {ErrorEvent(nexora::ProtoErrorCode::kIncomplete)});
  return MakeCases(std::move(traces), DecodeHttp1);
}

}  // namespace equiv
