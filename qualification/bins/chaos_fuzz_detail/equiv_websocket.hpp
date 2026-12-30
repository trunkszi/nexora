/** @file @brief WebSocket frame streams and the decoder that turns them into events. */
#pragma once
#include <memory>
#include <nexora/websocket/codec.hpp>

#include "equiv_trace.hpp"

namespace equiv {

/// Adds frames to a stream. Frames for a server are masked, with a different key for each frame.
class WebSocketWriter {
  Trace trace_;
  std::uint32_t key_{1};

 public:
  WebSocketWriter(std::string name, bool to_server) : trace_{.name = std::move(name), .to_server = to_server} {}

  WebSocketWriter& Frame(nexora::WebSocketOpcode opcode, std::string_view payload, bool fin = true) {
    const auto size = payload.size();
    WireBytes header{static_cast<std::uint8_t>(static_cast<unsigned>(opcode) | (fin ? 0x80U : 0U))};
    const unsigned extra = size < 126 ? 0 : size < 65536 ? 2 : 8;
    const auto length = extra == 0 ? size : extra == 2 ? 126U : 127U;
    header.push_back(static_cast<std::uint8_t>(length | (trace_.to_server ? 0x80U : 0U)));
    for (unsigned i = extra; i-- > 0;) header.push_back(static_cast<std::uint8_t>(size >> (8U * i)));
    auto body = AsBytes(payload);
    WireBytes masked(body.begin(), body.end());
    if (trace_.to_server) {
      key_ = key_ * 0x01000193U + 0x9e3779b9U;
      for (unsigned i = 0; i < 4; ++i) header.push_back(static_cast<std::uint8_t>(key_ >> (8U * i)));
      for (std::size_t i = 0; i < size; ++i) masked[i] ^= static_cast<std::uint8_t>(key_ >> (8U * (i % 4)));
    }
    trace_.Append(header);
    trace_.Append(masked);
    return *this;
  }
  WebSocketWriter& Expect(std::string event) {
    trace_.expected.push_back(std::move(event));
    return *this;
  }
  [[nodiscard]] Trace Finish() { return std::move(trace_); }
};

[[nodiscard]] inline std::string MessageText(const nexora::WebSocketMessage& message) {
  const auto payload = AsText(message.payload.Span());
  switch (message.kind) {
    case nexora::WebSocketMessageKind::kText:
      return "text " + payload;
    case nexora::WebSocketMessageKind::kBinary:
      return "binary " + payload;
    case nexora::WebSocketMessageKind::kPing:
      return "ping " + payload;
    case nexora::WebSocketMessageKind::kPong:
      return "pong " + payload;
    case nexora::WebSocketMessageKind::kClose:
      return "close " + (message.close_code ? std::to_string(*message.close_code) : "none") + ' ' + payload;
  }
  Require(false, "a message of an unknown kind");
  return {};
}

[[nodiscard]] inline Transcript DecodeWebSocket(bool to_server, std::span<const std::uint8_t> wire,
                                                std::span<const std::size_t> ends) {
  using Codec = nexora::WebSocketCodec<131072>;
  Transcript out;
  const auto codec = std::make_unique<Codec>(to_server ? nexora::WebSocketRole::kServer : nexora::WebSocketRole::kClient);
  const auto drain = [&] {
    const auto pending = codec->PendingControl();
    // A client masks its replies with random keys, so only the replies of a server are reproducible.
    if (to_server) out.replies.insert(out.replies.end(), pending.begin(), pending.end());
    codec->ClearPendingControl();
  };
  std::size_t start = 0;
  for (const auto end : ends) {
    auto part = wire.subspan(start, end - start);
    start = end;
    while (!part.empty()) {
      const auto decoded = codec->DecodeMessage(part);
      drain();
      if (!decoded) {
        out.events.push_back(ErrorEvent(decoded.error()));
        return out;
      }
      Require(decoded->consumed <= part.size(), "a codec consumed more than its input");
      Require(decoded->consumed != 0, "a codec made no progress");
      part = part.subspan(decoded->consumed);
      if (decoded->message) out.events.push_back(MessageText(*decoded->message));
    }
  }
  return out;
}

[[nodiscard]] inline std::vector<Case> WebSocketCases() {
  using enum nexora::WebSocketOpcode;
  std::vector<Trace> traces;
  const auto add = [&](WebSocketWriter& writer) { traces.push_back(writer.Finish()); };
  const std::string medium(126, 'm');
  const std::string large(70000, 'l');
  add(WebSocketWriter("text", true).Frame(kText, "hello").Expect("text hello"));
  add(WebSocketWriter("empty_messages", true).Frame(kText, "").Frame(kBinary, "").Expect("text ").Expect("binary "));
  add(WebSocketWriter("length_16_bit", true).Frame(kBinary, medium).Expect("binary " + medium));
  add(WebSocketWriter("length_64_bit", true).Frame(kBinary, large).Expect("binary " + large));
  // The two halves of one UTF-8 character arrive in different frames.
  add(WebSocketWriter("fragmented_text", true)
          .Frame(kText, "\xe2\x82", false)
          .Frame(kContinuation, "\xac", false)
          .Frame(kContinuation, "")
          .Expect("text \xe2\x82\xac"));
  add(WebSocketWriter("control_between_fragments", true)
          .Frame(kBinary, "abc", false)
          .Frame(kPing, "p1")
          .Frame(kContinuation, "def")
          .Expect("ping p1")
          .Expect("binary abcdef"));
  add(WebSocketWriter("longest_ping", true).Frame(kPing, medium.substr(1)).Expect("ping " + medium.substr(1)));
  add(WebSocketWriter("pong", true).Frame(kPong, "unsolicited").Expect("pong unsolicited"));
  add(WebSocketWriter("close_with_reason", true)
          .Frame(kText, "x")
          .Frame(kClose,
                 "\x03\xe8"
                 "bye")
          .Expect("text x")
          .Expect("close 1000 bye"));
  add(WebSocketWriter("close_without_code", true).Frame(kClose, "").Expect("close none "));
  add(WebSocketWriter("invalid_utf8", true)
          .Frame(kText, "ok")
          .Frame(kText, "a\xff z")
          .Expect("text ok")
          .Expect(ErrorEvent(nexora::ProtoErrorCode::kWebSocketInvalidUtf8)));
  WebSocketWriter many("many_messages", true);
  for (unsigned i = 0; i < 40; ++i) {
    const std::string text(i, static_cast<char>('a' + i % 26));
    many.Frame(i % 2 == 0 ? kText : kBinary, text).Expect((i % 2 == 0 ? "text " : "binary ") + text);
  }
  add(many);
  add(WebSocketWriter("client_messages", false)
          .Frame(kText, "from server")
          .Frame(kBinary, medium)
          .Expect("text from server")
          .Expect("binary " + medium));
  add(WebSocketWriter("client_fragments", false)
          .Frame(kText, "one ", false)
          .Frame(kPong, "")
          .Frame(kContinuation, "two")
          .Expect("pong ")
          .Expect("text one two"));
  return MakeCases(std::move(traces), DecodeWebSocket);
}

}  // namespace equiv
