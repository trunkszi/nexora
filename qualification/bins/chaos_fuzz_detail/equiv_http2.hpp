/** @file @brief HTTP/2 frame streams and the connection driver that turns them into events. */
#pragma once
#include <memory>
#include <nexora/http2/connection.hpp>
#include <utility>

#include "equiv_http1.hpp"
#include "equiv_trace.hpp"

namespace equiv {

[[nodiscard]] inline std::string EventText(const nexora::Http2Event& event, bool to_server) {
  using enum nexora::Http2Event::Kind;
  const auto stream = std::to_string(event.stream_id);
  const std::string end = event.end_stream ? " end" : "";
  switch (event.kind) {
    case kHeaders:
      if (!to_server) return "headers " + stream + ' ' + std::to_string(event.status.AsU16()) + FieldText(event.headers) + end;
      return "headers " + stream + ' ' + std::string(nexora::MethodAsStr(event.method)) + ' ' +
             std::string(event.scheme.View()) + "://" + std::string(event.authority.View()) + std::string(event.path.View()) +
             FieldText(event.headers) + end;
    case kData:
      return "data " + stream + ' ' + AsText(event.Payload()) + end;
    case kTrailers:
      return "trailers " + stream + FieldText(event.headers) + end;
    case kMessageComplete:
      return "complete " + stream + ' ' + AsText(event.Payload());
    case kStreamReset:
      return "reset " + stream + ' ' + std::to_string(std::to_underlying(event.error_code));
    case kWindowUpdate:
      return "window " + stream;
    case kSettingsAck:
      return "settings acknowledged";
    case kPingAck:
      return "ping acknowledged";
    case kGoaway:
      return "goaway " + std::to_string(event.last_stream_id) + ' ' + std::to_string(std::to_underlying(event.error_code));
    case kNone:
      break;
  }
  Require(false, "an event of an unknown kind");
  return {};
}

/// Creates a connection. A client first opens three streams, so that the peer can answer them.
[[nodiscard]] inline std::unique_ptr<nexora::Http2Connection> OpenHttp2(bool to_server) {
  auto connection =
      std::make_unique<nexora::Http2Connection>(to_server ? nexora::Http2Role::kServer : nexora::Http2Role::kClient);
  Require(connection->InitiateHandshake().has_value(), "starting a connection");
  for (int i = 0; !to_server && i < 3; ++i) {
    const auto stream = Take(connection->OpenStream(), "opening a stream");
    Require(connection->SubmitRequestHeaders(stream, nexora::Method::kGet, "https", "h", "/", {}, true).has_value(),
            "sending a request");
  }
  return connection;
}

/// Feeds each chunk. The visitor receives every event, and the replies go to the transcript before the next chunk.
template <typename Visitor>
void DriveHttp2(nexora::Http2Connection& connection, std::span<const std::uint8_t> wire, std::span<const std::size_t> ends,
                Transcript& out, Visitor&& visit) {
  const auto drain = [&] {
    std::size_t events = 0;
    while (auto event = connection.PollEvent()) {
      visit(*event);
      ++events;
    }
    std::size_t bytes = 0;
    while (!connection.PendingOutput().empty()) {
      const auto pending = connection.PendingOutput();
      out.replies.insert(out.replies.end(), pending.begin(), pending.end());
      bytes += pending.size();
      connection.ConsumeOutput(pending.size());
    }
    return events + bytes;
  };
  drain();
  std::size_t start = 0;
  for (const auto end : ends) {
    auto part = wire.subspan(start, end - start);
    start = end;
    for (bool paused = false; !part.empty() || paused;) {
      const auto read = connection.FeedBytes(part);
      Require(read.consumed <= part.size(), "a connection consumed more than its input");
      const auto drained = drain();
      if (!read.ok) return out.events.push_back(ErrorEvent(read.failure));
      Require(read.consumed + drained != 0, "a connection made no progress");
      part = part.subspan(read.consumed);
      paused = read.paused;
    }
  }
}

[[nodiscard]] inline Transcript DecodeHttp2(bool to_server, std::span<const std::uint8_t> wire,
                                            std::span<const std::size_t> ends) {
  Transcript out;
  const auto connection = OpenHttp2(to_server);
  DriveHttp2(*connection, wire, ends, out,
             [&](const nexora::Http2Event& event) { out.events.push_back(EventText(event, to_server)); });
  return out;
}

/// Adds frames to a stream that starts with everything the peer must send first.
class Http2Writer {
  Trace trace_;

 public:
  Http2Writer(std::string name, bool to_server, std::string_view settings = {})
      : trace_{.name = std::move(name), .to_server = to_server} {
    if (to_server) trace_.Append(nexora::kHttp2ClientPreface);
    Frame(nexora::Http2FrameType::kSettings, 0, 0, settings);
  }
  Http2Writer& Frame(nexora::Http2FrameType type, std::uint8_t flags, std::uint32_t stream, std::string_view payload) {
    std::array<std::uint8_t, nexora::kHttp2FrameHeaderSize> header{};
    nexora::EncodeFrameHeader(
        {.length = static_cast<std::uint32_t>(payload.size()), .type = type, .flags = flags, .stream_id = stream}, header);
    trace_.Append(header);
    trace_.Append(AsBytes(payload));
    return *this;
  }
  Http2Writer& Expect(std::string event) {
    trace_.expected.push_back(std::move(event));
    return *this;
  }
  [[nodiscard]] Trace Finish() { return std::move(trace_); }
};

[[nodiscard]] inline std::vector<Case> Http2Cases() {
  using enum nexora::Http2FrameType;
  using namespace std::string_literals;
  constexpr std::uint8_t kEnd = 0x1, kEndHeaders = 0x4, kPadded = 0x8, kPriorityFlag = 0x20;
  // The request examples of RFC 7541, C.3.1, C.3.2 and C.4.1. The first one fills the dynamic table for the second.
  const auto get =
      "\x82\x86\x84\x41\x0f"
      "www.example.com"s;
  const auto get_again =
      "\x82\x86\x84\xbe\x58\x08"
      "no-cache"s;
  const auto get_huffman = "\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff"s;
  const auto post =
      "\x83\x86\x84\x41\x0f"
      "www.example.com"s;
  const std::string get_event = " GET http://www.example.com/";
  const std::string post_event = "headers 1 POST http://www.example.com/";
  const std::string large(16384, 'd');
  std::vector<Trace> traces;
  const auto add = [&](Http2Writer& writer) { traces.push_back(writer.Finish()); };

  add(Http2Writer("get", true)
          .Frame(kHeaders, kEnd | kEndHeaders, 1, get)
          .Expect("headers 1" + get_event + " end")
          .Expect("complete 1 "));
  add(Http2Writer("huffman", true)
          .Frame(kHeaders, kEnd | kEndHeaders, 1, get_huffman)
          .Expect("headers 1" + get_event + " end")
          .Expect("complete 1 "));
  add(Http2Writer("dynamic_table", true)
          .Frame(kHeaders, kEnd | kEndHeaders, 1, get)
          .Frame(kHeaders, kEnd | kEndHeaders, 3, get_again)
          .Expect("headers 1" + get_event + " end")
          .Expect("complete 1 ")
          .Expect("headers 3" + get_event + " [cache-control=no-cache] end")
          .Expect("complete 3 "));
  add(Http2Writer("body", true)
          .Frame(kHeaders, kEndHeaders, 1, post)
          .Frame(kData, 0, 1, "first")
          .Frame(kData, kEnd, 1, "second")
          .Expect(post_event)
          .Expect("data 1 first")
          .Expect("data 1 second end")
          .Expect("complete 1 firstsecond"));
  add(Http2Writer("largest_frame", true)
          .Frame(kHeaders, kEndHeaders, 1, post)
          .Frame(kData, kEnd, 1, large)
          .Expect(post_event)
          .Expect("data 1 " + large + " end")
          .Expect("complete 1 " + large));
  add(Http2Writer("continuation", true)
          .Frame(kHeaders, kEnd, 1, get.substr(0, 7))
          .Frame(kContinuation, 0, 1, get.substr(7, 1))
          .Frame(kContinuation, kEndHeaders, 1, get.substr(8))
          .Expect("headers 1" + get_event + " end")
          .Expect("complete 1 "));
  add(Http2Writer("padding_and_priority", true)
          .Frame(kHeaders, kEndHeaders | kPadded | kPriorityFlag, 1, "\x03\0\0\0\0\x0f"s + post + "\0\0\0"s)
          .Frame(kData, kEnd | kPadded, 1,
                 "\x02"
                 "pad\0\0"s)
          .Expect(post_event)
          .Expect("data 1 pad end")
          .Expect("complete 1 pad"));
  add(Http2Writer("interleaved_streams", true)
          .Frame(kHeaders, kEndHeaders, 1, post)
          .Frame(kHeaders, kEndHeaders, 3, "\x83\x86\x84\xbe"s)
          .Frame(kData, 0, 3, "3a")
          .Frame(kData, kEnd, 1, "1a")
          .Frame(kData, kEnd, 3, "3b")
          .Expect(post_event)
          .Expect("headers 3 POST http://www.example.com/")
          .Expect("data 3 3a")
          .Expect("data 1 1a end")
          .Expect("complete 1 1a")
          .Expect("data 3 3b end")
          .Expect("complete 3 3a3b"));
  add(Http2Writer("ping_and_window", true)
          .Frame(kPing, 0, 0, "12345678")
          .Frame(kWindowUpdate, 0, 0, "\0\0\x10\0"s)
          .Frame(kHeaders, kEnd | kEndHeaders, 1, get)
          .Frame(kPing, 0, 0, "abcdefgh")
          .Expect("window 0")
          .Expect("headers 1" + get_event + " end")
          .Expect("complete 1 "));
  add(Http2Writer("settings", true, "\0\x03\0\0\0\x64\0\x04\0\x01\0\0"s)
          .Frame(kSettings, 0, 0, "\0\x05\0\0\x40\0"s)
          .Frame(kSettings, kEnd, 0, "")
          .Frame(kHeaders, kEnd | kEndHeaders, 1, get)
          .Expect("settings acknowledged")
          .Expect("headers 1" + get_event + " end")
          .Expect("complete 1 "));
  add(Http2Writer("trailers", true)
          .Frame(kHeaders, kEndHeaders, 1, post)
          .Frame(kData, 0, 1, "x")
          .Frame(kHeaders, kEnd | kEndHeaders, 1,
                 "\0\x03"
                 "sum"
                 "\x01"
                 "7"s)
          .Expect(post_event)
          .Expect("data 1 x")
          .Expect("trailers 1 [sum=7] end")
          .Expect("complete 1 x"));
  add(Http2Writer("stream_reset", true)
          .Frame(kHeaders, kEndHeaders, 1, post)
          .Frame(kRstStream, 0, 1, "\0\0\0\x08"s)
          .Expect(post_event)
          .Expect("reset 1 8"));
  add(Http2Writer("unknown_frame_type", true)
          .Frame(static_cast<nexora::Http2FrameType>(0x42), 0xff, 0, "ignored")
          .Frame(kHeaders, kEnd | kEndHeaders, 1, get)
          .Expect("headers 1" + get_event + " end")
          .Expect("complete 1 "));
  add(Http2Writer("data_on_idle_stream", true)
          .Frame(kHeaders, kEnd | kEndHeaders, 1, get)
          .Frame(kData, kEnd, 5, "x")
          .Expect("headers 1" + get_event + " end")
          .Expect("complete 1 ")
          .Expect(ErrorEvent(nexora::ProtoErrorCode::kHttp2ProtocolError)));
  add(Http2Writer("response", false)
          .Frame(kHeaders, kEndHeaders, 1,
                 "\x88\x5c\x01"
                 "4"s)
          .Frame(kData, 0, 1, "ab")
          .Frame(kData, kEnd, 1, "cd")
          .Expect("headers 1 200 [content-length=4]")
          .Expect("data 1 ab")
          .Expect("data 1 cd end")
          .Expect("complete 1 abcd"));
  add(Http2Writer("goaway", false)
          .Frame(kHeaders, kEnd | kEndHeaders, 1, "\x89"s)
          .Frame(kGoaway, 0, 0, "\0\0\0\x01\0\0\0\0"s)
          .Expect("headers 1 204 end")
          .Expect("complete 1 ")
          .Expect("goaway 1 0")
          // The peer never processed the streams above its last one, so both end with REFUSED_STREAM.
          .Expect("reset 3 7")
          .Expect("reset 5 7"));
  return MakeCases(std::move(traces), DecodeHttp2);
}

}  // namespace equiv
