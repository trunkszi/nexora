// Feeds the input as frames to both roles of a connection, and lets a server answer every request it receives.
#include "chaos_fuzz_detail/equiv_http2.hpp"
#include "fuzz_input.hpp"

namespace {
constexpr std::array<std::uint8_t, 9> kEmptySettings{0, 0, 0, 4, 0, 0, 0, 0, 0};

/// Prepends the constant start of a connection, which spends the whole input on frames.
[[nodiscard]] equiv::WireBytes WithPreamble(bool to_server, std::span<const std::uint8_t> frames) {
  equiv::WireBytes wire;
  if (to_server) wire.assign(nexora::kHttp2ClientPreface.begin(), nexora::kHttp2ClientPreface.end());
  wire.insert(wire.end(), kEmptySettings.begin(), kEmptySettings.end());
  wire.insert(wire.end(), frames.begin(), frames.end());
  return wire;
}

void AnswerRequests(std::span<const std::uint8_t> wire) {
  equiv::Transcript out;
  const auto connection = equiv::OpenHttp2(true);
  equiv::DriveHttp2(*connection, wire, std::array{wire.size()}, out, [&](const nexora::Http2Event& event) {
    using enum nexora::Http2Event::Kind;
    if (event.kind != kMessageComplete) return;
    // The peer can reset a stream or shrink its window before the answer, so the submissions may fail.
    if (!connection->SubmitResponseHeaders(event.stream_id, nexora::StatusCode{200}, {}, false)) return;
    const auto sent = connection->SubmitData(event.stream_id, event.Payload(), true);
    equiv::Require(!sent || *sent <= event.Payload().size(), "a connection sent more data than it received");
  });
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  for (const bool to_server : {true, false}) {
    const auto wire = WithPreamble(to_server, std::span(data, size));
    fuzz::RequireSameEvents(equiv::DecodeHttp2, to_server, wire);
    if (to_server) AnswerRequests(wire);
  }
  return 0;
}
