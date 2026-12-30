// Decodes the input as WebSocket frames in both roles, and sends every decoded message to a peer.
#include "chaos_fuzz_detail/equiv_websocket.hpp"
#include "fuzz_input.hpp"

namespace {
using Codec = nexora::WebSocketCodec<>;

void ForwardMessages(nexora::WebSocketRole role, std::span<const std::uint8_t> input) {
  const auto receiver = std::make_unique<Codec>(role);
  const auto sender = std::make_unique<Codec>(role);
  const auto peer = std::make_unique<Codec>(role == nexora::WebSocketRole::kClient ? nexora::WebSocketRole::kServer
                                                                                   : nexora::WebSocketRole::kClient);
  while (!input.empty()) {
    const auto decoded = receiver->DecodeMessage(input);
    if (!decoded) return;
    input = input.subspan(decoded->consumed);
    if (!decoded->message) continue;
    const auto encoded = sender->EncodeMessage(*decoded->message);
    fuzz::Require(encoded.has_value(), "a decoded message is not encodable");
    const auto received = peer->DecodeMessage(encoded->ReadableSpan());
    fuzz::Require(received && received->message && received->consumed == encoded->Size(), "an encoded message is incomplete");
    fuzz::Require(equiv::MessageText(*received->message) == equiv::MessageText(*decoded->message),
                  "the encoder changed a message");
    // Nothing may follow a Close frame.
    if (decoded->message->kind == nexora::WebSocketMessageKind::kClose) return;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::span input(data, size);
  for (const bool to_server : {true, false}) {
    fuzz::RequireSameEvents(equiv::DecodeWebSocket, to_server, input);
    ForwardMessages(to_server ? nexora::WebSocketRole::kServer : nexora::WebSocketRole::kClient, input);
  }
  return 0;
}
