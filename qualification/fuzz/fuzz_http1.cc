// Decodes the input as HTTP/1 requests and as responses, and sends every decoded request through the encoder again.
#include "chaos_fuzz_detail/equiv_http1.hpp"
#include "fuzz_input.hpp"

namespace {

void ReencodeRequest(std::span<const std::uint8_t> input) {
  const auto server = std::make_unique<nexora::Http1ServerCodec<>>();
  const auto decoded = server->DecodeRequest(input);
  if (!decoded || !decoded->has_value()) return;
  const auto& request = (*decoded)->message;
  const auto client = std::make_unique<nexora::Http1ClientCodec<>>();
  const auto encoded = client->EncodeRequest(request);
  // The encoder may reject a request, but it must not produce a message with another meaning.
  if (!encoded) return;
  const auto peer = std::make_unique<nexora::Http1ServerCodec<>>();
  const auto again = peer->DecodeRequest(encoded->ReadableSpan());
  equiv::Require(again && again->has_value(), "an encoded request is not a complete request");
  equiv::Require((*again)->consumed == encoded->Size(), "an encoded request contains more than one message");
  equiv::Require((*again)->message.method == request.method, "the encoder changed the method");
  equiv::Require((*again)->message.body == request.body, "the encoder changed the body");
  equiv::Require((*again)->message.uri.PathAndQuery() == request.uri.PathAndQuery(), "the encoder changed the target");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::span input(data, size);
  fuzz::RequireSameEvents(equiv::DecodeHttp1, true, input);
  fuzz::RequireSameEvents(equiv::DecodeHttp1, false, input);
  ReencodeRequest(input);
  return 0;
}
