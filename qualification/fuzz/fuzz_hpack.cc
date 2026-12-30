// Decodes the input as two header blocks that share one dynamic table, and encodes the decoded fields again.
#include <array>
#include <memory>
#include <nexora/http2/hpack.hpp>

#include "fuzz_input.hpp"

namespace {
using Fields = std::array<nexora::HeaderField, 80>;

struct Endpoint {
  nexora::HpackEncoder encoder{};
  nexora::HpackDecoder decoder{};
  Fields fields{};
  std::array<std::uint8_t, 65536> block{};
};

void RequireRoundTrip(Endpoint& peer, std::span<const nexora::HeaderField> fields) {
  const auto encoded = peer.encoder.Encode(fields, peer.block);
  if (!encoded) return;
  fuzz::Require(*encoded <= peer.block.size(), "the encoder overran its buffer");
  const auto decoded = peer.decoder.Decode(std::span(peer.block).first(*encoded), peer.fields);
  fuzz::Require(decoded && *decoded == fields.size(), "an encoded block is not decodable");
  fuzz::Require(std::ranges::equal(std::span(peer.fields).first(*decoded), fields), "the encoder changed a field");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) return 0;
  // The first byte gives the length of the first block.
  auto rest = std::span(data, size).subspan(1);
  const auto split = std::min<std::size_t>(data[0], rest.size());
  const auto decoder = std::make_unique<nexora::HpackDecoder>();
  const auto fields = std::make_unique<Fields>();
  const auto peer = std::make_unique<Endpoint>();
  for (const auto block : {rest.first(split), rest.subspan(split)}) {
    const auto count = decoder->Decode(block, *fields);
    if (!count) break;
    fuzz::Require(*count <= fields->size(), "the decoder overran its fields");
    RequireRoundTrip(*peer, std::span(*fields).first(*count));
  }
  return 0;
}
