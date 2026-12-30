/** @file @brief Helpers for inputs whose result must not depend on how the network splits them. */
#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "chaos_fuzz_detail/equiv_trace.hpp"

namespace fuzz {
using equiv::Require;

/// Requires the same events and replies for the whole input and for short chunks. The input size selects the chunk size.
template <typename Decoder>
void RequireSameEvents(Decoder&& decode, bool to_server, std::span<const std::uint8_t> input) {
  const auto whole = decode(to_server, input, std::vector<std::size_t>{input.size()});
  const auto step = 1 + input.size() % 7;
  std::vector<std::size_t> ends;
  for (auto end = step; end < input.size(); end += step) ends.push_back(end);
  ends.push_back(input.size());
  Require(decode(to_server, input, ends) == whole, "the events depend on the chunk size");
}

}  // namespace fuzz
