/** @file @brief Valid input streams, the plans that split them into chunks, and the events that every plan must produce. */
#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <nexora/error/runtime_error.hpp>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "require.hpp"

namespace equiv {
using chaos::Require;
using chaos::Take;
using WireBytes = std::vector<std::uint8_t>;

[[nodiscard]] inline std::span<const std::uint8_t> AsBytes(std::string_view text) noexcept {
  return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}
[[nodiscard]] inline std::string AsText(std::span<const std::uint8_t> bytes) {
  return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}
[[nodiscard]] inline std::string ErrorEvent(const nexora::Error& error) {
  return "error " + std::to_string(static_cast<unsigned>(error.domain)) + ':' + std::to_string(error.code);
}
[[nodiscard]] inline std::string ErrorEvent(nexora::ProtoErrorCode code) { return ErrorEvent(nexora::Error::FromProto(code)); }

/// One input stream with the offsets at which its headers and payloads end.
struct Trace {
  std::string name;
  bool to_server{true};
  WireBytes wire{};
  std::vector<std::size_t> boundaries{};
  std::vector<std::string> expected{};

  void Append(std::span<const std::uint8_t> bytes) {
    wire.insert(wire.end(), bytes.begin(), bytes.end());
    boundaries.push_back(wire.size());
  }
};

/// Everything that a caller can observe while a decoder consumes one stream.
struct Transcript {
  std::vector<std::string> events{};
  WireBytes replies{};
  bool operator==(const Transcript&) const = default;
};

enum class ChunkPlan : std::uint8_t { kWhole, kOne, kTwo, kHeaderBoundary, kSeededRandom };
inline constexpr std::array kChunkPlans{ChunkPlan::kWhole, ChunkPlan::kOne, ChunkPlan::kTwo, ChunkPlan::kHeaderBoundary,
                                        ChunkPlan::kSeededRandom};

[[nodiscard]] constexpr std::string_view Name(ChunkPlan plan) noexcept {
  constexpr std::array<std::string_view, kChunkPlans.size()> names{"whole", "1", "2", "header_boundary", "seeded_random"};
  return names[static_cast<std::size_t>(plan)];
}

/// The end offset of each chunk. The last one is always the end of the stream.
[[nodiscard]] inline std::vector<std::size_t> ChunkEnds(ChunkPlan plan, std::size_t size,
                                                        std::span<const std::size_t> boundaries, std::uint64_t seed) {
  std::vector<std::size_t> ends;
  if (plan == ChunkPlan::kHeaderBoundary) {
    // An empty payload repeats the offset of its header.
    for (const auto end : boundaries)
      if (end != 0 && (ends.empty() || end > ends.back())) ends.push_back(end);
  } else {
    std::mt19937_64 random(seed);
    for (std::size_t end = 0; end < size;) {
      std::size_t length = size;
      if (plan == ChunkPlan::kOne) length = 1;
      if (plan == ChunkPlan::kTwo) length = 2;
      // Short chunks split headers, and long chunks span several frames.
      if (plan == ChunkPlan::kSeededRandom) length = 1 + random() % (random() % 2 == 0 ? 8 : 1024);
      end = std::min(size, end + length);
      ends.push_back(end);
    }
  }
  if (ends.empty() || ends.back() != size) ends.push_back(size);
  return ends;
}

/// A stream that can be decoded under any plan. A corrupted run changes the first byte of its first chunk.
struct Case {
  std::string name;
  std::vector<std::string> expected;
  std::function<Transcript(ChunkPlan plan, std::uint64_t seed, bool corrupted)> decode;
};

using Decoder = Transcript (*)(bool to_server, std::span<const std::uint8_t> wire, std::span<const std::size_t> ends);

[[nodiscard]] inline std::vector<Case> MakeCases(std::vector<Trace> traces, Decoder decoder) {
  std::vector<Case> cases;
  for (auto& trace : traces) {
    auto name = trace.name;
    auto expected = trace.expected;
    cases.push_back({.name = std::move(name),
                     .expected = std::move(expected),
                     .decode = [trace = std::move(trace), decoder](ChunkPlan plan, std::uint64_t seed, bool corrupted) {
                       auto wire = trace.wire;
                       if (corrupted) wire.front() ^= 1U;
                       return decoder(trace.to_server, wire, ChunkEnds(plan, wire.size(), trace.boundaries, seed));
                     }});
  }
  return cases;
}

}  // namespace equiv
