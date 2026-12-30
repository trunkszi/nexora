/** @file @brief Runs every stream under every chunk plan and counts the streams whose events depend on the plan. */
#pragma once
#include <algorithm>
#include <cstdint>
#include <span>
#include <string>

#include "equiv_trace.hpp"

namespace equiv {

struct Comparison {
  std::uint64_t inputs{0};
  std::uint64_t mismatches{0};
  std::uint64_t decodes{0};
  std::string first{};
};

[[nodiscard]] inline std::string Difference(const Transcript& actual, const Transcript& wanted) {
  const auto [a, b] = std::ranges::mismatch(actual.events, wanted.events);
  if (a == actual.events.end() && b == wanted.events.end()) return "the replies differ";
  const auto text = [](const auto& events, auto it) {
    return it == events.end() ? std::string("nothing") : '"' + it->substr(0, 120) + '"';
  };
  return "event " + std::to_string(a - actual.events.begin()) + " is " + text(actual.events, a) + " instead of " +
         text(wanted.events, b);
}

/// Compares each run with the expected events, and the replies with those of the first plan.
[[nodiscard]] inline Comparison Compare(std::span<const Case> cases, std::uint64_t seeds, bool corrupted) {
  Comparison result;
  for (const auto& input : cases) {
    ++result.inputs;
    bool diverged = false;
    Transcript wanted{.events = input.expected};
    for (const auto plan : kChunkPlans) {
      const bool damaged = corrupted && plan == ChunkPlan::kTwo;
      for (std::uint64_t seed = 0; seed < (plan == ChunkPlan::kSeededRandom ? seeds : 1); ++seed) {
        const auto actual = input.decode(plan, seed, damaged);
        ++result.decodes;
        if (plan == ChunkPlan::kWhole) wanted.replies = actual.replies;
        if (actual == wanted) continue;
        if (result.first.empty())
          result.first = input.name + " in chunks of plan " + std::string(Name(plan)) + ", seed " + std::to_string(seed) +
                         ": " + Difference(actual, wanted);
        diverged = true;
      }
    }
    result.mismatches += diverged ? 1U : 0U;
  }
  return result;
}

}  // namespace equiv
