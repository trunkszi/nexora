/** @file @brief Preconditions that end a run, because no case may continue after an unexpected result. */
#pragma once
#include <cstdio>
#include <cstdlib>
#include <source_location>
#include <string_view>
#include <utility>

namespace chaos {

inline void Require(bool condition, std::string_view what,
                    std::source_location where = std::source_location::current()) noexcept {
  if (condition) return;
  std::fprintf(stderr, "%s:%u: %.*s\n", where.file_name(), where.line(), static_cast<int>(what.size()), what.data());
  std::abort();
}

template <typename Outcome>
[[nodiscard]] auto Take(Outcome&& outcome, std::string_view what,
                        std::source_location where = std::source_location::current()) noexcept {
  Require(outcome.has_value(), what, where);
  return *std::forward<Outcome>(outcome);
}

}  // namespace chaos
