#pragma once
#include <dirent.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <source_location>
#include <span>
#include <string_view>

namespace workload {
inline void Check(bool ok, std::source_location at = std::source_location::current()) {
  if (!ok) {
    std::fprintf(stderr, "Failed at %s:%u\n", at.function_name(), at.line());
    std::exit(1);
  }
}
inline int Descriptors() {
  auto* d = opendir("/proc/self/fd");
  Check(d != nullptr);
  int count = 0;
  while (readdir(d)) ++count;
  Check(closedir(d) == 0);
  return count;
}
inline auto BytesOf(std::string_view s) {
  return std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
}
}  // namespace workload
