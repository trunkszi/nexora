/** @file @brief Chunk equivalence, allocation failures and concurrent instances. Each run executes one case and prints JSON. */
#include <charconv>

#include "chaos_fuzz_detail/allocation_faults.hpp"
#include "chaos_fuzz_detail/concurrent_runtime.hpp"
#include "chaos_fuzz_detail/equivalence.hpp"

namespace {
using chaos::Add;
using chaos::Metrics;

struct Protocol {
  std::string_view name;
  std::vector<equiv::Case> (*cases)();
};
constexpr std::array kProtocols{Protocol{"equiv_http1", equiv::Http1Cases}, Protocol{"equiv_http2", equiv::Http2Cases},
                                Protocol{"equiv_websocket", equiv::WebSocketCases}, Protocol{"equiv_tls", equiv::TlsCases}};

[[nodiscard]] Metrics Equivalence(const Protocol& protocol, std::uint64_t seeds, bool corrupted) {
  const auto cases = protocol.cases();
  const auto result = equiv::Compare(cases, seeds, corrupted);
  if (!result.first.empty()) std::fprintf(stderr, "%s\n", result.first.c_str());
  Metrics metrics;
  Add(metrics, "inputs", result.inputs);
  Add(metrics, "plans", equiv::kChunkPlans.size());
  Add(metrics, "decodes", result.decodes);
  Add(metrics, "mismatches", result.mismatches);
  return metrics;
}

[[nodiscard]] Metrics AllocationFailures(std::uint64_t failures) {
  const auto report = oom::InjectFailures(failures);
  Metrics metrics;
  Add(metrics, "paths", report.paths);
  Add(metrics, "injected_failures", report.counts.injected);
  Add(metrics, "unreported_failures", report.counts.unreported);
  Add(metrics, "leaked_operations", report.counts.leaked);
  Add(metrics, "aborts", report.aborts);
  return metrics;
}

[[nodiscard]] Metrics ConcurrentInstances(std::uint64_t rounds, bool race) {
  constexpr std::size_t kThreads = 4;
  Metrics metrics;
  Add(metrics, "threads", kThreads);
  Add(metrics, "rounds", chaos::RunConcurrently(kThreads, rounds, race));
  return metrics;
}

[[nodiscard]] Metrics Run(std::string_view name, std::uint64_t count, std::string_view defect) {
  // Only the ThreadSanitizer build detects races, and only the other builds inject allocation failures.
  if (name == "injected_oom" && defect.empty() && oom::kCanInject) return AllocationFailures(count);
  if (name == "tsan_runtime" && (defect.empty() || defect == "data_race") && !oom::kCanInject)
    return ConcurrentInstances(count, !defect.empty());
  const auto protocol = std::ranges::find(kProtocols, name, &Protocol::name);
  if (protocol != kProtocols.end() && (defect.empty() || defect == "corrupt_chunk"))
    return Equivalence(*protocol, count, !defect.empty());
  return {};
}

}  // namespace

int main(int argc, char** argv) {
  Metrics metrics;
  if (argc == 3 || argc == 4) {
    std::uint64_t count = 0;
    const std::string_view text(argv[2]);
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), count);
    if (parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() && count != 0)
      metrics = Run(argv[1], count, argc == 4 ? argv[3] : "");
  }
  if (metrics.empty()) {
    std::fputs("usage: equiv_oom_driver CASE COUNT [DEFECT], where this build must support CASE\n", stderr);
    return 2;
  }
  std::printf("%s}\n", metrics.c_str());
  return std::fflush(stdout) == 0 ? 0 : 1;
}
