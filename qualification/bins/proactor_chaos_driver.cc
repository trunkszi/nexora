/** @file @brief Live io_uring cases. Each run executes one case and prints its measurements as one JSON object. */
#include <charconv>
#include <optional>

#include "chaos_fuzz_detail/in_flight.hpp"
#include "chaos_fuzz_detail/large_payloads.hpp"
#include "chaos_fuzz_detail/peer_faults.hpp"
#include "chaos_fuzz_detail/shared_routes.hpp"

namespace {

constexpr std::array kMutants{std::pair{std::string_view("none"), chaos::Mutant::kNone},
                              std::pair{std::string_view("fd_leak"), chaos::Mutant::kFdLeak},
                              std::pair{std::string_view("parked_leak"), chaos::Mutant::kParkedLeak},
                              std::pair{std::string_view("timer_leak"), chaos::Mutant::kTimerLeak},
                              std::pair{std::string_view("freed_buffer_write"), chaos::Mutant::kFreedBufferWrite}};

[[nodiscard]] std::optional<chaos::Metrics> Run(std::string_view name, std::uint64_t rounds, chaos::Mutant mutant,
                                                chaos::Totals& totals) {
  using chaos::RingMode;
  if (name == "read_timeout_keeps_socket") return chaos::ReadTimeoutKeepsSocket(rounds, totals);
  // The other cases rely on AddressSanitizer and LeakSanitizer, so another build could not detect their defects.
  if (!chaos::kSanitized) return std::nullopt;
  if (name == "in_flight_event_driven") return chaos::InFlightChaos(RingMode::kEventDriven, mutant, totals).Run(rounds);
  if (name == "in_flight_sqpoll") return chaos::InFlightChaos(RingMode::kSqPoll, mutant, totals).Run(rounds);
  if (name == "shared_ring_routes") return chaos::SharedRingRoutes(rounds);
  if (name == "large_https_upload") return chaos::LargeHttpsUpload(rounds, totals);
  if (name == "large_wss_frame") return chaos::LargeWssFrame(rounds, totals);
  if (name == "peer_reset_sigpipe") return chaos::PeerReset(rounds);
  return std::nullopt;
}

}  // namespace

int main(int argc, char** argv) {
  std::uint64_t rounds = 0;
  const auto* mutant = kMutants.begin();
  if (argc == 3 || argc == 4) {
    const std::string_view count(argv[2]);
    const auto parsed = std::from_chars(count.data(), count.data() + count.size(), rounds);
    if (parsed.ec != std::errc{} || parsed.ptr != count.data() + count.size()) rounds = 0;
    if (argc == 4) mutant = std::ranges::find(kMutants, std::string_view(argv[3]), &decltype(kMutants)::value_type::first);
  }
  if (rounds == 0 || mutant == kMutants.end()) {
    std::fputs("usage: proactor_chaos_driver CASE ROUNDS [MUTANT]\n", stderr);
    return 2;
  }
  chaos::Totals totals;
  const int before = chaos::CountDescriptors();
  auto metrics = Run(argv[1], rounds, mutant->second, totals);
  if (!metrics) {
    std::fprintf(stderr, "this build has no case %s\n", argv[1]);
    return 2;
  }
  totals.CloseThread();
  const int delta = chaos::CountDescriptors() - before;
  chaos::Add(*metrics, "fd_delta", static_cast<std::uint64_t>(std::abs(delta)));
  if constexpr (chaos::kSanitized) {
    chaos::Add(*metrics, "lsan_leaks", __lsan_do_recoverable_leak_check() != 0 ? 1 : 0);
    chaos::Add(*metrics, "freed_buffer_writes", totals.freed_buffer_writes);
  }
  chaos::Add(*metrics, "parked_operations", totals.parked_operations);
  std::printf("%s}\n", metrics->c_str());
  return std::fflush(stdout) == 0 ? 0 : 1;
}
