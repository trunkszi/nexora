/** @file @brief Measurements shared by the live ring cases: descriptors, leaks, parked operations and freed buffers. */
#pragma once
#include <dirent.h>
#include <fcntl.h>
#include <sanitizer/asan_interface.h>
#include <sanitizer/lsan_interface.h>
#include <sched.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <nexora/dispatch/completion_routes.hpp>
#include <nexora/dispatch/parked_registry.hpp>
#include <source_location>
#include <span>
#include <string>
#include <string_view>
#include <uring/uring.hpp>
#include <utility>

#include "require.hpp"

namespace chaos {

#if __has_feature(address_sanitizer)
inline constexpr bool kSanitized = true;
#else
inline constexpr bool kSanitized = false;
#endif

enum class RingMode : std::uint8_t { kEventDriven, kSqPoll };

class LiveRing {
  uring::Result<uring::Proactor> ring_;

 public:
  /// Requires the features that the mode depends on, so a kernel cannot replace them with a weaker setup.
  explicit LiveRing(RingMode mode) noexcept
      : ring_(uring::Proactor::Builder()
                  .Entries(64)
                  .Mode(mode == RingMode::kSqPoll ? uring::ProactorMode::SqPoll({.thread_idle_ms = 1})
                                                  : uring::ProactorMode::EventDriven())
                  .Build()) {
    Require(ring_.has_value(), "creating the ring");
    const auto required = mode == RingMode::kSqPoll ? uring::abi::kSetupSqPoll : uring::abi::kSetupDeferTaskrun;
    Require((ring_->Backend().Params().flags & required) != 0, "the kernel did not grant the requested ring mode");
  }
  [[nodiscard]] uring::Proactor& operator*() noexcept { return *ring_; }
  [[nodiscard]] uring::Proactor* operator->() noexcept { return &*ring_; }
};

/// Runs the ring once. A ring in busy-poll mode cannot sleep in the kernel, so it yields instead.
template <typename Dispatcher>
void Step(uring::Proactor& ring, Dispatcher& dispatcher) noexcept {
  auto driven = ring.WaitCompletions(1, std::chrono::milliseconds(20), dispatcher);
  if (!driven && driven.error() == uring::UringErrorCode::kBusy) {
    driven = ring.Tick(dispatcher);
    if (driven && *driven == 0) ::sched_yield();
  }
  Require(driven || driven.error() == uring::UringErrorCode::kTimedOut, "driving the ring failed");
}

template <typename Dispatcher, typename Done>
void StepUntil(uring::Proactor& ring, Dispatcher& dispatcher, Done&& done, std::string_view what,
               std::source_location where = std::source_location::current()) noexcept {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (!done()) {
    Require(std::chrono::steady_clock::now() < deadline, what, where);
    Step(ring, dispatcher);
  }
}

template <typename Dispatcher>
void Settle(uring::Proactor& ring, Dispatcher& dispatcher,
            std::source_location where = std::source_location::current()) noexcept {
  StepUntil(ring, dispatcher, [&ring] noexcept { return ring.InFlight() == 0; }, "operations never completed", where);
}

struct SocketPair {
  int local{-1};
  int peer{-1};

  SocketPair() noexcept {
    std::array<int, 2> pair{};
    Require(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair.data()) == 0, "socketpair");
    local = pair[0];
    peer = pair[1];
  }
  SocketPair(const SocketPair&) = delete ("the pair owns the peer descriptor");
  SocketPair& operator=(const SocketPair&) = delete ("the pair owns the peer descriptor");
  ~SocketPair() noexcept { static_cast<void>(::close(peer)); }
  void SendFromPeer(std::span<const std::uint8_t> bytes) const noexcept {
    // The local end can already be closed, which is a valid outcome of a drop.
    static_cast<void>(::send(peer, bytes.data(), bytes.size(), MSG_NOSIGNAL));
  }
};

[[nodiscard]] inline bool IsOpenFd(int fd) noexcept { return ::fcntl(fd, F_GETFD) != -1; }

/// Counts the entries of /proc/self/fd without the descriptor that reads the directory.
[[nodiscard]] inline int CountDescriptors() noexcept {
  DIR* directory = ::opendir("/proc/self/fd");
  Require(directory != nullptr, "opendir /proc/self/fd");
  int count = -1;
  while (const dirent* entry = ::readdir(directory)) count += entry->d_name[0] != '.' ? 1 : 0;
  ::closedir(directory);
  return count;
}

/**
 * Detects a kernel write into a buffer that the process already freed. AddressSanitizer instruments only the process, so it
 * cannot see such a write. The quarantine of the allocator keeps the freed bytes mapped and unused for this comparison.
 */
class FreedBufferWatch {
  static constexpr std::size_t kSample = 64;
  const std::uint8_t* buffer_;
  std::array<std::uint8_t, kSample> before_{};
  bool freed_;

  [[gnu::no_sanitize("address"), gnu::noinline]] static void Copy(const volatile std::uint8_t* from,
                                                                  std::span<std::uint8_t> to) noexcept {
    for (std::size_t i = 0; i < to.size(); ++i) to[i] = from[i];
  }

  [[nodiscard]] static bool IsPoisoned(const std::uint8_t* buffer) noexcept {
    if constexpr (kSanitized) return __asan_address_is_poisoned(buffer) != 0;
    return false;
  }

 public:
  explicit FreedBufferWatch(const std::uint8_t* buffer) noexcept : buffer_(buffer), freed_(IsPoisoned(buffer)) {
    if (freed_) Copy(buffer_, before_);
  }
  [[nodiscard]] bool Freed() const noexcept { return freed_; }
  [[nodiscard]] bool Overwritten() const noexcept {
    if (!freed_) return false;
    std::array<std::uint8_t, kSample> after{};
    Copy(buffer_, after);
    return after != before_;
  }
};

/// Totals that threads add to and that the driver reports together with the measurements of the process.
struct Totals {
  std::atomic<std::uint64_t> freed_buffer_writes{0};
  std::atomic<std::uint64_t> parked_operations{0};

  /// Each thread owns its registry, so each thread that ran a ring has to report it.
  void CloseThread() noexcept { parked_operations += nexora::detail::SharedParkedRegistry().ActiveCount(); }
};

using Metrics = std::string;

inline void Add(Metrics& metrics, std::string_view name, std::uint64_t value) {
  metrics += metrics.empty() ? "{" : ", ";
  metrics += '"' + std::string(name) + "\": " + std::to_string(value);
}

/// Deterministic bytes, so that both ends of a transfer can compute the expected content.
inline void FillPattern(std::span<std::uint8_t> out, std::uint64_t seed) noexcept {
  for (auto& byte : out) {
    seed += 0x9e3779b97f4a7c15ULL;
    auto mixed = (seed ^ (seed >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    mixed = (mixed ^ (mixed >> 27U)) * 0x94d049bb133111ebULL;
    byte = static_cast<std::uint8_t>(mixed >> 56U);
  }
}

}  // namespace chaos
