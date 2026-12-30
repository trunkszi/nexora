/** @file @brief Several owners share one ring, and every completion has to reach the owner that armed it. */
#pragma once
#include <vector>

#include "chaos_fuzz_detail/in_flight.hpp"

namespace chaos {

/// Owns the operations of one subsystem and counts every completion that it did not arm.
template <std::uint8_t Subsystem>
class TokenOwner {
  std::vector<uring::OperationKey> armed_{};
  std::uint64_t claimed_{0};
  std::uint64_t foreign_{0};

 public:
  void Arm(uring::Proactor& ring) {
    armed_.push_back(Take(ring.ArmKey(Subsystem, uring::ops::PrepareNop()), "arming an operation"));
  }
  [[nodiscard]] static bool CanRoute(std::uint8_t id) noexcept { return id == Subsystem; }
  void Dispatch(const uring::Delivery& delivery) noexcept {
    const auto own = std::ranges::find_if(armed_, [&delivery](const uring::OperationKey& key) noexcept {
      return key.token == delivery.key.token && key.ring_instance == delivery.key.ring_instance;
    });
    if (own == armed_.end()) {
      ++foreign_;
      return;
    }
    armed_.erase(own);
    ++claimed_;
  }
  [[nodiscard]] std::uint64_t Claimed() const noexcept { return claimed_; }
  /// Completions of other owners, plus own operations whose completion went elsewhere.
  [[nodiscard]] std::uint64_t Misrouted() const noexcept { return foreign_ + armed_.size(); }
};

/// Receives messages of varying length, so the completion of its sibling would report another length.
class SocketOwner {
  SocketPair pair_{};
  nexora::IoUringSocket socket_;
  std::vector<std::uint8_t> message_{};
  std::uint64_t claimed_{0};
  std::uint64_t misrouted_{0};

 public:
  SocketOwner(uring::Proactor& ring, nexora::CompletionRoutes<4>& table) noexcept
      : socket_(nexora::IoUringSocket::FromRawFd(pair_.local, nexora::SocketWord::OpenWord(), {}, {}, kSmallBuffers)) {
    Require(socket_.BindProactor(ring, table).has_value(), "binding a socket");
  }
  [[nodiscard]] nexora::CompletionRoute Route() noexcept { return RouteTo(socket_); }
  void Arm(std::uint64_t seed) noexcept {
    message_.resize(16 + seed % 16);
    FillPattern(message_, seed);
    Require(socket_.SubmitRecv(message_.size()).has_value(), "submitting a receive");
    pair_.SendFromPeer(message_);
  }
  void Check() noexcept {
    const bool own = socket_.InFlightOps() == 0 && socket_.LastRxResult() == static_cast<std::int32_t>(message_.size()) &&
                     std::ranges::equal(socket_.RxBuffer().first(message_.size()), message_);
    ++(own ? claimed_ : misrouted_);
  }
  [[nodiscard]] std::uint64_t Claimed() const noexcept { return claimed_; }
  [[nodiscard]] std::uint64_t Misrouted() const noexcept { return misrouted_; }
};

/// Forwards to the chain and counts the completions that no route accepted.
template <typename Chain>
struct CountUnrouted {
  Chain& chain;
  std::uint64_t unrouted{0};
  [[nodiscard]] bool CanRoute(std::uint8_t id) const noexcept { return chain.CanRoute(id); }
  [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery> deliveries) noexcept {
    for (const auto& delivery : deliveries) unrouted += chain.Dispatch(delivery) ? 0U : 1U;
    return {};
  }
};

[[nodiscard]] inline Metrics SharedRingRoutes(std::uint64_t completions) {
  constexpr std::uint64_t kOwners = 4;
  std::uint64_t claimed = 0;
  std::uint64_t misrouted = 0;
  for (const auto mode : {RingMode::kEventDriven, RingMode::kSqPoll}) {
    LiveRing ring(mode);
    nexora::CompletionRoutes<4> table;
    SocketOwner left(*ring, table);
    SocketOwner right(*ring, table);
    TokenOwner<7> seventh;
    TokenOwner<8> eighth;
    // The two sockets share a subsystem and tell their completions apart by token.
    auto chain = nexora::MakeCompletionRoutes(left.Route(), right.Route())
                     .Chain(nexora::CompletionRoute::Bind(seventh))
                     .Chain(nexora::CompletionRoute::Bind(eighth));
    CountUnrouted<decltype(chain)> routes{chain};
    for (std::uint64_t round = 0; round * kOwners * 2 < completions; ++round) {
      // The order alternates, so the first route is not always the owner of the first completion.
      auto& first = round % 2 == 0 ? left : right;
      auto& second = round % 2 == 0 ? right : left;
      first.Arm(round * 2);
      seventh.Arm(*ring);
      second.Arm(round * 2 + 1);
      eighth.Arm(*ring);
      Settle(*ring, routes);
      left.Check();
      right.Check();
    }
    claimed += left.Claimed() + right.Claimed() + seventh.Claimed() + eighth.Claimed();
    misrouted += left.Misrouted() + right.Misrouted() + seventh.Misrouted() + eighth.Misrouted() + routes.unrouted;
    Require(ring->ShutdownWith(routes, std::chrono::seconds(5)).has_value(), "the ring did not shut down");
  }
  Metrics metrics;
  Add(metrics, "owners", kOwners);
  Add(metrics, "completions", claimed);
  Add(metrics, "misrouted_completions", misrouted);
  return metrics;
}

}  // namespace chaos
