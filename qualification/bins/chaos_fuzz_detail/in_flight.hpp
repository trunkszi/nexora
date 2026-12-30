/** @file @brief Cancels, times out and drops operations that the kernel still holds. */
#pragma once
#include <memory>
#include <nexora/socket/uring_socket.hpp>
#include <nexora/transport/detail/uring_transport.hpp>
#include <optional>

#include "chaos_fuzz_detail/probe.hpp"

namespace chaos {

/// One deliberate defect. Every other run uses kNone.
enum class Mutant : std::uint8_t { kNone, kFdLeak, kParkedLeak, kTimerLeak, kFreedBufferWrite };

inline constexpr std::uint8_t kTriggerSubsystem = 9;
inline constexpr std::uint8_t kTimerSubsystem = 10;
inline constexpr nexora::SocketConfig kSmallBuffers{.rx_buffer_capacity = 4096, .tx_buffer_capacity = 4096};
inline constexpr std::array<std::uint8_t, 64> kLateBytes = [] consteval {
  std::array<std::uint8_t, 64> bytes{};
  bytes.fill(0xa5);
  return bytes;
}();

using SocketHandler = nexora::Result<bool> (nexora::IoUringSocket::*)(const uring::Delivery&) noexcept;
inline constexpr SocketHandler kOnDelivery = static_cast<SocketHandler>(&nexora::IoUringSocket::OnCompletion);

[[nodiscard]] inline nexora::CompletionRoute RouteTo(nexora::IoUringSocket& socket) noexcept {
  return nexora::CompletionRoute::BindClaiming<nexora::kSocketSubsystemId, nexora::IoUringSocket, kOnDelivery>(&socket);
}

/// Runs an action inside a completion callback, where the ring rejects a nested drive.
template <typename Action>
struct InCallback {
  Action action;
  bool ran{false};
  [[nodiscard]] static bool CanRoute(std::uint8_t id) noexcept { return id == kTriggerSubsystem; }
  [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery> deliveries) noexcept {
    for (const auto& delivery : deliveries) {
      Require(CanRoute(uring::Subsystem(delivery.completion.token)), "another completion arrived with the trigger");
      action();
      ran = true;
    }
    return {};
  }
};

template <typename Action>
void RunInCallback(uring::Proactor& ring, Action action) noexcept {
  Require(ring.Arm(kTriggerSubsystem, uring::ops::PrepareNop()).has_value(), "arming the trigger");
  InCallback<Action> callback{std::move(action)};
  StepUntil(ring, callback, [&callback] noexcept { return callback.ran; }, "the trigger never completed");
}

class InFlightChaos {
  using Routes = nexora::CompletionRoutes<8>;
  struct TimerSlot {
    uring::abi::KernelTimespec after{.tv_sec = 0, .tv_nsec = 200'000};
    uring::UserDataToken token{};
  };

  RingMode mode_;
  Mutant mutant_;
  Totals& totals_;
  std::optional<LiveRing> ring_{};
  std::optional<Routes> routes_{};
  std::unique_ptr<TimerSlot> timer_{};
  std::uint64_t timers_{0};

  void OnTimer(const uring::Delivery& delivery) noexcept {
    Require(timer_ && delivery.completion.token == timer_->token && delivery.completion.result == -ETIME,
            "a timer completed with an unexpected token or result");
    if (std::exchange(mutant_, mutant_ == Mutant::kTimerLeak ? Mutant::kNone : mutant_) == Mutant::kTimerLeak) {
      static_cast<void>(timer_.release());
    }
    timer_.reset();
    ++timers_;
  }
  [[nodiscard]] uring::Proactor& Ring() noexcept { return **ring_; }
  void Open() noexcept {
    ring_.emplace(mode_);
    routes_.emplace();
    Require(
        routes_->Register(nexora::CompletionRoute::BindMethod<kTimerSubsystem, InFlightChaos, &InFlightChaos::OnTimer>(this))
            .has_value(),
        "registering the timer route");
  }
  void Shut() noexcept {
    Settle(Ring(), *routes_);
    Require(routes_->Quarantine().ActiveCount() == 0, "the quarantine kept a completed operation");
    Require(Ring().ShutdownWith(*routes_, std::chrono::seconds(5)).has_value(), "the ring did not shut down");
    ring_.reset();
    routes_.reset();
  }
  /// Cancels a receive in the kernel and expects exactly one completion that reports the cancellation.
  void Cancel() noexcept {
    const SocketPair pair;
    auto socket = nexora::IoUringSocket::FromRawFd(pair.local, nexora::SocketWord::OpenWord(), {}, {}, kSmallBuffers);
    Require(socket.BindProactor(Ring(), *routes_).has_value() && routes_->Register(RouteTo(socket)).has_value(), "binding");
    Require(socket.SubmitRecv().has_value(), "submitting a receive");
    Submit();
    Require(socket.InFlightOps() == 1, "the receive completed without data");
    Require(socket.SubmitCancel().has_value(), "requesting the cancellation");
    StepUntil(Ring(), *routes_, [&socket] noexcept { return socket.InFlightOps() == 0; }, "the cancellation never completed");
    Require(socket.LastRxResult() == -ECANCELED, "a canceled receive reported another result");
    Require(routes_->Unregister(&socket), "unregistering");
  }
  /// Lets a read expire while a timer runs on the same ring.
  void Timeout() noexcept {
    const SocketPair pair;
    timer_ = std::make_unique<TimerSlot>();
    timer_->token = Take(Ring().Arm(kTimerSubsystem, uring::ops::PrepareTimeout(uring::ops::UserAddress(&timer_->after), 0)),
                         "arming a timer");
    nexora::detail::UringTransport transport(Ring(), nullptr, nexora::kDefaultSocketIoSubsystemId,
                                             nexora::CompletionRoute::Bind(*routes_));
    Require(transport.Adopt(pair.local).has_value(), "adopting a socket");
    std::array<std::uint8_t, 16> bytes{};
    const auto read = transport.ReadSome(bytes, 1);
    Require(!read && read.error() == nexora::Error::Timeout(), "a read without data did not time out");
    transport.Close();
    pair.SendFromPeer(kLateBytes);
    Settle(Ring(), *routes_);
    Require(!IsOpenFd(pair.local), "a closed transport kept its socket");
  }
  /// Destroys a socket while the kernel can still write to its buffer, then sends the bytes that would reach that buffer.
  void Drop(bool in_callback) noexcept {
    const SocketPair pair;
    std::optional<nexora::IoUringSocket> socket{
        nexora::IoUringSocket::FromRawFd(pair.local, nexora::SocketWord::OpenWord(), {}, {}, kSmallBuffers)};
    Require(socket->BindProactor(Ring(), *routes_).has_value() && socket->SubmitRecv().has_value(), "submitting a receive");
    Submit();
    Require(socket->InFlightOps() == 1, "the receive completed without data");
    const auto* buffer = socket->RxBuffer().data();
    if (in_callback) {
      RunInCallback(Ring(), [&socket] noexcept { socket.reset(); });
    } else {
      socket.reset();
    }
    // Inside a callback the socket cannot wait for the kernel. Elsewhere its wait is bounded, so both outcomes are valid.
    const bool quarantined = routes_->Quarantine().ActiveCount() == 1;
    Require(quarantined || !in_callback, "a pending receive left its buffer unowned");
    const FreedBufferWatch watch(buffer);
    Require(watch.Freed() != quarantined, "a pending buffer was freed, or a completed one was kept");
    pair.SendFromPeer(kLateBytes);
    Settle(Ring(), *routes_);
    if (watch.Overwritten()) ++totals_.freed_buffer_writes;
    Require(!IsOpenFd(pair.local), "a dropped socket stayed open");
  }
  /// Destroys a transport that has parked its operation, so only the registry of the thread owns that operation.
  void DropParked() noexcept {
    const SocketPair pair;
    {
      nexora::detail::UringTransport transport(Ring());
      Require(transport.Adopt(pair.local).has_value(), "adopting a socket");
      RunInCallback(Ring(), [&transport] noexcept {
        std::array<std::uint8_t, 16> bytes{};
        Require(!transport.ReadSome(bytes, 1), "a read inside a callback returned data");
      });
      Require(transport.ParkedCount() == 1, "a pending read was not parked");
    }
    pair.SendFromPeer(kLateBytes);
    if (mutant_ == Mutant::kParkedLeak) {
      mutant_ = Mutant::kNone;
      struct Swallow {
        [[nodiscard]] static bool CanRoute(std::uint8_t) noexcept { return true; }
        [[nodiscard]] static uring::Result<void> DispatchBatch(std::span<const uring::Delivery>) noexcept { return {}; }
      } swallow;
      Settle(Ring(), swallow);
      return;
    }
    Settle(Ring(), *routes_);
    Require(!IsOpenFd(pair.local), "a dropped transport stayed open");
  }
  void Submit() noexcept {
    Require(Ring().Submit().has_value(), "submitting");
    if (mode_ == RingMode::kSqPoll) {
      // The kernel thread has to take the entry, or the cancellation would never reach the kernel.
      while (Ring().Backend().Sq().Head() != Ring().Backend().Sq().FlushedTail()) ::sched_yield();
    }
  }
  void ApplyMutant() noexcept {
    if (mutant_ == Mutant::kFdLeak) {
      Require(::fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3) >= 0, "duplicating a descriptor");
      mutant_ = Mutant::kNone;
    } else if (mutant_ == Mutant::kFreedBufferWrite) {
      const SocketPair pair;
      auto buffer = std::make_unique<std::array<std::uint8_t, 4096>>();
      struct Ignore {
        [[nodiscard]] static bool CanRoute(std::uint8_t) noexcept { return true; }
        [[nodiscard]] static uring::Result<void> DispatchBatch(std::span<const uring::Delivery>) noexcept { return {}; }
      } ignore;
      Require(
          Ring().Arm(kTriggerSubsystem, Take(uring::ops::PrepareRecv(pair.local, std::span(*buffer)), "preparing")).has_value(),
          "arming a receive");
      Submit();
      const auto* freed = buffer->data();
      buffer.reset();
      const FreedBufferWatch watch(freed);
      pair.SendFromPeer(kLateBytes);
      Settle(Ring(), ignore);
      if (watch.Overwritten()) ++totals_.freed_buffer_writes;
      static_cast<void>(::close(pair.local));
      mutant_ = Mutant::kNone;
    }
  }

 public:
  InFlightChaos(RingMode mode, Mutant mutant, Totals& totals) noexcept : mode_(mode), mutant_(mutant), totals_(totals) {}

  [[nodiscard]] Metrics Run(std::uint64_t rounds) {
    constexpr std::uint64_t kRoundsPerRing = 250;
    std::uint64_t canceled = 0;
    std::uint64_t expired = 0;
    std::uint64_t dropped = 0;
    for (std::uint64_t round = 0; round < rounds; ++round) {
      if (round % kRoundsPerRing == 0) {
        if (round != 0) Shut();
        Open();
      }
      ApplyMutant();
      Cancel();
      ++canceled;
      Timeout();
      ++expired;
      switch (round % 3) {
        case 0:
          Drop(false);
          break;
        case 1:
          Drop(true);
          break;
        default:
          DropParked();
      }
      ++dropped;
    }
    Shut();
    Require(mutant_ == Mutant::kNone && timers_ == rounds, "a defect or a timer did not take effect");
    Metrics metrics;
    Add(metrics, "rounds", std::min({canceled, expired, dropped}));
    Add(metrics, "events", (canceled != 0) + (expired != 0) + (dropped != 0));
    return metrics;
  }
};

}  // namespace chaos
