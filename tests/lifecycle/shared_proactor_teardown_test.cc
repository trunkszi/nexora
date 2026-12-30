#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <nexora/dispatch/completion_routes.hpp>
#include <nexora/socket/tcp_transport.hpp>
#include <nexora/socket/uring_socket.hpp>
#include <nexora/transport/detail/uring_transport.hpp>
#include <optional>

namespace {

struct PeerFds {
  int left{-1};
  int right{-1};
  ~PeerFds() noexcept {
    if (left >= 0) static_cast<void>(::close(left));
    if (right >= 0) static_cast<void>(::close(right));
  }
};

struct AcceptWatch {
  uring::UserDataToken token{};
  int hits{0};
  int result{-1};

  [[nodiscard]] bool OnDelivery(const uring::Delivery& delivery) noexcept {
    if (delivery.completion.token != token) return false;
    ++hits;
    result = delivery.completion.result;
    if (result >= 0) static_cast<void>(::close(result));
    return true;
  }
};

using DeliveryHandler = nexora::Result<bool> (nexora::IoUringSocket::*)(const uring::Delivery&) noexcept;
constexpr DeliveryHandler kOnDelivery = static_cast<DeliveryHandler>(&nexora::IoUringSocket::OnCompletion);

int SharedProactorTeardownKeepsSibling() noexcept {
  auto proactor = uring::Proactor::Create(64);
  if (!proactor) return 1;
  auto listener = nexora::TcpListener::BindLoopbackV4(0);
  if (!listener) return 2;

  std::array<int, 2> pair_a{-1, -1};
  std::array<int, 2> pair_b{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair_a.data()) != 0) return 3;
  if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair_b.data()) != 0) {
    static_cast<void>(::close(pair_a[0]));
    static_cast<void>(::close(pair_a[1]));
    return 4;
  }
  PeerFds peers{.left = pair_a[1], .right = pair_b[1]};
  constexpr nexora::SocketConfig config{.rx_buffer_capacity = 128, .tx_buffer_capacity = 128};
  auto sock_b = nexora::IoUringSocket::FromRawFd(pair_b[0], nexora::SocketWord::OpenWord(), std::nullopt, std::nullopt, config);
  nexora::CompletionRoutes<8> routes{};
  AcceptWatch watch{};
  if (!sock_b.BindProactor(*proactor, routes) ||
      !routes.Register(
          nexora::CompletionRoute::BindClaiming<nexora::kSocketSubsystemId, nexora::IoUringSocket, kOnDelivery>(&sock_b)) ||
      !routes.Register(
          nexora::CompletionRoute::BindClaiming<nexora::kSocketSubsystemId, AcceptWatch, &AcceptWatch::OnDelivery>(&watch))) {
    static_cast<void>(::close(pair_a[0]));
    return 5;
  }
  auto accept_token = listener->SubmitAccept(*proactor, nexora::kSocketSubsystemId);
  if (!accept_token) {
    static_cast<void>(::close(pair_a[0]));
    return 6;
  }
  watch.token = *accept_token;

  {
    auto sock_a =
        nexora::IoUringSocket::FromRawFd(pair_a[0], nexora::SocketWord::OpenWord(), std::nullopt, std::nullopt, config);
    if (!sock_a.BindProactor(*proactor, routes) ||
        !routes.Register(
            nexora::CompletionRoute::BindClaiming<nexora::kSocketSubsystemId, nexora::IoUringSocket, kOnDelivery>(&sock_a))) {
      return 7;
    }
    if (!sock_a.SubmitRecv(64) || !sock_b.SubmitRecv(64)) return 8;
    static_cast<void>(proactor->Drive(uring::DriveMode::kPoll, routes));
    constexpr std::array<std::uint8_t, 4> payload{'p', 'i', 'n', 'g'};
    if (::send(peers.right, payload.data(), payload.size(), MSG_NOSIGNAL) != 4) return 9;
    auto client = nexora::TcpTransport::ConnectTo(listener->LocalEndpoint(), 1000);
    if (!client) return 10;
    if (!routes.Unregister(&sock_a)) return 11;
  }

  if (sock_b.InFlightOps() != 0 || sock_b.LastRxResult() != 4 || std::memcmp(sock_b.RxBuffer().data(), "ping", 4) != 0)
    return 12;
  if (watch.hits != 1 || watch.result < 0 || ::fcntl(watch.result, F_GETFD) != -1 || errno != EBADF) return 13;
  if (::fcntl(pair_a[0], F_GETFD) != -1 || errno != EBADF || proactor->InFlight() != 0) return 14;
  if (!routes.Unregister(&sock_b) || !routes.Unregister(&watch) || !routes.Empty()) return 15;
  return 0;
}

constexpr std::uint8_t kTriggerSubsystemId = 9;

struct SiblingObserver {
  nexora::CompletionRoutes<4>& routes;
  int errors{0};
  void OnForeignDeliveries(std::span<const uring::Delivery> deliveries) noexcept {
    if (!routes.DispatchBatch(deliveries)) ++errors;
  }
};

// A callback cannot drive the ring, so the timed-out read stays parked.
struct TimedOutRead {
  nexora::detail::UringTransport& transport;
  [[nodiscard]] static bool CanRoute(std::uint8_t id) noexcept { return id == kTriggerSubsystemId; }
  [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery>) noexcept {
    std::array<std::uint8_t, 1> byte{};
    if (transport.ReadSome(byte, 1)) return std::unexpected(uring::UringErrorCode::kInvalid);
    return {};
  }
};

std::size_t TransportParkedCount(const void* transport) noexcept {
  return static_cast<const nexora::detail::UringTransport*>(transport)->ParkedCount();
}

enum class Sibling : std::uint8_t { kNone, kOwnDriver, kResolverObserver };

// Draining parked operations on a shared ring must leave every sibling completion to its owner.
int DrainParkedKeepsSibling(Sibling sibling) noexcept {
  auto proactor = uring::Proactor::Create(64);
  if (!proactor) return 20;
  std::array<int, 2> parked{-1, -1};
  std::array<int, 2> live{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, parked.data()) != 0 ||
      ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, live.data()) != 0)
    return 21;
  PeerFds peers{.left = parked[1], .right = live[1]};

  nexora::CompletionRoutes<4> routes{};
  auto socket = nexora::IoUringSocket::FromRawFd(live[0], nexora::SocketWord::OpenWord());
  if (!socket.BindProactor(*proactor, routes) ||
      !routes.Register(
          nexora::CompletionRoute::BindClaiming<nexora::kSocketSubsystemId, nexora::IoUringSocket, kOnDelivery>(&socket)))
    return 22;
  if (sibling != Sibling::kNone && !socket.SubmitRecv(16)) return 23;

  SiblingObserver observer{.routes = routes};
  std::optional<cares::Resolver<>> resolver{};
  if (sibling == Sibling::kResolverObserver) {
    auto created = cares::Resolver<>::FromSystem(*proactor);
    if (!created) return 24;
    resolver.emplace(std::move(*created));
    resolver->BindForeignRouter(&observer);
  }

  nexora::detail::UringTransport transport(*proactor);
  TimedOutRead trigger{transport};
  if (!transport.Adopt(parked[0]) || !proactor->Arm(kTriggerSubsystemId, uring::ops::PrepareNop()) ||
      !proactor->WaitCompletions(1, std::chrono::seconds(1), trigger) || transport.ParkedCount() != 1)
    return 25;

  constexpr std::array<std::uint8_t, 4> payload{'p', 'i', 'n', 'g'};
  if (sibling != Sibling::kNone && ::send(peers.right, payload.data(), payload.size(), MSG_NOSIGNAL) != 4) return 26;
  nexora::detail::DrainParkedOnProactor(*proactor, resolver ? &*resolver : nullptr, &TransportParkedCount, &transport);
  if (sibling != Sibling::kOwnDriver && transport.ParkedCount() != 0) return 27;

  for (int step = 0; step < 16 && proactor->InFlight() != 0; ++step)
    static_cast<void>(proactor->WaitCompletions(1, std::chrono::milliseconds(50), routes));
  if (transport.ParkedCount() != 0 || ::fcntl(parked[0], F_GETFD) != -1 || errno != EBADF) return 28;
  if (sibling != Sibling::kNone &&
      (socket.InFlightOps() != 0 || socket.LastRxResult() != 4 || std::memcmp(socket.RxBuffer().data(), "ping", 4) != 0))
    return 29;
  return (observer.errors == 0 && proactor->InFlight() == 0) ? 0 : 30;
}

struct DropSocket {
  std::optional<nexora::IoUringSocket>& socket;
  [[nodiscard]] static bool CanRoute(std::uint8_t id) noexcept { return id == kTriggerSubsystemId; }
  [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery>) noexcept {
    socket.reset();
    return {};
  }
};

// A route table may be destroyed before the kernel completes the operations it quarantined.
int DestroyedRoutesKeepPendingFd() noexcept {
  auto proactor = uring::Proactor::Create(64);
  if (!proactor) return 40;
  std::array<int, 2> pair{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair.data()) != 0) return 41;
  PeerFds peer{.left = pair[1]};
  {
    nexora::CompletionRoutes<4> routes{};
    std::optional<nexora::IoUringSocket> socket{nexora::IoUringSocket::FromRawFd(pair[0], nexora::SocketWord::OpenWord())};
    if (!socket->BindProactor(*proactor, routes) || !socket->SubmitRecv(16)) return 42;
    DropSocket trigger{socket};
    if (!proactor->Arm(kTriggerSubsystemId, uring::ops::PrepareNop()) ||
        !proactor->WaitCompletions(1, std::chrono::seconds(1), trigger) || routes.Quarantine().ActiveCount() != 1)
      return 43;
  }
  if (::fcntl(pair[0], F_GETFD) == -1) return 44;
  nexora::CompletionRoutes<4> successor{};
  for (int step = 0; step < 16 && proactor->InFlight() != 0; ++step)
    static_cast<void>(proactor->WaitCompletions(1, std::chrono::milliseconds(50), successor));
  if (::fcntl(pair[0], F_GETFD) != -1 || errno != EBADF || proactor->InFlight() != 0) return 45;
  return 0;
}

}  // namespace

int main() {
  if (const int failed = SharedProactorTeardownKeepsSibling(); failed != 0) return failed;
  for (const auto sibling : {Sibling::kNone, Sibling::kOwnDriver, Sibling::kResolverObserver}) {
    if (const int failed = DrainParkedKeepsSibling(sibling); failed != 0) return failed;
  }
  return DestroyedRoutesKeepPendingFd();
}
