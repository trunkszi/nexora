/** @file @brief A peer that resets its connection and a peer that stays silent. */
#pragma once
#include <csignal>
#include <nexora/client/detail/private_ring_route.hpp>
#include <nexora/server/listener.hpp>
#include <nexora/socket/tcp_transport.hpp>
#include <nexora/transport/secure_stream.hpp>
#include <thread>

#include "chaos_fuzz_detail/in_flight.hpp"

namespace chaos {

inline constexpr std::uint32_t kPeerTimeoutMs = 10'000;

[[nodiscard]] inline cares::Endpoint Loopback(std::uint16_t port) noexcept {
  return {cares::IpAddress::FromV4HostOrder(INADDR_LOOPBACK), port};
}

/// Counts SIGPIPE for as long as it exists. The default action would end the process on the first signal.
class SigpipeCounter {
  static inline std::atomic<std::uint64_t> count_{0};
  struct sigaction previous_{};

 public:
  SigpipeCounter() noexcept {
    struct sigaction action{};
    action.sa_handler = +[](int) noexcept { count_.fetch_add(1, std::memory_order_relaxed); };
    Require(::sigaction(SIGPIPE, &action, &previous_) == 0, "sigaction");
    Require(::raise(SIGPIPE) == 0 && count_.exchange(0) == 1, "the handler missed a signal");
  }
  SigpipeCounter(const SigpipeCounter&) = delete ("the handler is process-wide");
  SigpipeCounter& operator=(const SigpipeCounter&) = delete ("the handler is process-wide");
  ~SigpipeCounter() noexcept { static_cast<void>(::sigaction(SIGPIPE, &previous_, nullptr)); }
  [[nodiscard]] static std::uint64_t Count() noexcept { return count_.load(std::memory_order_relaxed); }
};

/// Connects a client and resets the connection from the side of the server. Returns the descriptor of the client.
[[nodiscard]] inline int ConnectAndReset(const nexora::LoopbackListener& listener) noexcept {
  auto client = Take(nexora::TcpTransport::ConnectTo(Loopback(listener.Port()), kPeerTimeoutMs), "connecting");
  const int server = ::accept4(listener.RawFd(), nullptr, nullptr, SOCK_CLOEXEC);
  Require(server >= 0, "accepting");
  constexpr linger kReset{.l_onoff = 1, .l_linger = 0};
  Require(::setsockopt(server, SOL_SOCKET, SO_LINGER, &kReset, sizeof(kReset)) == 0 && ::close(server) == 0, "resetting");
  return client.ReleaseFd();
}

/// Expects both writes to fail. The probe shows that the kernel answers the second one with EPIPE, the error that raises
/// SIGPIPE.
template <typename Write>
void WriteAfterReset(int fd, std::span<const std::uint8_t> data, Write&& write) noexcept {
  Require(!write(), "a write to a reset connection succeeded");
  Require(::send(fd, data.data(), data.size(), MSG_NOSIGNAL) == -1 && errno == EPIPE, "the connection is not broken");
  Require(!write(), "a write to a broken connection succeeded");
}

[[nodiscard]] inline Metrics PeerReset(std::uint64_t resets) {
  constexpr std::array<std::uint8_t, 8> kData{1, 2, 3, 4, 5, 6, 7, 8};
  const SigpipeCounter signals;
  const auto listener = Take(nexora::LoopbackListener::Bind(), "listening");
  LiveRing event_driven(RingMode::kEventDriven);
  LiveRing sq_poll(RingMode::kSqPoll);
  std::uint64_t done = 0;
  for (; done < resets; ++done) {
    const int fd = ConnectAndReset(listener);
    if (done % 4 == 0) {
      nexora::TcpTransport transport(fd);
      WriteAfterReset(fd, kData, [&] noexcept { return transport.Write(kData, kPeerTimeoutMs).has_value(); });
    } else if (done % 4 == 1) {
      nexora::CompletionRoutes<4> routes;
      auto socket = nexora::IoUringSocket::FromRawFd(fd, nexora::SocketWord::OpenWord(), {}, {}, kSmallBuffers);
      Require(socket.BindProactor(*event_driven, routes) && routes.Register(RouteTo(socket)), "binding a socket");
      WriteAfterReset(fd, kData, [&] noexcept {
        Require(socket.SubmitSend(kData).has_value(), "submitting a send");
        Settle(*event_driven, routes);
        return socket.LastTxResult() >= 0;
      });
    } else {
      nexora::detail::UringTransport transport(done % 4 == 2 ? *event_driven : *sq_poll);
      Require(transport.Adopt(fd).has_value(), "adopting a socket");
      WriteAfterReset(fd, kData, [&] noexcept { return transport.WriteSome(kData, kPeerTimeoutMs).has_value(); });
    }
  }
  Require(event_driven->InFlight() == 0 && sq_poll->InFlight() == 0, "an operation outlived its transport");
  Metrics metrics;
  Add(metrics, "resets", done);
  Add(metrics, "sigpipes", signals.Count());
  return metrics;
}

/// Expires a read, then expects the same socket to deliver the next message.
class ReadTimeouts {
  std::uint64_t timeouts_{0};
  std::uint64_t destroyed_{0};

 public:
  template <typename Transport, typename Reply>
  [[nodiscard]] bool Expire(Transport& transport, Reply&& reply) noexcept {
    std::array<std::uint8_t, 32> bytes{};
    const auto expired = transport.ReadSome(bytes, 20);
    Require(!expired && expired.error() == nexora::Error::Timeout(), "a read without data did not time out");
    ++timeouts_;
    std::array<std::uint8_t, 32> expected{};
    FillPattern(expected, timeouts_);
    bool alive = transport.IsOpen() && reply(expected);
    if (alive) {
      const auto read = transport.ReadSome(bytes, kPeerTimeoutMs);
      alive = read && *read == bytes.size() && bytes == expected;
    }
    destroyed_ += alive ? 0U : 1U;
    return alive;
  }
  void OnSocketPairs(RingMode mode, std::uint64_t count) noexcept {
    LiveRing ring(mode);
    for (std::uint64_t i = 0; i < count; ++i) {
      const SocketPair pair;
      {
        nexora::detail::UringTransport transport(*ring);
        Require(transport.Adopt(pair.local).has_value(), "adopting a socket");
        static_cast<void>(Expire(transport, [&](std::span<const std::uint8_t> bytes) noexcept {
          pair.SendFromPeer(bytes);
          return transport.RawFd() == pair.local;
        }));
      }
      auto parked = nexora::detail::PrivateRingRoute();
      Settle(*ring, parked);
    }
  }
  /// The peer echoes one message after the client sends it, so both directions have to survive the expired read.
  void OnTls(RingMode mode, std::uint64_t count, Totals& totals) {
    const auto listener = Take(nexora::LoopbackListener::Bind(), "listening");
    const auto server_config = Take(nexora::TlsServerConfig::SelfSignedForLocalhost(), "the server configuration");
    const auto client_config = Take(nexora::TlsClientConfig::CreateInsecureForTest(), "the client configuration");
    std::jthread server([&] noexcept {
      LiveRing ring(mode);
      {
        nexora::SecureStream stream(*ring);
        Require(stream.Accept(listener.RawFd(), kPeerTimeoutMs) && stream.StartServer(server_config, kPeerTimeoutMs),
                "accepting a TLS connection");
        std::array<std::uint8_t, 32> bytes{};
        for (;;) {
          const auto read = stream.ReadSome(bytes, kPeerTimeoutMs);
          if (!read || *read == 0) break;
          Require(stream.WriteAll(std::span(bytes).first(*read), kPeerTimeoutMs).has_value(), "echoing");
        }
      }
      auto parked = nexora::detail::PrivateRingRoute();
      Settle(*ring, parked);
      totals.CloseThread();
    });
    LiveRing ring(mode);
    {
      nexora::SecureStream stream(*ring);
      Require(stream.Connect(Loopback(listener.Port()), kPeerTimeoutMs) &&
                  stream.StartClient(client_config, "localhost", kPeerTimeoutMs),
              "opening a TLS connection");
      for (std::uint64_t i = 0; i < count; ++i) {
        // A destroyed stream cannot expire another read.
        if (!Expire(stream, [&](std::span<const std::uint8_t> bytes) noexcept {
              return stream.WriteAll(bytes, kPeerTimeoutMs).has_value();
            }))
          break;
      }
      static_cast<void>(stream.SendCloseNotify(kPeerTimeoutMs));
    }
    auto parked = nexora::detail::PrivateRingRoute();
    Settle(*ring, parked);
  }
  [[nodiscard]] Metrics Report() const {
    Metrics metrics;
    Add(metrics, "timeouts", timeouts_);
    Add(metrics, "destroyed_sockets", destroyed_);
    return metrics;
  }
};

[[nodiscard]] inline Metrics ReadTimeoutKeepsSocket(std::uint64_t timeouts, Totals& totals) {
  ReadTimeouts reads;
  const auto each = (timeouts + 3) / 4;
  for (const auto mode : {RingMode::kEventDriven, RingMode::kSqPoll}) {
    reads.OnSocketPairs(mode, each);
    reads.OnTls(mode, each, totals);
  }
  return reads.Report();
}

}  // namespace chaos
