/** @file @brief Runs independent instances of every component on several threads, which share only hidden global state. */
#pragma once
#include <barrier>
#include <nexora/http/uri.hpp>
#include <nexora/pool/origin_pool.hpp>
#include <thread>

#include "equiv_http1.hpp"
#include "equiv_http2.hpp"
#include "equiv_tls.hpp"
#include "equiv_websocket.hpp"
#include "in_flight.hpp"

namespace chaos {

/// Everything that one thread owns.
class RuntimeWorker {
  LiveRing ring_{RingMode::kEventDriven};
  nexora::OriginPool<> pool_{};
  std::array<std::vector<equiv::Case>, 4> protocols_{equiv::Http1Cases(), equiv::Http2Cases(), equiv::WebSocketCases(),
                                                     equiv::TlsCases()};
  nexora::Uri origin_{Take(nexora::Uri::Parse("https://example.test/"), "parsing a URI")};
  std::uint64_t connections_{0};

  void ExchangeOnRing() noexcept {
    const SocketPair pair;
    nexora::detail::UringTransport transport(*ring_);
    Require(transport.Adopt(pair.local).has_value(), "adopting a socket");
    std::array<std::uint8_t, 64> bytes{};
    pair.SendFromPeer(kLateBytes);
    Require(transport.ReadSome(bytes, 10'000) == bytes.size() && bytes == kLateBytes, "reading from the ring");
    Require(transport.WriteAll(bytes, 10'000).has_value(), "writing to the ring");
    Require(::recv(pair.peer, bytes.data(), bytes.size(), 0) == static_cast<ssize_t>(bytes.size()) && bytes == kLateBytes,
            "the ring sent other bytes");
  }
  void UsePool() noexcept {
    const auto key = nexora::OriginKey::FromUri(origin_);
    const auto id = ++connections_;
    Require(pool_.RegisterConnection(key, {.connection_id = id, .version = nexora::Version::kHttp11}), "filling the pool");
    Require(pool_.AcquireHttp1(key) == id && !pool_.AcquireHttp1(key), "the pool lent a connection twice");
    pool_.MarkIdle(key, id);
    pool_.RemoveConnection(id);
  }

 public:
  void Round(std::uint64_t round) {
    ExchangeOnRing();
    UsePool();
    for (const auto& cases : protocols_) {
      const auto& input = cases[round % cases.size()];
      const auto plan = equiv::kChunkPlans[round % equiv::kChunkPlans.size()];
      Require(input.decode(plan, round, false).events == input.expected, "a decoder produced other events");
    }
    const auto target = '/' + std::to_string(round) + "/../next?round=" + std::to_string(round);
    const auto resolved = Take(origin_.ResolveRedirect(target), "resolving a redirect");
    Require(resolved.Path() == "/next", "a redirect resolved to another path");
  }
  void Finish() noexcept {
    auto parked = nexora::detail::PrivateRingRoute();
    Require(ring_->ShutdownWith(parked, std::chrono::seconds(10)).has_value(), "the ring did not shut down");
  }
};

/// A barrier starts each round on all threads at once. With a race, all threads also update one unsynchronized counter.
[[nodiscard]] inline std::uint64_t RunConcurrently(std::size_t threads, std::uint64_t rounds, bool race) {
  std::barrier start(static_cast<std::ptrdiff_t>(threads));
  std::uint64_t shared = 0;
  std::atomic<std::uint64_t> completed{0};
  {
    std::vector<std::jthread> workers;
    for (std::size_t i = 0; i < threads; ++i) {
      workers.emplace_back([&] {
        start.arrive_and_wait();
        // The first round includes the one-time initialization of every library.
        RuntimeWorker worker;
        for (std::uint64_t round = 0; round < rounds; ++round) {
          start.arrive_and_wait();
          if (race) shared = shared + 1;
          worker.Round(round);
          completed.fetch_add(1, std::memory_order_relaxed);
        }
        worker.Finish();
      });
    }
  }
  return completed / threads;
}

}  // namespace chaos
