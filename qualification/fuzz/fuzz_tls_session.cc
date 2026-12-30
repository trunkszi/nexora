// Sends the input to fresh TLS sessions, or uses it as a script of writes and wire faults between two connected sessions.
#include <memory>
#include <nexora/tls/tls_session.hpp>

#include "fuzz_input.hpp"

namespace {
using fuzz::Require;

struct Configs {
  nexora::TlsClientConfig client = equiv::Take(nexora::TlsClientConfig::CreateInsecureForTest(), "the client configuration");
  nexora::TlsServerConfig server = equiv::Take(nexora::TlsServerConfig::SelfSignedForLocalhost(), "the server configuration");
};

struct Peer {
  nexora::TlsSession session;
  equiv::WireBytes sent{};
  equiv::WireBytes received{};
  bool failed{false};

  void Feed(std::span<const std::uint8_t> bytes) {
    while (!failed && !bytes.empty()) {
      const auto fed = session.FeedCiphertext(bytes);
      if (!fed) {
        failed = true;
        return;
      }
      Require(*fed != 0 && *fed <= bytes.size(), "a session made no progress");
      bytes = bytes.subspan(*fed);
      std::array<std::uint8_t, 512> plain{};
      for (;;) {
        const auto read = session.ReadPlaintext(plain);
        failed = !read;
        if (!read || *read == 0) break;
        received.insert(received.end(), plain.begin(), plain.begin() + static_cast<std::ptrdiff_t>(*read));
      }
    }
  }
  [[nodiscard]] equiv::WireBytes TakeFlight() {
    equiv::WireBytes flight;
    std::array<std::uint8_t, 1024> part;
    while (session.HasPendingCiphertextOut()) {
      const auto taken = session.TakeCiphertext(part);
      Require(taken && *taken != 0, "pending ciphertext is not readable");
      flight.insert(flight.end(), part.begin(), part.begin() + static_cast<std::ptrdiff_t>(*taken));
    }
    return flight;
  }
};

/// Requires that a peer never reads anything except a prefix of what the other peer wrote.
void RequirePrefix(const Peer& from, const Peer& to) {
  Require(to.received.size() <= from.sent.size() && std::equal(to.received.begin(), to.received.end(), from.sent.begin()),
          "a session accepted plaintext that its peer never sent");
}

[[nodiscard]] Peer MakeClient(const Configs& configs) {
  return {equiv::Take(nexora::TlsSession::CreateClient(configs.client, "localhost"), "the client session")};
}
[[nodiscard]] Peer MakeServer(const Configs& configs) {
  return {equiv::Take(nexora::TlsSession::CreateServer(configs.server), "the server session")};
}

/// Each step takes two bytes: an action with its direction, and an argument.
void RunScript(const Configs& configs, std::span<const std::uint8_t> script) {
  const auto client = std::make_unique<Peer>(MakeClient(configs));
  const auto server = std::make_unique<Peer>(MakeServer(configs));
  const auto exchange = [&] {
    for (bool moved = true; moved;) {
      const auto request = client->TakeFlight();
      server->Feed(request);
      const auto reply = server->TakeFlight();
      client->Feed(reply);
      moved = !request.empty() || !reply.empty();
    }
  };
  exchange();
  Require(client->session.IsHandshakeComplete() && server->session.IsHandshakeComplete(), "the handshake failed");
  for (; script.size() >= 2; script = script.subspan(2)) {
    auto& from = (script[0] & 1U) != 0 ? *client : *server;
    auto& to = (script[0] & 1U) != 0 ? *server : *client;
    const auto argument = script[1];
    switch ((script[0] >> 1U) % 6U) {
      case 0: {
        // The longest text needs two records.
        equiv::WireBytes text(argument * 128U);
        for (std::size_t i = 0; i < text.size(); ++i) text[i] = static_cast<std::uint8_t>((from.sent.size() + i) % 251);
        const auto wrote = from.session.WritePlaintext(text);
        if (wrote) from.sent.insert(from.sent.end(), text.begin(), text.begin() + static_cast<std::ptrdiff_t>(*wrote));
        break;
      }
      case 1: {
        auto flight = from.TakeFlight();
        if (!flight.empty()) flight[argument % flight.size()] ^= static_cast<std::uint8_t>(1U << (argument % 8U));
        to.Feed(flight);
        break;
      }
      case 2: {
        // The rest of the flight never arrives.
        const auto flight = from.TakeFlight();
        to.Feed(std::span(flight).first(std::min<std::size_t>(argument, flight.size())));
        break;
      }
      case 3:
        to.Feed(script.subspan(2).first(std::min<std::size_t>(argument, script.size() - 2)));
        break;
      case 4:
        static_cast<void>(from.session.SendCloseNotify());
        break;
      default:
        exchange();
    }
    RequirePrefix(*client, *server);
    RequirePrefix(*server, *client);
  }
}

/// Sends the input as the first bytes of a connection. No input can complete a handshake.
void RequireRejected(Peer peer, std::span<const std::uint8_t> wire) {
  const auto header = wire.first(std::min<std::size_t>(wire.size(), 5));
  peer.Feed(header);
  // A longer record would never fit, so the length alone must end the connection.
  if (header.size() == 5 && header[3] * 256U + header[4] > 16640U)
    Require(peer.failed, "a session accepts an oversized record");
  peer.Feed(wire.subspan(header.size()));
  Require(!peer.session.IsHandshakeComplete() && peer.received.empty(), "a session accepted a forged handshake");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  static const Configs configs;
  if (size == 0) return 0;
  const auto rest = std::span(data, size).subspan(1);
  if (data[0] % 4 == 0) {
    RequireRejected(MakeServer(configs), rest);
  } else if (data[0] % 4 == 1) {
    RequireRejected(MakeClient(configs), rest);
  } else {
    RunScript(configs, rest);
  }
  return 0;
}
