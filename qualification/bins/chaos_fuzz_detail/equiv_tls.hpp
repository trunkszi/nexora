/** @file @brief TLS 1.3 dialogues whose flights are split into chunks, and the events that both peers observe. */
#pragma once
#include <memory>
#include <nexora/tls/tls_session.hpp>
#include <utility>

#include "equiv_trace.hpp"

namespace equiv {

/// One endpoint of a dialogue. It stops reading after its first error, as a transport would.
struct TlsPeer {
  std::string_view name;
  nexora::TlsSession session;
  std::string received{};
  std::string failure{};

  void Fail(const nexora::Error& error) {
    if (failure.empty()) failure = ErrorEvent(error);
  }
  void Read() {
    std::array<std::uint8_t, 4096> plain{};
    while (failure.empty()) {
      const auto read = session.ReadPlaintext(plain);
      if (!read) return Fail(read.error());
      if (*read == 0) return;
      received += AsText(std::span(plain).first(*read));
    }
  }
  void Feed(std::span<const std::uint8_t> chunk) {
    while (failure.empty() && !chunk.empty()) {
      const auto fed = session.FeedCiphertext(chunk);
      if (!fed) return Fail(fed.error());
      Require(*fed != 0 && *fed <= chunk.size(), "a session made no progress");
      chunk = chunk.subspan(*fed);
      Read();
    }
  }
  [[nodiscard]] WireBytes TakeFlight() {
    WireBytes flight;
    std::array<std::uint8_t, 4096> part{};
    while (session.HasPendingCiphertextOut()) {
      const auto taken = Take(session.TakeCiphertext(part), "taking ciphertext");
      Require(taken != 0, "pending ciphertext is not readable");
      flight.insert(flight.end(), part.begin(), part.begin() + static_cast<std::ptrdiff_t>(taken));
    }
    return flight;
  }
  void Report(std::vector<std::string>& events) const {
    constexpr std::array<std::string_view, 3> kAlpn{"none", "http/1.1", "h2"};
    const auto add = [&](const std::string& event) { events.push_back(std::string(name) + ' ' + event); };
    if (session.IsHandshakeComplete()) {
      const auto alpn = session.NegotiatedAlpn();
      add("ready " + std::string(alpn == nexora::AlpnProtocol::kHttp2    ? kAlpn[2]
                                 : alpn == nexora::AlpnProtocol::kHttp11 ? kAlpn[1]
                                                                         : kAlpn[0]));
    }
    if (!received.empty()) add("data " + received);
    if (session.IsPeerClosed()) add("closed");
    if (!failure.empty()) add(failure);
  }
};

struct TlsStep {
  enum class Action : std::uint8_t { kHandshake, kWrite, kClose, kDamage };
  Action action;
  bool by_client{true};
  std::string text{};
};

struct TlsDialogue {
  std::string name;
  std::vector<nexora::AlpnProtocol> client_alpn{};
  std::vector<nexora::AlpnProtocol> server_alpn{};
  bool verify{false};
  std::vector<TlsStep> steps{};
  std::vector<std::string> expected{};
};

class TlsRun {
  ChunkPlan plan_;
  std::uint64_t seed_;
  bool corrupted_;
  bool damage_{false};
  TlsPeer client_;
  TlsPeer server_;

  [[nodiscard]] static nexora::TlsSession MakeSession(const TlsDialogue& dialogue, bool client) {
    if (client) {
      auto config =
          Take(dialogue.verify ? nexora::TlsClientConfig::CreateDefault() : nexora::TlsClientConfig::CreateInsecureForTest(),
               "the client configuration");
      Require(config.SetAlpn(dialogue.client_alpn).has_value(), "the protocols of the client");
      return Take(nexora::TlsSession::CreateClient(config, "localhost"), "the client session");
    }
    auto config = Take(nexora::TlsServerConfig::SelfSignedForLocalhost(), "the server configuration");
    Require(config.SetAlpn(dialogue.server_alpn).has_value(), "the protocols of the server");
    return Take(nexora::TlsSession::CreateServer(config), "the server session");
  }

  /// Delivers everything that one peer has queued. The record headers define the header boundaries.
  bool Deliver(TlsPeer& from, TlsPeer& to) {
    auto flight = from.TakeFlight();
    if (flight.empty()) return false;
    std::vector<std::size_t> boundaries;
    for (std::size_t record = 0; record < flight.size();) {
      const auto length = static_cast<std::size_t>(flight[record + 3]) << 8U | flight[record + 4];
      boundaries.push_back(record + 5);
      record += 5 + length;
      Require(record <= flight.size(), "a flight ends inside a record");
      boundaries.push_back(record);
    }
    if (std::exchange(corrupted_, false)) flight.front() ^= 1U;
    if (std::exchange(damage_, false)) flight.back() ^= 1U;
    std::size_t start = 0;
    for (const auto end : ChunkEnds(plan_, flight.size(), boundaries, seed_)) {
      to.Feed(std::span(flight).subspan(start, end - start));
      start = end;
    }
    return true;
  }
  void Exchange() {
    for (bool moved = true; moved;) {
      moved = Deliver(client_, server_);
      moved |= Deliver(server_, client_);
    }
  }

 public:
  TlsRun(const TlsDialogue& dialogue, ChunkPlan plan, std::uint64_t seed, bool corrupted)
      : plan_(plan),
        seed_(seed),
        corrupted_(corrupted),
        client_{.name = "client", .session = MakeSession(dialogue, true)},
        server_{.name = "server", .session = MakeSession(dialogue, false)} {}

  [[nodiscard]] Transcript Play(const TlsDialogue& dialogue) {
    for (const auto& step : dialogue.steps) {
      auto& actor = step.by_client ? client_ : server_;
      switch (step.action) {
        case TlsStep::Action::kHandshake:
          break;
        case TlsStep::Action::kWrite:
          for (auto rest = AsBytes(step.text); !rest.empty() && actor.failure.empty();) {
            const auto wrote = actor.session.WritePlaintext(rest);
            if (!wrote) {
              actor.Fail(wrote.error());
              break;
            }
            // A session accepts a bounded amount until its ciphertext leaves.
            rest = rest.subspan(*wrote);
            if (!rest.empty()) Exchange();
          }
          // The next step sends plaintext that is still queued behind the handshake.
          if (!actor.session.IsHandshakeComplete()) continue;
          break;
        case TlsStep::Action::kClose:
          if (const auto closed = actor.session.SendCloseNotify(); !closed) actor.Fail(closed.error());
          break;
        case TlsStep::Action::kDamage:
          damage_ = true;
          continue;
      }
      Exchange();
    }
    Transcript out;
    client_.Report(out.events);
    server_.Report(out.events);
    return out;
  }
};

[[nodiscard]] inline std::vector<Case> TlsCases() {
  using enum TlsStep::Action;
  using enum nexora::AlpnProtocol;
  std::string records(40000, ' ');
  for (std::size_t i = 0; i < records.size(); ++i) records[i] = static_cast<char>('a' + i % 26);
  const auto largest = records.substr(0, 16384);
  const std::string plain_client = "client ready none", plain_server = "server ready none";
  std::vector<TlsDialogue> dialogues{
      {.name = "handshake", .steps = {{kHandshake}}, .expected = {plain_client, plain_server}},
      {.name = "client_record",
       .steps = {{kHandshake}, {kWrite, true, "hello"}},
       .expected = {plain_client, plain_server, "server data hello"}},
      {.name = "server_record",
       .steps = {{kHandshake}, {kWrite, false, "hello"}},
       .expected = {plain_client, "client data hello", plain_server}},
      {.name = "echo",
       .steps = {{kHandshake}, {kWrite, true, "ping"}, {kWrite, false, "pong"}, {kWrite, true, "!"}},
       .expected = {plain_client, "client data pong", plain_server, "server data ping!"}},
      {.name = "single_byte_records",
       .steps = {{kHandshake}, {kWrite, true, "a"}, {kWrite, true, "b"}, {kWrite, true, "c"}},
       .expected = {plain_client, plain_server, "server data abc"}},
      {.name = "largest_record",
       .steps = {{kHandshake}, {kWrite, false, largest}},
       .expected = {plain_client, "client data " + largest, plain_server}},
      {.name = "several_records_in_one_flight",
       .steps = {{kHandshake}, {kWrite, true, records}},
       .expected = {plain_client, plain_server, "server data " + records}},
      {.name = "write_before_handshake",
       .steps = {{kWrite, true, "early"}, {kHandshake}},
       .expected = {plain_client, plain_server, "server data early"}},
      {.name = "client_close",
       .steps = {{kHandshake}, {kWrite, true, "bye"}, {kClose, true}},
       .expected = {plain_client, plain_server, "server data bye", "server closed"}},
      {.name = "server_close",
       .steps = {{kHandshake}, {kClose, false}, {kWrite, true, "still open"}},
       .expected = {plain_client, "client closed", plain_server, "server data still open"}},
      {.name = "http2_negotiation",
       .client_alpn = {kHttp2, kHttp11},
       .server_alpn = {kHttp2, kHttp11},
       .steps = {{kHandshake}},
       .expected = {"client ready h2", "server ready h2"}},
      {.name = "http1_negotiation",
       .client_alpn = {kHttp2, kHttp11},
       .server_alpn = {kHttp11},
       .steps = {{kHandshake}},
       .expected = {"client ready http/1.1", "server ready http/1.1"}},
      {.name = "untrusted_certificate",
       .verify = true,
       .steps = {{kHandshake}},
       .expected = {"client " + ErrorEvent(nexora::ProtoErrorCode::kTlsVerifyFailed),
                    "server " + ErrorEvent(nexora::ProtoErrorCode::kTlsHandshakeFailed)}},
      {.name = "damaged_record",
       .steps = {{kHandshake}, {kWrite, true, "intact"}, {kDamage}, {kWrite, true, "damaged"}},
       .expected = {plain_client, "client " + ErrorEvent(nexora::ProtoErrorCode::kTlsHandshakeFailed), plain_server,
                    "server data intact", "server " + ErrorEvent(nexora::ProtoErrorCode::kTlsHandshakeFailed)}},
  };
  std::vector<Case> cases;
  for (auto& dialogue : dialogues) {
    auto name = dialogue.name;
    auto expected = dialogue.expected;
    cases.push_back({.name = std::move(name),
                     .expected = std::move(expected),
                     .decode = [dialogue = std::move(dialogue)](ChunkPlan plan, std::uint64_t seed, bool corrupted) {
                       return std::make_unique<TlsRun>(dialogue, plan, seed, corrupted)->Play(dialogue);
                     }});
  }
  return cases;
}

}  // namespace equiv
