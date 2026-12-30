// One TLS session of the production stack on a loopback connection, as a client or as an echo server.
#pragma once

#include <memory>
#include <nexora/nexora.hpp>
#include <string>
#include <vector>

#include "proto_tls_detail/loopback.hpp"

namespace nexora::qual {

/** Where a session ended. A session is complete after the close_notify of the peer. */
struct SessionReport {
  std::string_view stage{"config"};
  std::string error{"none"};
  std::string_view alpn{"none"};
  std::size_t received{0};

  [[nodiscard]] int Print() const {
    std::printf("stage=%s error=%s alpn=%s received=%zu\n", std::string(stage).c_str(), error.c_str(),
                std::string(alpn).c_str(), received);
    return std::fflush(stdout) == 0 && error == "none" ? 0 : 1;
  }
};

[[nodiscard]] inline std::string_view AlpnName(AlpnProtocol protocol) noexcept {
  switch (protocol) {
    case AlpnProtocol::kNone:
      return "none";
    case AlpnProtocol::kHttp11:
      return "http/1.1";
    case AlpnProtocol::kHttp2:
      return "h2";
  }
  return "unknown";
}

[[nodiscard]] inline std::optional<AlpnProtocol> ParseAlpn(std::string_view name) noexcept {
  if (name == "h2") return AlpnProtocol::kHttp2;
  if (name == "http/1.1") return AlpnProtocol::kHttp11;
  return std::nullopt;
}

class TlsPeer {
 public:
  static constexpr std::uint32_t kTimeoutMs = 10'000;

  explicit TlsPeer(const Options& options) : options_(options) {}

  [[nodiscard]] int RunClient() {
    if (const auto done = Client(); !done) report_.error = AsWord(done.error());
    return report_.Print();
  }

  [[nodiscard]] int RunServer() {
    if (const auto done = Server(); !done) report_.error = AsWord(done.error());
    return report_.Print();
  }

 private:
  using CreatedProactor = decltype(uring::Proactor::Create());

  [[nodiscard]] Result<void> Client() {
    const auto alpn = ParseAlpn(options_.Text("--alpn"));
    const auto port = options_.Number("--port");
    const auto request = options_.Has("--send") ? ReadFile(options_.Text("--send")) : std::string();
    const auto wanted = options_.Has("--expect") ? ReadFile(options_.Text("--expect")) : std::string();
    if (!alpn || !port || *port > 65'535 || !request || !wanted) return std::unexpected(Error::InvalidArgument());
    auto config = TlsClientConfig::CreateDefault();
    if (!config) return std::unexpected(config.error());
    if (auto trust = config->SetCaCertFile(options_.Text("--ca")); !trust) return trust;
    if (options_.Has("--cert")) {
      if (auto own = config->SetClientIdentityFiles(options_.Text("--cert"), options_.Text("--key")); !own) return own;
    }
    if (auto required = config->SetRequiredAlpn(*alpn); !required) return required;

    if (auto opened = OpenStream(); !opened) return opened;
    report_.stage = "connect";
    const cares::Endpoint endpoint{cares::IpAddress::FromV4({127, 0, 0, 1}), static_cast<std::uint16_t>(*port)};
    if (auto connected = stream_->Connect(endpoint, kTimeoutMs); !connected) return connected;
    report_.stage = "handshake";
    if (auto started = stream_->StartClient(*config, options_.Text("--server-name"), kTimeoutMs); !started) return started;
    report_.stage = "exchange";
    report_.alpn = AlpnName(stream_->Alpn());
    if (auto sent = stream_->WriteAll(AsBytes(*request), kTimeoutMs); !sent) return sent;
    return Receive(*wanted);
  }

  /** Reads until the expected bytes have arrived, closes the session, and reads on until the peer closes it too. */
  [[nodiscard]] Result<void> Receive(std::string_view wanted) {
    std::string received;
    bool closing = options_.Has("--until-peer-closes");
    std::vector<std::uint8_t> buffer(16'384);
    while (true) {
      if (!closing && received.contains(wanted)) {
        if (auto closed = stream_->SendCloseNotify(kTimeoutMs); !closed) return closed;
        closing = true;
        report_.stage = "closing";
      }
      const auto count = stream_->ReadSome(buffer, kTimeoutMs);
      if (!count) return std::unexpected(count.error());
      if (*count == 0) break;
      received += AsText(std::span(buffer).first(*count));
      report_.received = received.size();
    }
    if (!received.contains(wanted)) return std::unexpected(Error::FromProto(ProtoErrorCode::kIncomplete));
    report_.stage = "complete";
    return {};
  }

  [[nodiscard]] Result<void> Server() {
    const auto alpn = ParseAlpn(options_.Text("--alpn"));
    if (!alpn) return std::unexpected(Error::InvalidArgument());
    const auto cert = options_.Text("--cert");
    const auto key = options_.Text("--key");
    auto config = options_.Has("--ca") ? TlsServerConfig::FromPemFilesWithClientAuth(cert, key, options_.Text("--ca"))
                                       : TlsServerConfig::FromPemFiles(cert, key);
    if (!config) return std::unexpected(config.error());
    if (auto required = config->SetRequiredAlpn(*alpn); !required) return required;

    if (auto opened = OpenStream(); !opened) return opened;
    report_.stage = "connect";
    const auto listener = LoopbackListener::Bind();
    if (!listener) return std::unexpected(listener.error());
    std::printf("%u\n", unsigned{listener->Port()});
    if (std::fflush(stdout) != 0) return std::unexpected(Error::FromErrno(errno));
    if (auto accepted = stream_->Accept(listener->RawFd(), kTimeoutMs); !accepted) return accepted;
    report_.stage = "handshake";
    if (auto started = stream_->StartServer(*config, kTimeoutMs); !started) return started;
    report_.stage = "exchange";
    report_.alpn = AlpnName(stream_->Alpn());
    std::vector<std::uint8_t> buffer(16'384);
    while (true) {
      const auto count = stream_->ReadSome(buffer, kTimeoutMs);
      if (!count) return std::unexpected(count.error());
      if (*count == 0) break;
      report_.received += *count;
      if (auto sent = stream_->WriteAll(std::span(buffer).first(*count), kTimeoutMs); !sent) return sent;
    }
    if (auto closed = stream_->SendCloseNotify(kTimeoutMs); !closed) return closed;
    report_.stage = "complete";
    return {};
  }

  [[nodiscard]] Result<void> OpenStream() {
    // A proactor cannot move, so it is constructed in place.
    proactor_.reset(new CreatedProactor(uring::Proactor::Create()));
    if (!*proactor_) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kUringError));
    stream_ = std::make_unique<SecureStream>(**proactor_);
    return {};
  }

  const Options& options_;
  SessionReport report_{};
  std::unique_ptr<CreatedProactor> proactor_{};
  std::unique_ptr<SecureStream> stream_{};
};

/**
 * The client of the negative controls. The production session offers no way to weaken its policy, so this client builds
 * its own session on the production context, with one deliberate defect.
 */
class MutantTlsClient {
 public:
  explicit MutantTlsClient(const Options& options) : options_(options) {}

  [[nodiscard]] int Run() const {
    SessionReport report;
    if (const auto done = Handshake(report); !done) report.error = AsWord(done.error());
    return report.Print();
  }

 private:
  [[nodiscard]] Result<void> Handshake(SessionReport& report) const {
    const auto mutant = options_.Text("--mutant");
    const bool skip_name = mutant == "skip-hostname-check";
    const bool accept_tls12 = mutant == "accept-tls12";
    const auto alpn = ParseAlpn(options_.Text("--alpn"));
    const auto port = options_.Number("--port");
    if (skip_name == accept_tls12 || !alpn || !port || *port > 65'535) return std::unexpected(Error::InvalidArgument());
    const auto roots = detail::ReadPemFile(options_.Text("--ca"));
    if (!roots) return std::unexpected(roots.error());
    const auto raw_context = detail::MakeCtx(detail::VerifyMode::kPeer);
    if (!raw_context) return std::unexpected(raw_context.error());
    const bssl::UniquePtr<SSL_CTX> context(*raw_context);
    if (auto trust = detail::ReplacePemTrust(context.get(), *roots); !trust) return trust;
    if (accept_tls12 && SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) != 1)
      return std::unexpected(detail::ConfigError());

    const std::string name(options_.Text("--server-name"));
    const auto offer = detail::EncodeAlpn({&*alpn, 1});
    const bssl::UniquePtr<SSL> ssl(SSL_new(context.get()));
    if (!offer || !ssl || SSL_set_tlsext_host_name(ssl.get(), name.c_str()) != 1 ||
        SSL_set_alpn_protos(ssl.get(), offer->bytes.data(), offer->len) != 0)
      return std::unexpected(detail::ConfigError());
    if (!skip_name && X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl.get()), name.data(), name.size()) != 1)
      return std::unexpected(detail::ConfigError());
    const auto socket = Socket::Connect(static_cast<std::uint16_t>(*port));
    if (!socket || SSL_set_fd(ssl.get(), socket->RawFd()) != 1) return std::unexpected(Error::FromErrno(errno));
    report.stage = "handshake";
    if (SSL_connect(ssl.get()) != 1) return std::unexpected(Error::FromProto(ProtoErrorCode::kTlsHandshakeFailed));
    static_cast<void>(SSL_shutdown(ssl.get()));
    report.alpn = AlpnName(*alpn);
    report.stage = "complete";
    return {};
  }

  const Options& options_;
};

}  // namespace nexora::qual
