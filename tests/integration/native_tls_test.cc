#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cares/resolver/resolver.hpp>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <nexora/server/listener.hpp>
#include <nexora/socket/tcp_transport.hpp>
#include <nexora/transport/secure_stream.hpp>
#include <source_location>
#include <vector>

namespace {
void Check(bool value, std::source_location location = std::source_location::current()) noexcept {
  if (!value) {
    std::fprintf(stderr, "native_tls:%u failed\n", location.line());
    std::abort();
  }
}

void WireAlert(bool secure) {
  auto listener = nexora::LoopbackListener::Bind();
  auto config = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto ring = uring::Proactor::Create();
  Check(listener && config && ring);
  auto resolver = cares::Resolver<>::Create(*ring, {});
  Check(resolver.has_value());
  nexora::TcpTransport client;
  Check(client.ConnectHost(*resolver, "127.0.0.1", listener->Port(), 2000).has_value());
  constexpr std::array<std::uint8_t, 5> invalid{22, 3, 3, 65, 1};
  Check(client.WriteAll(invalid, 2000).has_value());
  if (secure) {
    nexora::SecureStream server(*ring);
    Check(server.Accept(listener->RawFd(), 2000).has_value());
    Check(!server.StartServer(*config, 2000));
  } else {
    int fd = ::accept4(listener->RawFd(), nullptr, nullptr, SOCK_NONBLOCK);
    Check(fd >= 0);
    Check(!nexora::TlsTransport::AcceptServer(nexora::TcpTransport(fd), *config, 2000));
  }
  std::array<std::uint8_t, 7> alert{};
  Check(client.ReadSome(alert, 2000) == 7U);
  Check(alert[0] == 21 && alert[5] == 2 && alert[6] == 22);
}
void EncryptedAlert(bool secure) {
  auto listener = nexora::TcpListener::BindLoopbackV4(0);
  auto server_config = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto client_config = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(listener && server_config && client_config);
  auto child = ::fork();
  Check(child >= 0);
  if (child == 0) {
    auto accepted = listener->Accept(2000);
    Check(accepted.has_value());
    std::array<std::uint8_t, 1> byte{};
    if (secure) {
      auto ring = uring::Proactor::Create();
      Check(ring.has_value());
      nexora::SecureStream server(*ring);
      Check(server.Adopt(accepted->ReleaseFd()).has_value());
      Check(server.StartServer(*server_config, 2000).has_value());
      Check(server.WriteAll(byte, 2000).has_value());
      Check(!server.ReadSome(byte, 2000) && !server.IsOpen());
    } else {
      auto server = nexora::TlsTransport::AcceptServer(std::move(*accepted), *server_config, 2000);
      Check(server && server->WriteAll(byte, 2000));
      Check(!server->ReadSome(byte, 2000) && !server->IsOpen());
    }
    std::_Exit(0);
  }
  auto client = nexora::TlsTransport::ConnectClient(listener->LocalEndpoint(), *client_config, "localhost", 2000);
  Check(client.has_value());
  // Keep the invalid record out of the server's final handshake read.
  std::array<std::uint8_t, 1> ready{};
  Check(client->ReadSome(ready, 2000) == 1U);
  constexpr std::array<std::uint8_t, 5> overflow{23, 3, 3, 64, 18};
  Check(client->Tcp().WriteAll(overflow, 2000).has_value());
  std::array<std::uint8_t, 24> alert{};
  std::size_t total = 0;
  while (total < alert.size()) {
    auto read = client->Tcp().ReadSome(std::span(alert).subspan(total), 2000);
    Check(read && *read > 0);
    total += *read;
  }
  Check(alert[0] == 23 && alert[3] == 0 && alert[4] == 19);
  int status = 0;
  Check(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

void Exchange(bool insecure, bool http11 = false) noexcept {
  const auto expected = http11 ? nexora::AlpnProtocol::kHttp11 : nexora::AlpnProtocol::kHttp2;
  auto listener = nexora::LoopbackListener::Bind();
  auto server_config = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto client_config = insecure ? nexora::TlsClientConfig::CreateInsecureForTest() : nexora::TlsClientConfig::CreateDefault();
  Check(listener.has_value() && server_config.has_value() && client_config.has_value());
  constexpr std::array protocols{nexora::AlpnProtocol::kHttp2, nexora::AlpnProtocol::kHttp11};
  Check(server_config->SetAlpn(protocols).has_value());
  const auto child = ::fork();
  Check(child >= 0);
  if (child == 0) {
    auto ring = uring::Proactor::Create();
    if (!ring) std::_Exit(1);
    nexora::SecureStream server(*ring);
    if (!server.Accept(listener->RawFd(), 2000)) std::_Exit(2);
    auto secured = server.StartServer(*server_config, 2000);
    if (!insecure) std::_Exit(secured ? 3 : 0);
    if (!secured || server.Alpn() != expected) std::_Exit(4);
    std::array<std::uint8_t, 4> bytes{};
    auto read = server.ReadSome(bytes, 2000);
    if (!read || *read != 4 || !server.WriteAll(bytes, 2000) || !server.SendCloseNotify(2000)) std::_Exit(5);
    read = server.ReadSome(bytes, 2000);
    std::_Exit(read && *read == 0 ? 0 : 6);
  }
  {
    auto ring = uring::Proactor::Create();
    Check(ring.has_value());
    nexora::SecureStream client(*ring);
    const cares::Endpoint endpoint{cares::IpAddress::FromV4HostOrder(0x7f000001U), listener->Port()};
    Check(client.Connect(endpoint, 2000).has_value());
    constexpr std::array offer{nexora::AlpnProtocol::kHttp11};
    auto secured = http11 ? client.StartClient(*client_config, "localhost", 2000, offer)
                          : client.StartClient(*client_config, "localhost", 2000);
    if (!insecure) {
      Check(!secured && secured.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsVerifyFailed));
    } else {
      Check(secured.has_value() && client.Alpn() == expected);
      constexpr std::array<std::uint8_t, 4> request{4, 3, 2, 1};
      Check(client.WriteAll(request, 2000).has_value());
      std::array<std::uint8_t, 4> response{};
      auto read = client.ReadSome(response, 2000);
      Check(read.has_value() && *read == 4 && response == request);
      read = client.ReadSome(response, 2000);
      Check(read.has_value() && *read == 0);
      Check(client.SendCloseNotify(2000).has_value());
    }
  }
  int status = 0;
  Check(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

void LosslessTlsFlushAndDeferredReadError() noexcept {
  auto server_config = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto client_config = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(server_config.has_value() && client_config.has_value());

  // 1. TlsTransport lossless ciphertext flush across saturated send buffer + timeout, then recovery.
  {
    auto listener = nexora::TcpListener::BindLoopbackV4(0);
    Check(listener.has_value());
    // Cap server receive buffer before accept() so loopback TCP autotuning cannot absorb writes during Flush(2).
    const int small_rcv = 4096;
    Check(::setsockopt(listener->Fd(), SOL_SOCKET, SO_RCVBUF, &small_rcv, sizeof(small_rcv)) == 0);
    std::array<int, 2> sync_pipe{};
    Check(::pipe(sync_pipe.data()) == 0);

    std::vector<std::uint8_t> big_payload(524288);
    for (std::size_t i = 0; i < big_payload.size(); ++i) big_payload[i] = static_cast<std::uint8_t>((i * 13U) & 0xffU);

    const auto child = ::fork();
    Check(child >= 0);
    if (child == 0) {
      ::close(sync_pipe[1]);
      auto accepted_tcp = listener->Accept(2000);
      if (!accepted_tcp) std::_Exit(1);
      auto srv = nexora::TlsTransport::AcceptServer(std::move(*accepted_tcp), *server_config, 2000);
      if (!srv) std::_Exit(2);
      // Wait until parent hits WriteSome/Flush timeout with unsent ciphertext queued in pending_cipher_.
      char go = 0;
      if (::read(sync_pipe[0], &go, 1) != 1) std::_Exit(3);
      std::size_t total = 0;
      std::array<std::uint8_t, 8192> chunk{};
      while (total < big_payload.size()) {
        auto n = srv->ReadSome(chunk, 3000);
        if (!n || *n == 0) std::_Exit(4);
        if (std::memcmp(chunk.data(), big_payload.data() + total, *n) != 0) std::_Exit(5);
        total += *n;
      }
      // Also send back 6 bytes for deferred-flush-error ReadSome test!
      constexpr std::array<std::uint8_t, 6> reply{'i', 'n', 't', 'a', 'c', 't'};
      if (!srv->WriteAll(reply, 2000)) std::_Exit(6);
      ::close(sync_pipe[0]);
      std::_Exit(0);
    }
    ::close(sync_pipe[0]);
    auto cli = nexora::TlsTransport::ConnectClient(listener->LocalEndpoint(), *client_config, "localhost", 2000);
    Check(cli.has_value());
    const int small_snd = 4096;
    Check(::setsockopt(cli->Tcp().Fd(), SOL_SOCKET, SO_SNDBUF, &small_snd, sizeof(small_snd)) == 0);

    // Fill both client SO_SNDBUF and server SO_RCVBUF until a 2 ms Flush genuinely times out.
    std::size_t sent_bytes = 0;
    while (sent_bytes < big_payload.size()) {
      const std::size_t step = std::min<std::size_t>(16384, big_payload.size() - sent_bytes);
      auto w = cli->WriteSome(std::span<const std::uint8_t>(big_payload.data() + sent_bytes, step), 0);
      if (!w) {
        Check(w.error() == nexora::Error::Timeout() && cli->HasPendingCiphertext());
        auto blocked = cli->Flush(2);
        if (!blocked && blocked.error() == nexora::Error::Timeout()) break;
        Check(blocked.has_value());
        continue;
      }
      Check(*w > 0);
      sent_bytes += *w;
      if (!cli->HasPendingCiphertext()) continue;
      auto blocked = cli->Flush(2);
      if (!blocked && blocked.error() == nexora::Error::Timeout()) break;
      Check(blocked.has_value());
    }
    Check(cli->HasPendingCiphertext());
    auto retry_timeout = cli->Flush(2);
    Check(!retry_timeout && retry_timeout.error() == nexora::Error::Timeout() && cli->HasPendingCiphertext());
    const int normal_snd = 262144;
    Check(::setsockopt(cli->Tcp().Fd(), SOL_SOCKET, SO_SNDBUF, &normal_snd, sizeof(normal_snd)) == 0);
    const char wake = 1;
    Check(::write(sync_pipe[1], &wake, 1) == 1);
    Check(cli->Flush(3000).has_value() && !cli->HasPendingCiphertext());
    if (sent_bytes < big_payload.size()) {
      Check(cli->WriteAll(std::span<const std::uint8_t>(big_payload.data() + sent_bytes, big_payload.size() - sent_bytes), 3000)
                .has_value());
    }

    // Read server's 6-byte reply into socket buffer, then buffer outbound TLS ciphertext while write-half is shut down:
    // ReadSome MUST deliver the 6 decrypted plaintext bytes FIRST and surface the flush error on the next ReadSome!
    std::array<std::uint8_t, 6> first_half{};
    auto r1 = cli->ReadSome(std::span<std::uint8_t>(first_half.data(), 3), 2000);
    Check(r1.has_value() && *r1 == 3);
    // Remaining 3 bytes ("act") are already decrypted inside TlsSession!
    // Stage outbound ciphertext via Tls()->WritePlaintext and shut down write half so Flush fails fatally with EPIPE.
    constexpr std::array<std::uint8_t, 4> outbound{'b', 'y', 'e', '!'};
    Check(cli->Tls()->WritePlaintext(outbound).has_value() && cli->HasPendingCiphertext());
    Check(::shutdown(cli->Tcp().Fd(), SHUT_WR) == 0);
    auto r2 = cli->ReadSome(std::span<std::uint8_t>(first_half.data() + 3, 3), 2000);
    Check(r2.has_value() && *r2 == 3 && std::string_view(reinterpret_cast<const char*>(first_half.data()), 6) == "intact");
    auto r3 = cli->ReadSome(first_half, 2000);
    Check(!r3 && r3.error() != nexora::Error::Timeout());

    ::close(sync_pipe[1]);
    int status = 0;
    Check(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }

  // 2. SecureStream lossless ciphertext flush across timeout_ms == 0 / small SO_SNDBUF + deferred flush error in ReadSome.
  {
    auto listener = nexora::LoopbackListener::Bind();
    Check(listener.has_value());
    std::array<int, 2> sync_pipe{};
    Check(::pipe(sync_pipe.data()) == 0);
    std::vector<std::uint8_t> payload(131072);
    for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>((i * 7U + 3U) & 0xffU);

    const auto child = ::fork();
    Check(child >= 0);
    if (child == 0) {
      ::close(sync_pipe[1]);
      auto ring = uring::Proactor::Create();
      if (!ring) std::_Exit(1);
      nexora::SecureStream srv(*ring);
      if (!srv.Accept(listener->RawFd(), 2000) || !srv.StartServer(*server_config, 2000)) std::_Exit(2);
      char go = 0;
      if (::read(sync_pipe[0], &go, 1) != 1) std::_Exit(3);
      std::size_t got = 0;
      std::array<std::uint8_t, 8192> buf{};
      while (got < payload.size()) {
        auto n = srv.ReadSome(buf, 3000);
        if (!n || *n == 0) std::_Exit(4);
        if (std::memcmp(buf.data(), payload.data() + got, *n) != 0) std::_Exit(5);
        got += *n;
      }
      ::close(sync_pipe[0]);
      std::_Exit(0);
    }
    ::close(sync_pipe[0]);
    auto ring = uring::Proactor::Create();
    Check(ring.has_value());
    nexora::SecureStream cli(*ring);
    const cares::Endpoint ep{cares::IpAddress::FromV4HostOrder(0x7f000001U), listener->Port()};
    Check(cli.Connect(ep, 2000).has_value() && cli.StartClient(*client_config, "localhost", 2000).has_value());
    std::size_t off = 0;
    while (off < payload.size()) {
      const std::size_t step = std::min<std::size_t>(16384, payload.size() - off);
      auto w = cli.WriteSome(std::span<const std::uint8_t>(payload.data() + off, step), 5);
      if (!w) {
        Check(w.error() == nexora::Error::Timeout() && cli.HasPendingCiphertext());
        break;
      }
      off += *w;
      if (cli.HasPendingCiphertext()) break;
    }
    const char wake = 1;
    Check(::write(sync_pipe[1], &wake, 1) == 1);
    Check(cli.Flush(3000).has_value() && !cli.HasPendingCiphertext());
    if (off < payload.size()) {
      Check(cli.WriteAll(std::span<const std::uint8_t>(payload.data() + off, payload.size() - off), 3000).has_value());
    }
    ::close(sync_pipe[1]);
    int status = 0;
    Check(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
}

void ReadPlainUnderTxPressure() noexcept {
  auto server_config = nexora::TlsServerConfig::SelfSignedForLocalhost();
  auto client_config = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(server_config.has_value() && client_config.has_value());
  constexpr std::array<std::uint8_t, 32> note{1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                                              17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
  auto listener = nexora::TcpListener::BindLoopbackV4(0);
  Check(listener.has_value());
  const int small_rcv = 4096;
  Check(::setsockopt(listener->Fd(), SOL_SOCKET, SO_RCVBUF, &small_rcv, sizeof(small_rcv)) == 0);
  std::array<int, 2> sync_pipe{};
  Check(::pipe(sync_pipe.data()) == 0);
  const auto child = ::fork();
  Check(child >= 0);
  if (child == 0) {
    ::close(sync_pipe[1]);
    auto accepted = listener->Accept(2000);
    if (!accepted) std::_Exit(1);
    auto srv = nexora::TlsTransport::AcceptServer(std::move(*accepted), *server_config, 2000);
    if (!srv || !srv->WriteAll(note, 2000)) std::_Exit(2);
    char go = 0;
    if (::read(sync_pipe[0], &go, 1) != 1) std::_Exit(3);
    ::close(sync_pipe[0]);
    std::_Exit(0);
  }
  ::close(sync_pipe[0]);
  auto cli = nexora::TlsTransport::ConnectClient(listener->LocalEndpoint(), *client_config, "localhost", 2000);
  Check(cli.has_value());
  std::array<std::uint8_t, 8> prefix{};
  auto head = cli->ReadSome(prefix, 2000);
  Check(head.has_value() && *head == 8 && std::memcmp(prefix.data(), note.data(), 8) == 0);
  const int small_snd = 4096;
  static_cast<void>(::setsockopt(cli->Tcp().Fd(), SOL_SOCKET, SO_SNDBUF, &small_snd, sizeof(small_snd)));
  std::vector<std::uint8_t> bulk(524288, 0x5a);
  bool pending = false;
  for (std::size_t off = 0; off < bulk.size();) {
    const std::size_t step = std::min<std::size_t>(16384, bulk.size() - off);
    auto wrote = cli->WriteSome(std::span<const std::uint8_t>(bulk.data() + off, step), 5);
    if (!wrote) {
      Check(wrote.error() == nexora::Error::Timeout());
      pending = cli->HasPendingCiphertext();
      break;
    }
    off += *wrote;
    if (cli->HasPendingCiphertext()) {
      pending = true;
      break;
    }
  }
  Check(pending);
  std::array<std::uint8_t, 24> rest{};
  const auto started = std::chrono::steady_clock::now();
  auto tail = cli->ReadSome(rest, 2000);
  const auto elapsed = std::chrono::steady_clock::now() - started;
  Check(tail.has_value() && *tail == 24 && std::memcmp(rest.data(), note.data() + 8, 24) == 0);
  Check(elapsed < std::chrono::milliseconds(100));
  const char wake = 1;
  Check(::write(sync_pipe[1], &wake, 1) == 1);
  ::close(sync_pipe[1]);
  int status = 0;
  Check(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

void TruncatedTlsReturnsIoError() noexcept {
  // 对端未发 close_notify 即关闭底层套接字时，TlsTransport 必须报截断错误而非干净 EOF。
  static_assert(!std::is_constructible_v<nexora::TlsTransport, nexora::TlsClientConfig&&, std::string_view>);
  auto server_config = nexora::TlsServerConfig::SelfSignedForLocalhost();
  Check(server_config.has_value());
  auto listener = nexora::TcpListener::BindLoopbackV4(0);
  Check(listener.has_value());
  const auto child = ::fork();
  Check(child >= 0);
  if (child == 0) {
    auto accepted = listener->Accept(2000);
    if (!accepted) std::_Exit(1);
    auto srv = nexora::TlsTransport::AcceptServer(std::move(*accepted), *server_config, 2000);
    if (!srv) std::_Exit(2);
    srv->Tcp().Close();
    std::_Exit(0);
  }
  nexora::Result<nexora::TlsTransport> cli = std::unexpected(nexora::Error::InvalidArgument());
  {
    auto scoped_cfg = nexora::TlsClientConfig::CreateInsecureForTest();
    Check(scoped_cfg.has_value());
    cli = nexora::TlsTransport::ConnectClient(listener->LocalEndpoint(), *scoped_cfg, "localhost", 2000);
  }
  Check(cli.has_value());
  std::array<std::uint8_t, 16> buf{};
  auto read = cli->ReadSome(buf, 2000);
  Check(!read && read.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kTlsIoError));
  int status = 0;
  Check(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

void FailedStartClientBlocksPlaintext() noexcept {
  // SecureStream 客户端 TLS 初始化失败后必须保持失败态，严禁回退为明文读写。
  auto listener = nexora::LoopbackListener::Bind();
  auto client_config = nexora::TlsClientConfig::CreateInsecureForTest();
  Check(listener.has_value() && client_config.has_value());
  const auto child = ::fork();
  Check(child >= 0);
  if (child == 0) {
    auto ring = uring::Proactor::Create();
    if (!ring) std::_Exit(1);
    nexora::SecureStream peer(*ring);
    if (!peer.Accept(listener->RawFd(), 2000)) std::_Exit(2);
    std::array<std::uint8_t, 16> buf{};
    auto read = peer.ReadSome(buf, 500);
    std::_Exit(read && *read == 0 ? 0 : 3);
  }
  {
    auto ring = uring::Proactor::Create();
    Check(ring.has_value());
    nexora::SecureStream cli(*ring);
    const cares::Endpoint ep{cares::IpAddress::FromV4HostOrder(0x7f000001U), listener->Port()};
    Check(cli.Connect(ep, 2000).has_value());
    auto started = cli.StartClient(*client_config, "bad..name", 2000);
    Check(!started && started.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kInvalidArgument));
    Check(cli.CurrentMode() == nexora::SecureStream::Mode::kFailed);
    Check(!cli.IsOpen());
    constexpr std::array<std::uint8_t, 5> secret{'p', 'l', 'a', 'i', 'n'};
    auto w1 = cli.WriteSome(secret, 500);
    Check(!w1 && w1.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kInvalidArgument));
    auto w2 = cli.WriteAll(secret, 500);
    Check(!w2 && w2.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kInvalidArgument));
    std::array<std::uint8_t, 8> out{};
    auto r1 = cli.ReadSome(out, 500);
    Check(!r1 && r1.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kInvalidArgument));
    cli.Close();
  }
  int status = 0;
  Check(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
}  // namespace
int main() {
  EncryptedAlert(false);
  EncryptedAlert(true);
  WireAlert(false);
  WireAlert(true);
  TruncatedTlsReturnsIoError();
  FailedStartClientBlocksPlaintext();
  Exchange(true);
  Exchange(true, true);
  Exchange(false);
  LosslessTlsFlushAndDeferredReadError();
  ReadPlainUnderTxPressure();
}
