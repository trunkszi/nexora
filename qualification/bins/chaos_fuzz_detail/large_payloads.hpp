/** @file @brief Uploads and frames that do not fit into one TLS record, one receive buffer or one flow-control window. */
#pragma once
#include <pthread.h>

#include <nexora/client/http_client.hpp>
#include <nexora/http1/http1_codec.hpp>
#include <nexora/server/http_server.hpp>
#include <nexora/websocket/codec.hpp>
#include <nexora/websocket/handshake.hpp>

#include "chaos_fuzz_detail/peer_faults.hpp"

namespace chaos {

/// Runs one side of a connection on its own stack, because the message codecs return their buffers by value.
template <typename Body>
class PeerThread {
  static constexpr std::size_t kStackBytes = 128uz << 20U;
  pthread_t thread_{};
  Body body_;

 public:
  explicit PeerThread(Body body) : body_(std::move(body)) {
    pthread_attr_t attributes;
    Require(::pthread_attr_init(&attributes) == 0 && ::pthread_attr_setstacksize(&attributes, kStackBytes) == 0, "stack size");
    const auto entry = +[](void* self) -> void* {
      static_cast<PeerThread*>(self)->body_();
      return nullptr;
    };
    Require(::pthread_create(&thread_, &attributes, entry, this) == 0, "creating a thread");
    static_cast<void>(::pthread_attr_destroy(&attributes));
  }
  PeerThread(const PeerThread&) = delete ("the thread refers to this object");
  PeerThread& operator=(const PeerThread&) = delete ("the thread refers to this object");
  ~PeerThread() noexcept { static_cast<void>(::pthread_join(thread_, nullptr)); }
};

/// Compares each uploaded body with the expected bytes and sends the body back.
class UploadService {
  std::uint64_t corrupted_{0};

 public:
  [[nodiscard]] nexora::Result<void> Call(nexora::RequestContext& context, nexora::Request request,
                                          nexora::Responder responder) noexcept {
    std::vector<std::uint8_t> expected(request.body.Size());
    FillPattern(expected, expected.size());
    if (context.version != nexora::Version::kHttp2 || !std::ranges::equal(request.body.Span(), expected)) ++corrupted_;
    return responder.Respond(nexora::Response::Ok(std::move(request.body)));
  }
  [[nodiscard]] std::uint64_t Corrupted() const noexcept { return corrupted_; }
};

/// Uploads each body over HTTP/2 and TLS, with one ring for the client and one for the server.
[[nodiscard]] inline Metrics LargeHttpsUpload(std::uint64_t uploads, Totals& totals) {
  constexpr std::array<std::size_t, 2> kBodies{65'537, 1'048'576};
  std::uint64_t done = 0;
  std::uint64_t corrupted = 0;
  std::size_t largest = 0;
  auto server_config = Take(nexora::TlsServerConfig::SelfSignedForLocalhost(), "the server configuration");
  const auto client_config = Take(nexora::TlsClientConfig::CreateInsecureForTest(), "the client configuration");
  Require(server_config.SetAlpn(nexora::ServerConfig{}.PreferredAlpn()).has_value(), "the protocols of the server");
  while (done < uploads) {
    for (const auto mode : {RingMode::kEventDriven, RingMode::kSqPoll}) {
      const auto listener = Take(nexora::LoopbackListener::Bind(), "listening");
      UploadService service;
      {
        PeerThread server([&] {
          LiveRing ring(mode);
          {
            nexora::SecureStream stream(*ring);
            Require(stream.Accept(listener.RawFd(), kPeerTimeoutMs) && stream.StartServer(server_config, kPeerTimeoutMs),
                    "accepting a TLS connection");
            const auto http = std::make_unique<nexora::HttpServer>(nexora::HttpService::Bind<&UploadService::Call>(service),
                                                                   nexora::ServerConfig{.max_body_size = kBodies.back()});
            http->SetDefaultScheme(nexora::Scheme::kHttps);
            Require(http->SetNegotiatedAlpn(stream.Alpn()).has_value(), "selecting HTTP/2");
            while (http->ServeOnce(stream, kPeerTimeoutMs)) {
            }
          }
          auto parked = nexora::detail::PrivateRingRoute();
          Settle(*ring, parked);
          totals.CloseThread();
        });
        LiveRing ring(mode);
        auto resolver = cares::Resolver<>::FromSystem(*ring);
        Require(resolver.has_value(), "creating the resolver");
        nexora::ClientConfig config;
        config.max_body_size = config.max_request_body_size = kBodies.back();
        config.tls_config = &client_config;
        nexora::HttpClient client(*ring, *resolver, config, nexora::detail::PrivateRingRoute());
        for (const auto size : kBodies) {
          std::vector<std::uint8_t> body(size);
          FillPattern(body, size);
          const auto request = Take(nexora::Request::Post("https://localhost:" + std::to_string(listener.Port()) + "/upload",
                                                          nexora::Bytes::CopyFromSlice(body)),
                                    "building a request");
          const auto response = client.Execute(request, kPeerTimeoutMs);
          Require(response && response->status.AsU16() == 200 && client.IsHttp2(), "an upload failed");
          if (!std::ranges::equal(response->body.Span(), body)) ++corrupted;
          largest = std::max(largest, response->body.Size());
          ++done;
        }
        Require(client.Shutdown(kPeerTimeoutMs).has_value() && client.ParkedCount() == 0, "the client did not shut down");
      }
      corrupted += service.Corrupted();
    }
  }
  Metrics metrics;
  Add(metrics, "uploads", done);
  Add(metrics, "largest_body_bytes", largest);
  Add(metrics, "corrupted_bodies", corrupted);
  return metrics;
}

inline constexpr std::size_t kFrameBytes = 4'194'305;
using FrameCodec = nexora::WebSocketCodec<kFrameBytes>;

/// Reads until the decoder returns a message. The decoder keeps every byte that it consumed.
template <typename Decode>
[[nodiscard]] auto ReadHead(nexora::SecureStream& stream, Decode&& decode) noexcept {
  std::array<std::uint8_t, 4096> bytes{};
  for (;;) {
    const auto size = Take(stream.ReadSome(bytes, kPeerTimeoutMs), "reading a head");
    Require(size != 0, "the peer closed the connection before the upgrade");
    auto decoded = decode(std::span<const std::uint8_t>(bytes).first(size));
    Require(decoded.has_value(), "decoding a head");
    if (!*decoded) continue;
    // Neither side sends a frame before it has seen the complete upgrade of its peer.
    Require((**decoded).consumed == size, "bytes follow the head");
    return std::move((**decoded).message);
  }
}

inline void SendFrame(nexora::SecureStream& stream, FrameCodec& codec, std::uint64_t seed) {
  std::vector<std::uint8_t> payload(kFrameBytes);
  FillPattern(payload, seed);
  const auto frame = codec.EncodeFrame({.opcode = nexora::WebSocketOpcode::kBinary, .payload = nexora::Bytes(payload)});
  Require(frame && stream.WriteAll(frame->ReadableSpan(), kPeerTimeoutMs), "sending a frame");
}

/// Returns the size of one complete binary frame, or 0 if its bytes are not exactly the expected ones.
[[nodiscard]] inline std::size_t ReceiveFrame(nexora::SecureStream& stream, FrameCodec& codec, std::uint64_t seed) {
  std::vector<std::uint8_t> bytes(65'536);
  for (;;) {
    const auto size = Take(stream.ReadSome(bytes, kPeerTimeoutMs), "reading a frame");
    Require(size != 0, "the peer closed the connection before the end of the frame");
    const auto decoded = codec.DecodeMessage(std::span(bytes).first(size));
    Require(decoded && decoded->consumed == size, "decoding a frame");
    if (!decoded->message) continue;
    std::vector<std::uint8_t> expected(kFrameBytes);
    FillPattern(expected, seed);
    const auto& message = *decoded->message;
    const bool intact =
        message.kind == nexora::WebSocketMessageKind::kBinary && std::ranges::equal(message.payload.Span(), expected);
    return intact ? message.payload.Size() : 0;
  }
}

/// Upgrades a TLS connection to WebSocket and sends one large frame in each direction.
[[nodiscard]] inline Metrics LargeWssFrame(std::uint64_t frames, Totals& totals) {
  constexpr std::array kAlpn{nexora::AlpnProtocol::kHttp11};
  std::atomic<std::uint64_t> received{0};
  std::atomic<std::uint64_t> corrupted{0};
  std::atomic<std::size_t> smallest{kFrameBytes};
  auto server_config = Take(nexora::TlsServerConfig::SelfSignedForLocalhost(), "the server configuration");
  const auto client_config = Take(nexora::TlsClientConfig::CreateInsecureForTest(), "the client configuration");
  Require(server_config.SetAlpn(kAlpn).has_value(), "the protocols of the server");
  while (received < frames) {
    for (const auto mode : {RingMode::kEventDriven, RingMode::kSqPoll}) {
      const auto listener = Take(nexora::LoopbackListener::Bind(), "listening");
      const auto receive = [&](nexora::SecureStream& stream, FrameCodec& codec, std::uint64_t seed) {
        const auto size = ReceiveFrame(stream, codec, seed);
        if (size == 0) ++corrupted;
        if (size != kFrameBytes) smallest = size;
        ++received;
      };
      PeerThread server([&] {
        LiveRing ring(mode);
        {
          nexora::SecureStream stream(*ring);
          Require(stream.Accept(listener.RawFd(), kPeerTimeoutMs) && stream.StartServer(server_config, kPeerTimeoutMs),
                  "accepting a TLS connection");
          nexora::Http1ServerCodec<> http;
          const auto request =
              ReadHead(stream, [&http](std::span<const std::uint8_t> bytes) noexcept { return http.DecodeRequest(bytes); });
          const auto key = Take(nexora::WebSocketHandshake::ValidateUpgradeRequest(request), "the upgrade request");
          const auto head =
              http.EncodeResponse(Take(nexora::WebSocketHandshake::BuildUpgradeResponse(key.View()), "upgrading"));
          Require(head && stream.WriteAll(head->ReadableSpan(), kPeerTimeoutMs), "answering the upgrade");
          const auto codec = std::make_unique<FrameCodec>(nexora::WebSocketRole::kServer);
          receive(stream, *codec, 1);
          SendFrame(stream, *codec, 2);
          std::array<std::uint8_t, 1> end{};
          Require(Take(stream.ReadSome(end, kPeerTimeoutMs), "waiting for the end") == 0, "bytes follow the last frame");
        }
        auto parked = nexora::detail::PrivateRingRoute();
        Settle(*ring, parked);
        totals.CloseThread();
      });
      PeerThread client([&] {
        LiveRing ring(mode);
        {
          nexora::SecureStream stream(*ring);
          Require(stream.Connect(Loopback(listener.Port()), kPeerTimeoutMs) &&
                      stream.StartClient(client_config, "localhost", kPeerTimeoutMs, kAlpn),
                  "opening a TLS connection");
          const auto uri =
              Take(nexora::Uri::Parse("wss://localhost:" + std::to_string(listener.Port()) + "/frames"), "the URI");
          const auto key = Take(nexora::WebSocketHandshake::GenerateKey(listener.Port()), "generating a key");
          nexora::Http1ClientCodec<> http;
          const auto head =
              http.EncodeRequest(Take(nexora::WebSocketHandshake::BuildUpgradeRequest(uri, key.View()), "the upgrade request"));
          Require(head && stream.WriteAll(head->ReadableSpan(), kPeerTimeoutMs), "requesting the upgrade");
          const auto response = ReadHead(stream, [&http](std::span<const std::uint8_t> bytes) noexcept {
            return http.DecodeResponse(bytes, nexora::Method::kGet);
          });
          Require(nexora::WebSocketHandshake::ValidateUpgradeResponse(response, key.View()).has_value(),
                  "the upgrade response");
          const auto codec = std::make_unique<FrameCodec>(nexora::WebSocketRole::kClient);
          SendFrame(stream, *codec, 1);
          receive(stream, *codec, 2);
          Require(stream.SendCloseNotify(kPeerTimeoutMs).has_value(), "closing the TLS connection");
        }
        auto parked = nexora::detail::PrivateRingRoute();
        Settle(*ring, parked);
        totals.CloseThread();
      });
    }
  }
  Metrics metrics;
  Add(metrics, "frames", received);
  Add(metrics, "largest_frame_bytes", smallest);
  Add(metrics, "corrupted_frames", corrupted);
  return metrics;
}

}  // namespace chaos
