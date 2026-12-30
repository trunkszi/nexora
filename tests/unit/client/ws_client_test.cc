#include <array>
#include <cstdlib>
#include <nexora/client/ws_client.hpp>
#include <nexora/server/ws_server.hpp>
#include <vector>

namespace {
void Check(bool condition) noexcept {
  if (!condition) std::abort();
}

struct PartialTimeoutTransport {
  std::size_t budget{0};
  std::vector<std::uint8_t> wire{};

  [[nodiscard]] nexora::Result<std::size_t> WriteSome(std::span<const std::uint8_t> data, std::uint32_t) noexcept {
    if (budget == 0) return std::unexpected(nexora::Error::Timeout());
    const std::size_t take = std::min(budget, data.size());
    wire.insert(wire.end(), data.data(), data.data() + take);
    budget -= take;
    return take;
  }

  [[nodiscard]] nexora::Result<void> WriteAll(std::span<const std::uint8_t> data, std::uint32_t) noexcept {
    const std::size_t take = std::min(budget, data.size());
    wire.insert(wire.end(), data.data(), data.data() + take);
    budget -= take;
    if (take < data.size()) return std::unexpected(nexora::Error::Timeout());
    return {};
  }

  [[nodiscard]] static nexora::Result<std::size_t> ReadSome(std::span<std::uint8_t>, std::uint32_t) noexcept { return 0uz; }
};

void FlushPartialWriteCommitsProgress() noexcept {
  // 部分写后超时必须立刻消费已写前缀，重刷不能重复发送已出线字节。
  nexora::WebSocketClient client;
  auto uri = nexora::Uri::Parse("ws://localhost/partial");
  Check(uri.has_value() && client.Start(*uri).has_value());
  const std::vector<std::uint8_t> expected(client.PendingOutput().begin(), client.PendingOutput().end());
  Check(expected.size() > 16);

  PartialTimeoutTransport transport{.budget = 7};
  auto first = client.Flush(transport, 10);
  Check(!first && first.error() == nexora::Error::Timeout());
  Check(transport.wire.size() == 7);

  transport.budget = expected.size();
  Check(client.Flush(transport, 10).has_value());
  Check(client.PendingOutput().empty());
  Check(transport.wire == expected);
}

void DriveOnceEofClosesClient() noexcept {
  // 对端关闭传输返回零字节 EOF 时，客户端必须转为关闭态而不能保持打开。
  nexora::WebSocketClient client;
  nexora::WebSocketServerSession server;
  nexora::Http1ServerCodec<> http1;
  auto uri = nexora::Uri::Parse("ws://localhost/eof");
  Check(uri.has_value() && client.Start(*uri).has_value());
  auto req = http1.DecodeRequest(client.PendingOutput());
  Check(req.has_value() && req->has_value());
  Check(client.ConsumeOutput(client.PendingOutput().size()).has_value());
  auto upgrade = server.AcceptUpgrade((**req).message);
  Check(upgrade.has_value());
  auto resp = http1.EncodeResponse(*upgrade);
  Check(resp.has_value() && client.Feed(resp->ReadableSpan()).has_value() && client.IsOpen());

  PartialTimeoutTransport eof_transport{.budget = 1024};
  auto drove = client.DriveOnce(eof_transport, 10);
  Check(!drove && drove.error() == nexora::Error::FromRuntime(nexora::RuntimeErrorCode::kConnectionClosed));
  Check(!client.IsOpen());
}

void ClientNegotiatesSubprotocol() noexcept {
  // 握手响应校验必须携带请求头，已提议子协议应通过且未提议子协议应被拒。
  auto uri = nexora::Uri::Parse("ws://localhost/proto");
  Check(uri.has_value());
  nexora::Headers<> offer;
  Check(offer.Add("sec-websocket-protocol", "chat, superchat").has_value());

  nexora::WebSocketClient accepted;
  Check(accepted.Start(*uri, offer).has_value());
  nexora::Http1ServerCodec<> http1;
  auto req = http1.DecodeRequest(accepted.PendingOutput());
  Check(req.has_value() && req->has_value());
  Check(accepted.ConsumeOutput(accepted.PendingOutput().size()).has_value());
  auto key = nexora::WebSocketHandshake::ValidateUpgradeRequest((**req).message);
  Check(key.has_value());

  nexora::Headers<> selected;
  Check(selected.Add("sec-websocket-protocol", "chat").has_value());
  auto upgrade = nexora::WebSocketHandshake::BuildUpgradeResponse(key->View(), selected);
  Check(upgrade.has_value());
  auto wire = http1.EncodeResponse(*upgrade);
  Check(wire.has_value());
  Check(accepted.Feed(wire->ReadableSpan()).has_value() && accepted.IsOpen());

  nexora::WebSocketClient rejected;
  Check(rejected.Start(*uri, offer).has_value());
  nexora::Http1ServerCodec<> http1_reject;
  auto req2 = http1_reject.DecodeRequest(rejected.PendingOutput());
  Check(req2.has_value() && req2->has_value());
  Check(rejected.ConsumeOutput(rejected.PendingOutput().size()).has_value());
  auto key2 = nexora::WebSocketHandshake::ValidateUpgradeRequest((**req2).message);
  Check(key2.has_value());
  nexora::Headers<> unoffered;
  Check(unoffered.Add("sec-websocket-protocol", "other").has_value());
  auto bad_upgrade = nexora::WebSocketHandshake::BuildUpgradeResponse(key2->View(), unoffered);
  Check(bad_upgrade.has_value());
  auto bad_wire = http1_reject.EncodeResponse(*bad_upgrade);
  Check(bad_wire.has_value());
  Check(!rejected.Feed(bad_wire->ReadableSpan()).has_value() && !rejected.IsOpen());
}
struct FeedAndCaptureTransport {
  std::vector<std::uint8_t> inbound{};
  std::size_t read_offset{0};
  std::size_t capacity{65536};
  std::vector<std::uint8_t> wire{};

  [[nodiscard]] nexora::Result<std::size_t> WriteSome(std::span<const std::uint8_t> data, std::uint32_t) noexcept {
    if (wire.size() == capacity) return std::unexpected(nexora::Error::Timeout());
    auto part = data.first(std::min(data.size(), capacity - wire.size()));
    wire.insert(wire.end(), part.begin(), part.end());
    return part.size();
  }

  [[nodiscard]] nexora::Result<std::size_t> ReadSome(std::span<std::uint8_t> out, std::uint32_t) noexcept {
    if (read_offset >= inbound.size()) return 0uz;
    const std::size_t take = std::min(out.size(), inbound.size() - read_offset);
    std::memcpy(out.data(), inbound.data() + read_offset, take);
    read_offset += take;
    return take;
  }
};

void ProtocolErrorFlushesCloseFrame() noexcept {
  // 客户端与服务端解码非法 WebSocket 帧失败时须向输出队列及传输层刷出关闭帧。
  nexora::WebSocketClient client;
  nexora::WebSocketServerSession server;
  nexora::Http1ServerCodec<> http1;
  auto uri = nexora::Uri::Parse("ws://localhost/errclose");
  Check(uri.has_value() && client.Start(*uri).has_value());
  auto req = http1.DecodeRequest(client.PendingOutput());
  Check(req.has_value() && req->has_value());
  Check(client.ConsumeOutput(client.PendingOutput().size()).has_value());
  auto upgrade = server.AcceptUpgrade((**req).message);
  Check(upgrade.has_value());
  auto resp = http1.EncodeResponse(*upgrade);
  Check(resp.has_value() && client.Feed(resp->ReadableSpan()).has_value() && client.IsOpen());

  FeedAndCaptureTransport transport{.inbound = {0x81, 0x02, 0xff, 0xfe}};
  auto drove = client.DriveOnce(transport, 100);
  Check(!drove && drove.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kWebSocketInvalidUtf8));
  Check(!client.IsOpen() && client.PendingOutput().empty() && !transport.wire.empty());
  nexora::WebSocketCodec<> server_decoder(nexora::WebSocketRole::kServer);
  auto client_close = server_decoder.DecodeMessage(transport.wire);
  Check(client_close.has_value() && client_close->message.has_value() &&
        client_close->message->kind == nexora::WebSocketMessageKind::kClose && client_close->message->close_code == 1007);

  constexpr std::array<std::uint8_t, 4> unmasked_client_text{0x81, 0x02, 'h', 'i'};
  auto fed = server.Feed(unmasked_client_text);
  Check(!fed && fed.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kWebSocketProtocolError));
  Check(!server.PendingOutput().empty());
  nexora::WebSocketCodec<> client_decoder(nexora::WebSocketRole::kClient);
  auto server_close = client_decoder.DecodeMessage(server.PendingOutput());
  Check(server_close.has_value() && server_close->message.has_value() &&
        server_close->message->kind == nexora::WebSocketMessageKind::kClose && server_close->message->close_code == 1002);
  Check(server.ConsumeOutput(server.PendingOutput().size()).has_value());
  Check(server.PendingOutput().empty());
}
}  // namespace
int main() {
  static_assert(nexora::detail::WebSocketConnectBudget(1000, 4) == 250);
  static_assert(nexora::detail::WebSocketConnectBudget(1, 2) == 1);
  static_assert(nexora::detail::WebSocketConnectBudget(0, 1) == 0);
  FlushPartialWriteCommitsProgress();
  DriveOnceEofClosesClient();
  ClientNegotiatesSubprotocol();
  ProtocolErrorFlushesCloseFrame();
  {
    nexora::WebSocketClient peer;
    auto endpoint = nexora::Uri::Parse("ws://localhost/");
    Check(endpoint && peer.Start(*endpoint));
    nexora::Http1ServerCodec<> codec;
    auto req = codec.DecodeRequest(peer.PendingOutput());
    Check(req && *req && peer.ConsumeOutput(peer.PendingOutput().size()));
    nexora::WebSocketServerSession session;
    auto accepted = session.AcceptUpgrade((**req).message);
    Check(accepted.has_value());
    auto wire = codec.EncodeResponse(*accepted);
    Check(wire && peer.Feed(wire->ReadableSpan()));
    FeedAndCaptureTransport reply{.inbound = {0x88, 4, 3, 232, 'o', 'k'}};
    reply.capacity = 3;
    auto first = peer.DriveOnce(reply, 100);
    Check(!first && first.error() == nexora::Error::Timeout() && reply.wire.size() == 3 && !peer.PendingOutput().empty());
    reply.capacity = 128;
    Check(peer.Flush(reply, 100) && peer.PendingOutput().empty());
    auto decoder = nexora::WebSocketCodec<>::Server();
    auto close = decoder.DecodeMessage(reply.wire);
    Check(close && close->message && close->message->close_code == 1000 && close->message->payload.AsStringView() == "ok");
  }
  nexora::WebSocketClient client;
  nexora::WebSocketServerSession server;
  nexora::Http1ServerCodec<> http1;
  nexora::BytesMut<65536> input;
  nexora::BytesMut<65536> response;
  auto uri = nexora::Uri::Parse("ws://localhost/echo");
  Check(uri.has_value() && client.Start(*uri).has_value());
  Check(input.Append(client.PendingOutput()).has_value());
  Check(client.ConsumeOutput(client.PendingOutput().size()).has_value());
  auto request = http1.DecodeRequest(input.ReadableSpan());
  Check(request.has_value() && request->has_value());
  auto upgrade = server.AcceptUpgrade((**request).message);
  Check(upgrade.has_value());
  auto encoded = http1.EncodeResponse(*upgrade);
  Check(response.AppendString("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n").has_value());
  Check(encoded.has_value() && response.Append(encoded->ReadableSpan()).has_value());
  Check(server
            .Send(nexora::WebSocketMessage{.kind = nexora::WebSocketMessageKind::kText,
                                           .payload = nexora::Bytes::CopyFromString("push")})
            .has_value());
  Check(response.Append(server.PendingOutput()).has_value());
  Check(server.ConsumeOutput(server.PendingOutput().size()).has_value());
  Check(client.Feed(response.ReadableSpan()).has_value() && client.IsOpen());
  auto message = client.PollMessage();
  Check(message.has_value() && message->has_value() && (**message).payload.AsStringView() == "push");
  Check(client.SendText("echo").has_value());
  Check(server.Feed(client.PendingOutput()).has_value());
  Check(client.ConsumeOutput(client.PendingOutput().size()).has_value());
  message = server.PollMessage();
  Check(message.has_value() && message->has_value() && (**message).payload.AsStringView() == "echo");
  Check(client.Close().has_value() && !client.IsOpen());
  Check(!client.SendText("late"));
  Check(server.Feed(client.PendingOutput()).has_value());
  Check(client.ConsumeOutput(client.PendingOutput().size()).has_value());
  Check(client.Feed(server.PendingOutput()).has_value());
  message = client.PollMessage();
  Check(message.has_value() && message->has_value() && (**message).kind == nexora::WebSocketMessageKind::kClose);
}
