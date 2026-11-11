#include <nexora/client/ws_client.hpp>

#include "../integration/support.hpp"

namespace {
struct EchoWebSocketAdapter {
  std::string_view expected_path{"/echo"};
  unsigned echoed{0};

  [[nodiscard]] bool HasWebSocketRoute(std::string_view path) const noexcept { return path == expected_path; }

  [[nodiscard]] nexora::Result<void> DispatchWebSocket(std::string_view, nexora::WebSocketServerSession& session,
                                                       nexora::WebSocketMessage message) noexcept {
    const auto owned = std::move(message);
    if (owned.kind == nexora::WebSocketMessageKind::kText) {
      ++echoed;
      return session.Send(owned);
    }
    return {};
  }
};

void ServerDrainsCloseOnBadFrame() {
  // 服务端在 WebSocket 会话收到非法帧时须经 DrainBrokenOutput 将关闭帧刷回对端管道。
  EchoWebSocketAdapter adapter;
  nexora::HttpServer server;
  server.BindWebSocket(adapter);
  nexora::WebSocketClient client;
  auto uri = nexora::Uri::Parse("ws://localhost/echo");
  test::Check(uri.has_value() && client.Start(*uri).has_value());
  test::Check(test::Transfer(client, server, 65536));
  test::Check(test::Transfer(server, client, 65536));
  test::Check(client.IsOpen() && server.WebSocket() != nullptr);

  auto pair = nexora::MemoryPipe::CreatePair();
  test::Check(pair.has_value());
  constexpr std::array<std::uint8_t, 4> unmasked_frame{0x81, 0x02, 'b', 'a'};
  test::Check(pair->client.WriteAll(unmasked_frame).has_value());
  auto served = server.ServeOnce(pair->server, 100);
  test::Check(!served && served.error() == nexora::Error::FromProto(nexora::ProtoErrorCode::kWebSocketProtocolError));

  std::array<std::uint8_t, 64> reply{};
  auto read = pair->client.ReadSome(reply, 100);
  test::Check(read.has_value() && *read >= 4);
  nexora::WebSocketCodec<> decoder(nexora::WebSocketRole::kClient);
  auto close_msg = decoder.DecodeMessage(std::span(reply).first(*read));
  test::Check(close_msg.has_value() && close_msg->message.has_value() &&
              close_msg->message->kind == nexora::WebSocketMessageKind::kClose && close_msg->message->close_code == 1002);
}
}  // namespace

int main() {
  ServerDrainsCloseOnBadFrame();
  EchoWebSocketAdapter adapter;
  nexora::HttpServer server;
  server.BindWebSocket(adapter);
  nexora::WebSocketClient client;
  auto uri = nexora::Uri::Parse("ws://localhost/echo");
  test::Check(uri.has_value() && client.Start(*uri).has_value());
  test::Check(test::Transfer(client, server, 65536));
  auto* websocket = server.WebSocket();
  test::Check(websocket != nullptr);
  test::Check(websocket
                  ->Send(nexora::WebSocketMessage{.kind = nexora::WebSocketMessageKind::kText,
                                                  .payload = nexora::Bytes::CopyFromString("push")})
                  .has_value());
  std::vector<std::uint8_t> coalesced;
  while (!server.PendingOutput().empty()) {
    const auto bytes = server.PendingOutput();
    coalesced.insert(coalesced.end(), bytes.begin(), bytes.end());
    test::Check(server.ConsumeOutput(bytes.size()).has_value());
  }
  test::Check(client.Feed(coalesced).has_value());
  test::Check(client.IsOpen());
  auto message = client.PollMessage();
  test::Check(message.has_value() && message->has_value() && (**message).payload.AsStringView() == "push");
  test::Check(client.SendText("echo").has_value());
  while (test::Transfer(client, server, 3)) {
  }
  test::Check(adapter.echoed == 1);
  while (test::Transfer(server, client, 2)) {
  }
  message = client.PollMessage();
  test::Check(message.has_value() && message->has_value() && (**message).payload.AsStringView() == "echo");
  test::Check(client.Close().has_value());
  while (test::Transfer(client, server)) {
  }
  while (test::Transfer(server, client)) {
  }
}
