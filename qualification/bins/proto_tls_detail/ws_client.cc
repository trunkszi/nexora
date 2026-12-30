// Drives every case of an Autobahn fuzzing server as an echo client and prints the number of executed cases.
#include <string>

#include "proto_tls_detail/ws_endpoint.hpp"

namespace {

using namespace nexora::qual;

class FuzzingServer {
 public:
  FuzzingServer(std::uint16_t port, std::string_view agent) : port_(port), agent_(agent) {}

  [[nodiscard]] int RunCases() {
    std::string count_text;
    const bool counted = Visit("/getCaseCount", [&](auto&, const nexora::WebSocketMessage& message) {
      count_text = AsText(message.payload.Span());
      return true;
    });
    std::uint32_t count = 0;
    const auto end = count_text.data() + count_text.size();
    if (!counted || std::from_chars(count_text.data(), end, count).ptr != end || count == 0) return 1;
    std::uint32_t executed = 0;
    for (std::uint32_t test = 1; test <= count; ++test) {
      // Many cases end without a closing handshake on purpose. The fuzzing server judges them.
      static_cast<void>(Visit("/runCase?case=" + std::to_string(test) + "&agent=" + agent_,
                              [](auto& endpoint, const nexora::WebSocketMessage& message) { return endpoint.Echo(message); }));
      if (!connected_) return 1;
      ++executed;
    }
    if (!Visit("/updateReports?agent=" + agent_, [](auto&, const nexora::WebSocketMessage&) { return true; })) return 1;
    std::printf("%u\n", executed);
    return 0;
  }

 private:
  template <typename OnMessage>
  [[nodiscard]] bool Visit(const std::string& target, OnMessage on_message) {
    connected_ = false;
    auto socket = Socket::Connect(port_);
    if (!socket) return false;
    WebSocketEndpoint endpoint(std::move(*socket), nexora::WebSocketRole::kClient);
    connected_ = endpoint.RequestUpgrade("ws://127.0.0.1:" + std::to_string(port_) + target, ++seed_);
    return connected_ && endpoint.Run([&](const nexora::WebSocketMessage& message) { return on_message(endpoint, message); });
  }

  std::uint16_t port_;
  std::string agent_;
  std::uint64_t seed_{0};
  bool connected_{false};
};

}  // namespace

int main(int argc, char** argv) {
  const Options options(argc, argv, 1, {});
  const auto port = options.Number("--port");
  if (!options.Valid() || !port || *port > 65'535 || !options.Has("--agent")) return 2;
  int code = 1;
  const auto thread = Spawn(
      kWebSocketStack, [&] { code = FuzzingServer(static_cast<std::uint16_t>(*port), options.Text("--agent")).RunCases(); });
  return thread && ::pthread_join(*thread, nullptr) == 0 ? code : 1;
}
