// A WebSocket echo server on an ephemeral loopback port, for the Autobahn fuzzing client.
#include "proto_tls_detail/ws_endpoint.hpp"

int main(int argc, char** argv) {
  using namespace nexora::qual;
  constexpr std::string_view unchecked = "--mutant-unchecked-utf8";
  const Options options(argc, argv, 1, {unchecked});
  if (!options.Valid()) return 2;
  return Serve(kWebSocketStack, [mutant = options.Has(unchecked)](Socket socket) {
    WebSocketEndpoint endpoint(std::move(socket), nexora::WebSocketRole::kServer);
    if (mutant) endpoint.InjectUncheckedText();
    if (!endpoint.AcceptUpgrade()) return;
    // The fuzzing client judges how the connection ends.
    static_cast<void>(endpoint.Run([&](const nexora::WebSocketMessage& message) { return endpoint.Echo(message); }));
  });
}
