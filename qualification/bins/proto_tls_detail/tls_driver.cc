// TLS sessions and certificate checks of the production stack.
//
//   tls_driver client --port PORT --server-name NAME --ca FILE --alpn PROTOCOL [--cert FILE --key FILE]
//                     [--send FILE] [--expect FILE] [--until-peer-closes] [--mutant DEFECT]
//   tls_driver server --cert FILE --key FILE --alpn PROTOCOL [--ca FILE]
//   tls_driver verify --chains FILE
//
// A server prints its port first and returns every byte of one session. Both roles end with one line about the session.
#include "proto_tls_detail/tls_peer.hpp"
#include "proto_tls_detail/x509_verifier.hpp"

int main(int argc, char** argv) {
  using namespace nexora::qual;
  const std::string_view role = argc > 1 ? argv[1] : "";
  const Options options(argc, argv, 2, {"--until-peer-closes"});
  if (!options.Valid()) return 2;
  if (role == "verify") return VerifyChains(options.Text("--chains"));
  if (role == "client") return options.Has("--mutant") ? MutantTlsClient(options).Run() : TlsPeer(options).RunClient();
  if (role == "server") return TlsPeer(options).RunServer();
  return 2;
}
