// Serves HTTP/2 with prior knowledge on an ephemeral loopback port, for h2spec and the resilience attacks.
#include "proto_tls_detail/h2_origin.hpp"

int main(int argc, char** argv) {
  using namespace nexora::qual;
  constexpr std::string_view zero_update = "--mutant-accept-zero-window-update";
  constexpr std::string_view continuation = "--mutant-unbounded-continuation";
  const Options options(argc, argv, 1, {zero_update, continuation});
  if (!options.Valid()) return 2;
  const auto mutant = options.Has(zero_update)    ? H2Mutant::kAcceptZeroWindowUpdate
                      : options.Has(continuation) ? H2Mutant::kUnboundedContinuation
                                                  : H2Mutant::kNone;
  return Serve(std::size_t{1} << 23U, [mutant](Socket socket) { H2Origin(std::move(socket), mutant).Run(); });
}
