// expected-error: completion handler must return void, bool, or expected/Result
#include <nexora/dispatch/completion_routes.hpp>

struct InvalidClaimRoute {
  [[nodiscard]] static constexpr bool Accepts(std::uint8_t id) noexcept { return id == nexora::kSocketSubsystemId; }
  [[nodiscard]] int Dispatch(const uring::Delivery&) noexcept { return 42; }
};

inline nexora::CompletionRoute BindInvalid(InvalidClaimRoute& route) noexcept { return nexora::CompletionRoute::Bind(route); }
