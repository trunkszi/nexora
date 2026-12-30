#pragma once
#include <cares/cares.hpp>
#include <chrono>
#include <nexora/client/detail/private_ring_route.hpp>
#include <nexora/dispatch/completion_routes.hpp>
#include <nexora/transport/secure_stream.hpp>
#include <utility>

namespace nexora::detail {
class EndpointResolution {
  cares::Resolver<>* resolver_;
  CompletionRoute fallback_;

 public:
  std::optional<cares::Result<cares::EndpointList>> result{};
  EndpointResolution(cares::Resolver<>& resolver, CompletionRoute fallback) noexcept
      : resolver_(&resolver), fallback_(fallback) {}
  void OnResult(cares::Result<cares::EndpointList> value) noexcept {
    if (value && value->empty()) value = std::unexpected(cares::Error::NotFound());
    result.emplace(std::move(value));
  }
  [[nodiscard]] bool CanRoute(std::uint8_t id) const noexcept { return resolver_->CanRoute(id) || fallback_.Accepts(id); }
  [[nodiscard]] uring::Result<void> DispatchBatch(std::span<const uring::Delivery> deliveries) noexcept {
    std::optional<uring::UringErrorCode> error;
    for (const auto& delivery : deliveries) {
      if (resolver_->CanRoute(uring::Subsystem(delivery.completion.token)))
        resolver_->OnCompletions(std::span<const uring::Delivery>(&delivery, 1));
      else if (auto routed = fallback_.Dispatch(delivery); !routed && !error)
        error = routed.error();
    }
    if (error) return std::unexpected(*error);
    return {};
  }
};
// CancelQuery only detaches the callback: the c-ares channel keeps the query, with its poll and timer SQEs, until its own
// timeout. Cancelling the channel ends it now, which is allowed only when no other lookup used the resolver before or
// during the wait. Stepping then removes the SQEs and driving reaps them.
template <typename Dispatcher>
void RetireCancelledQuery(uring::Proactor& proactor, cares::Resolver<>& resolver, cares::QueryHandle handle, bool sole_lookup,
                          std::size_t in_flight_before, Dispatcher& dispatcher) noexcept {
  static_cast<void>(resolver.CancelQuery(handle));
  if (!sole_lookup) return;
  resolver.CancelAll();
  const auto drain_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(50);
  for (;;) {
    resolver.StepDriver();
    if (proactor.InFlight() <= in_flight_before || proactor.Stage() != uring::DrainStage::kRunning ||
        std::chrono::steady_clock::now() >= drain_deadline)
      return;
    auto driven = proactor.WaitCompletions(1, std::chrono::milliseconds(1), dispatcher);
    if (!driven && driven.error() == uring::UringErrorCode::kBusy) driven = proactor.Tick(dispatcher);
    if (!driven && driven.error() != uring::UringErrorCode::kTimedOut && driven.error() != uring::UringErrorCode::kNoEntry)
      return;
  }
}
[[nodiscard]] inline Result<cares::EndpointList> ResolveEndpoints(uring::Proactor& proactor, cares::Resolver<>& resolver,
                                                                  std::string_view target, std::uint16_t port,
                                                                  Deadline deadline, CompletionRoute fallback) noexcept {
  if (!HasRoute(fallback)) return std::unexpected(Error::InvalidArgument());
  EndpointResolution wait(resolver, fallback);
  ForeignObserverScope dispatcher(&resolver, wait);
  const auto in_flight_before = proactor.InFlight();
  bool sole_lookup = resolver.ActiveQueryCount() == 0;
  auto handle = resolver.SubmitEndpoints(target, port, cares::EndpointsCallback::bind<&EndpointResolution::OnResult>(wait));
  if (!handle) return std::unexpected(Error::DnsFailed(handle.error().raw_code));
  while (!wait.result) {
    resolver.StepDriver();
    if (dispatcher.Error()) {
      const auto error = *dispatcher.Error();
      RetireCancelledQuery(proactor, resolver, *handle, sole_lookup, in_flight_before, dispatcher);
      return std::unexpected(Error::UringFailed(static_cast<std::int32_t>(std::to_underlying(error))));
    }
    if (wait.result) break;
    const auto remaining = Remaining(deadline);
    if (remaining == 0) {
      RetireCancelledQuery(proactor, resolver, *handle, sole_lookup, in_flight_before, dispatcher);
      return std::unexpected(Error::Timeout());
    }
    const auto queries_before = resolver.ActiveQueryCount();
    auto driven = proactor.WaitCompletions(1, std::chrono::milliseconds(remaining), dispatcher);
    if (!driven && driven.error() == uring::UringErrorCode::kBusy) driven = proactor.Tick(dispatcher);
    // This lookup changes only while stepping, so a change here means that a dispatched route used the resolver.
    if (resolver.ActiveQueryCount() != queries_before) sole_lookup = false;
    if (!driven && driven.error() != uring::UringErrorCode::kTimedOut) {
      RetireCancelledQuery(proactor, resolver, *handle, sole_lookup, in_flight_before, dispatcher);
      return std::unexpected(Error::UringFailed(static_cast<std::int32_t>(std::to_underlying(driven.error()))));
    }
  }
  if (!*wait.result) return std::unexpected(Error::DnsFailed(wait.result->error().raw_code));
  return **wait.result;
}
}  // namespace nexora::detail
