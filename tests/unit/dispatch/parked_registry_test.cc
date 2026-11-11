#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <nexora/dispatch/completion_routes.hpp>
#include <nexora/dispatch/parked_registry.hpp>
#include <thread>

namespace {

bool CountRetire(void* owner, uring::UserDataToken, std::uint64_t, std::int32_t) noexcept {
  ++*static_cast<int*>(owner);
  return true;
}

int TestOverflowSwallowAndDestroyedOwner() noexcept {
  auto& registry = nexora::detail::SharedParkedRegistry();
  int calls = 0;
  for (std::uint16_t slot = 0; slot < nexora::detail::ParkedRegistry::kCapacity; ++slot) {
    const auto token = uring::MakeToken(static_cast<std::uint32_t>(slot + 1), 0, 9, 1);
    if (!registry.Register(token, 5, {&calls, &CountRetire})) return 1;
  }
  const auto overflow = uring::MakeToken(200, 0, 9, 1);
  if (registry.Register(overflow, 5, {&calls, &CountRetire})) return 2;
  registry.Abandon(overflow, 5, false);
  if (registry.Retire(overflow, 0, -ECANCELED) || !registry.Retire(overflow, 5, -ECANCELED) || calls != 0) return 3;
  for (std::uint16_t slot = 0; slot < nexora::detail::ParkedRegistry::kCapacity; ++slot) {
    const auto token = uring::MakeToken(static_cast<std::uint32_t>(slot + 1), 0, 9, 1);
    if (!registry.Retire(token, 5, -ECANCELED)) return 4;
  }
  if (calls != static_cast<int>(nexora::detail::ParkedRegistry::kCapacity)) return 5;

  const auto late = uring::MakeToken(3, 0, 9, 4);
  if (!registry.Register(late, 9, {&calls, &CountRetire})) return 6;
  registry.Abandon(late, 9, false);
  const int before = calls;
  nexora::CompletionRoutes<1> routes{};
  const uring::Delivery delivery{
      .key = {.token = late, .ring_instance = 9},
      .completion = {.token = late, .result = -125, .flags = 0},
  };
  if (!routes.Dispatch(delivery) || calls != before) return 7;
  if (routes.Dispatch(delivery)) return 8;
  return 0;
}

// 零 ring 身份的裸完成事件不能消费真实 ring 的托管记录。
int TestParkedCompletionsMatchRing() noexcept {
  auto& registry = nexora::detail::SharedParkedRegistry();
  const auto token = uring::MakeToken(7, 0, 9, 2);
  int first = 0;
  int second = 0;
  if (!registry.Register(token, 8, {&first, &CountRetire}) || !registry.Register(token, 9, {&second, &CountRetire})) return 13;

  nexora::CompletionRoutes<1> routes{};
  const uring::Completion completion{.token = token, .result = -ECANCELED, .flags = 0};
  routes.OnCompletion(completion);
  if (first != 0 || second != 0 || registry.ActiveCount() != 2) return 14;
  if (!routes.Dispatch({.key = {token, 9}, .completion = completion}) || first != 0 || second != 1) return 15;
  if (!routes.Dispatch({.key = {token, 8}, .completion = completion}) || first != 1 || registry.ActiveCount() != 0) return 16;
  return 0;
}

// 回收回调拒收时仍需保留原 ring 的路由。
int TestRejectedRetireKeepsRoute() noexcept {
  nexora::detail::ParkedRegistry registry;
  const auto token = uring::MakeToken(7, 0, 9, 2);
  const auto retire =
      +[](void*, uring::UserDataToken, std::uint64_t, std::int32_t result) noexcept { return result == -ECANCELED; };
  if (!registry.Register(token, 8, {nullptr, retire})) return 17;
  if (registry.Retire(token, 8, -EIO) || registry.ActiveCount() != 1) return 18;
  if (!registry.Retire(token, 8, -ECANCELED) || registry.ActiveCount() != 0) return 19;
  return 0;
}

// accept 的迟到成功结果持有一个必须关闭的新 fd。
int TestAbandonedAcceptClosesFd() noexcept {
  nexora::detail::ParkedRegistry registry;
  int calls = 0;
  for (bool has_row : {false, true}) {
    int pipe_fds[2]{};
    if (::pipe(pipe_fds) != 0) return 20;
    const auto token = uring::MakeToken(7, 0, 9, 2);
    if (has_row && !registry.Register(token, 8, {&calls, &CountRetire})) return 21;
    registry.Abandon(token, 8, true);
    if (registry.Retire(token, 0, pipe_fds[0]) || ::fcntl(pipe_fds[0], F_GETFD) < 0) return 22;
    if (!registry.Retire(token, 8, pipe_fds[0]) || ::fcntl(pipe_fds[0], F_GETFD) != -1 || errno != EBADF) return 23;
    if (::close(pipe_fds[1]) != 0 || calls != 0 || registry.ActiveCount() != 0) return 24;
  }
  return 0;
}

// swallow 表满时拒绝新请求并记录兜底溢出，已有路由仍可回收。
int TestFullSwallowTracksOverflow() noexcept {
  nexora::detail::ParkedRegistry registry;
  constexpr std::uint64_t ring_instance = 7;
  constexpr std::uint32_t limit = 1024;
  const auto first = uring::MakeToken(1, 0, 9, 2);
  for (std::uint32_t slot = 1; slot < limit && registry.HasCapacity(); ++slot) {
    registry.Abandon(uring::MakeToken(slot, 0, 9, 2), ring_instance, false);
  }
  if (registry.HasCapacity() || registry.SwallowOverflowCount() != 0) return 25;
  const auto overflow = uring::MakeToken(limit, 0, 9, 2);
  registry.Abandon(overflow, ring_instance, false);
  if (registry.SwallowOverflowCount() != 1 || registry.Retire(overflow, ring_instance, -ECANCELED)) return 26;
  if (!registry.Retire(first, ring_instance, -ECANCELED) || !registry.HasCapacity()) return 27;
  return 0;
}

int TestThreadLocalRegistriesStayIsolated() noexcept {
  std::atomic<int> stage{0};
  const auto foreign = uring::MakeToken(8, 0, 9, 2);
  std::thread worker([&] {
    int local_calls = 0;
    auto& local = nexora::detail::SharedParkedRegistry();
    if (!local.Register(foreign, 22, {&local_calls, &CountRetire})) {
      stage.store(-1, std::memory_order_release);
      return;
    }
    stage.store(1, std::memory_order_release);
    while (stage.load(std::memory_order_acquire) == 1) {
      std::this_thread::yield();
    }
    if (stage.load(std::memory_order_acquire) < 0) return;
    if (!local.Retire(foreign, 22, -ECANCELED) || local_calls != 1) {
      stage.store(-2, std::memory_order_release);
      return;
    }
    stage.store(3, std::memory_order_release);
  });
  while (stage.load(std::memory_order_acquire) == 0) {
    std::this_thread::yield();
  }
  if (stage.load(std::memory_order_acquire) < 0) {
    worker.join();
    return 10;
  }
  if (nexora::detail::SharedParkedRegistry().Retire(foreign, 22, -ECANCELED)) {
    stage.store(-3, std::memory_order_release);
    worker.join();
    return 11;
  }
  stage.store(2, std::memory_order_release);
  worker.join();
  if (stage.load(std::memory_order_acquire) != 3) return 12;
  return 0;
}

}  // namespace

int main() {
  if (const int failed = TestFullSwallowTracksOverflow(); failed != 0) return failed;
  if (const int failed = TestParkedCompletionsMatchRing(); failed != 0) return failed;
  if (const int failed = TestRejectedRetireKeepsRoute(); failed != 0) return failed;
  if (const int failed = TestAbandonedAcceptClosesFd(); failed != 0) return failed;
  if (const int rc = TestOverflowSwallowAndDestroyedOwner(); rc != 0) return rc;
  if (const int rc = TestThreadLocalRegistriesStayIsolated(); rc != 0) return rc;
  return 0;
}
