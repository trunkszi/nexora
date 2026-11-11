#pragma once

#include <unistd.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <uring/uring.hpp>

namespace nexora::detail {

struct ParkedSlotRef {
  void* owner{nullptr};
  bool (*retire)(void* owner, uring::UserDataToken token, std::uint64_t ring_instance, std::int32_t result) noexcept {nullptr};
};

class ParkedRegistry {
 public:
  static constexpr std::size_t kCapacity = 64;

  [[nodiscard]] constexpr std::size_t ActiveCount() const noexcept { return active_count_ + swallow_count_; }

  [[nodiscard]] constexpr bool HasCapacity() const noexcept {
    return active_count_ < rows_.size() && swallow_count_ < swallows_.size();
  }
  [[nodiscard]] constexpr std::size_t SwallowOverflowCount() const noexcept { return swallow_overflow_count_; }

  [[nodiscard]] bool HasSubsystem(std::uint8_t subsystem_id) const noexcept {
    if (active_count_ == 0 && swallow_count_ == 0) return false;
    for (const auto& row : rows_) {
      if (row.active && uring::Subsystem(row.token) == subsystem_id) return true;
    }
    for (std::size_t i = 0; i < swallow_count_; ++i) {
      if (uring::Subsystem(swallows_[i].token) == subsystem_id) return true;
    }
    return false;
  }

  bool Register(uring::UserDataToken token, std::uint64_t ring_instance, ParkedSlotRef ref) noexcept {
    auto& rows = this->rows_;
    for (auto& row : rows) {
      if (row.active) continue;
      row.active = true;
      row.is_accept = false;
      row.token = token;
      row.ring_instance = ring_instance;
      row.ref = ref;
      ++this->active_count_;
      return true;
    }
    return false;
  }

  void Abandon(uring::UserDataToken token, std::uint64_t ring_instance, bool is_accept) noexcept {
    auto& rows = this->rows_;
    for (auto& row : rows) {
      if (!row.active || row.token != token || row.ring_instance != ring_instance) continue;
      row.is_accept = is_accept;
      row.ref = {};
      return;
    }
    if (this->swallow_count_ == this->swallows_.size()) [[unlikely]] {
      ++this->swallow_overflow_count_;
      return;
    }
    this->swallows_[this->swallow_count_++] = SwallowKey{token, ring_instance, is_accept};
  }

  bool Retire(uring::UserDataToken token, std::uint64_t ring_instance, std::int32_t result) noexcept {
    if (active_count_ == 0 && swallow_count_ == 0) [[likely]]
      return false;
    for (auto& row : rows_) {
      if (!row.active || row.token != token || !SameRing(row.ring_instance, ring_instance)) continue;
      const ParkedSlotRef ref = row.ref;
      if (ref.retire != nullptr) {
        if (!ref.retire(ref.owner, token, ring_instance, result)) return false;
      } else if (row.is_accept && result >= 0) {
        static_cast<void>(::close(result));
      }
      row = {};
      --active_count_;
      return true;
    }
    return TakeSwallow(swallows_.data(), swallow_count_, token, ring_instance, result);
  }

 private:
  struct Row {
    bool active{false};
    bool is_accept{false};
    uring::UserDataToken token{};
    std::uint64_t ring_instance{0};
    ParkedSlotRef ref{};
  };
  struct SwallowKey {
    uring::UserDataToken token{};
    std::uint64_t ring_instance{0};
    bool is_accept{false};
  };

  [[nodiscard]] static constexpr bool SameRing(std::uint64_t stored, std::uint64_t query) noexcept { return stored == query; }

  [[nodiscard]] static bool TakeSwallow(SwallowKey* rows, std::size_t& count, uring::UserDataToken token,
                                        std::uint64_t ring_instance, std::int32_t result) noexcept {
    for (std::size_t i = 0; i < count; ++i) {
      auto& key = rows[i];
      if (key.token != token || !SameRing(key.ring_instance, ring_instance)) continue;
      if (key.is_accept && result >= 0) static_cast<void>(::close(result));
      key = rows[--count];
      return true;
    }
    return false;
  }

  static constexpr std::size_t kSwallowCapacity = 256;

  std::size_t active_count_{0};
  std::size_t swallow_count_{0};
  std::size_t swallow_overflow_count_{0};
  std::array<Row, kCapacity> rows_{};
  std::array<SwallowKey, kSwallowCapacity> swallows_{};
};

inline ParkedRegistry& SharedParkedRegistry() noexcept {
  constinit thread_local ParkedRegistry registry{};
  return registry;
}

inline bool RetireParked(uring::UserDataToken token, std::uint64_t ring_instance, std::int32_t result) noexcept {
  auto& registry = SharedParkedRegistry();
  if (registry.ActiveCount() == 0) [[likely]]
    return false;
  return registry.Retire(token, ring_instance, result);
}

static_assert(std::is_standard_layout_v<ParkedRegistry>);
static_assert(std::is_trivially_destructible_v<ParkedRegistry>);

}  // namespace nexora::detail
