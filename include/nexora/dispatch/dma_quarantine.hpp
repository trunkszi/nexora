#pragma once

#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <nexora/dispatch/parked_registry.hpp>
#include <optional>
#include <span>
#include <uring/uring.hpp>
#include <utility>
#include <vector>

#if defined(__SANITIZE_ADDRESS__) || (defined(__has_feature) && __has_feature(address_sanitizer))
#include <sanitizer/lsan_interface.h>
#define NEXORA_DETAIL_HAS_LSAN 1
#endif

namespace nexora::detail {

inline void LeakDmaBuffer(std::vector<std::uint8_t>&& buf) noexcept {
  if (buf.capacity() == 0 || buf.data() == nullptr) {
    return;
  }
#if defined(NEXORA_DETAIL_HAS_LSAN)
  __lsan_ignore_object(buf.data());
#endif
  union DetachedBuffer {
    char inactive{};
    std::vector<std::uint8_t> leaked;
    constexpr DetachedBuffer() noexcept : inactive{} {}
    ~DetachedBuffer() noexcept {}
  } holder;
  std::construct_at(&holder.leaked, std::move(buf));
}

struct ParkedSocketDma {
  bool active{false};
  int fd{-1};
  std::uint64_t ring_instance{0};
  std::vector<std::uint8_t> rx_buffer{};
  std::vector<std::uint8_t> tx_buffer{};
  std::optional<uring::UserDataToken> rx_token{};
  std::optional<uring::UserDataToken> tx_token{};
  std::optional<uring::UserDataToken> connect_token{};
};

// A quarantined descriptor that outlives its table: closed, with its buffers, by the last late completion.
struct OrphanedSocketDma {
  int fd{-1};
  std::uint32_t pending{0};
  std::vector<std::uint8_t> rx_buffer{};
  std::vector<std::uint8_t> tx_buffer{};
  std::array<OrphanedOperation, 3> operations{};

  static bool Retire(void* owner, uring::UserDataToken, std::uint64_t, std::int32_t) noexcept {
    auto* self = static_cast<OrphanedSocketDma*>(owner);
    if (--self->pending != 0) return true;
    static_cast<void>(::close(self->fd));
    delete self;
    return true;
  }
};

class SocketDmaQuarantine {
 public:
  static constexpr std::size_t kCapacity = 64;

 private:
  struct OverflowFd {
    bool active{false};
    int fd{-1};
    std::uint64_t ring_instance{0};
    std::optional<uring::UserDataToken> rx_token{};
    std::optional<uring::UserDataToken> tx_token{};
    std::optional<uring::UserDataToken> connect_token{};
  };
  struct EmergencyFd {
    OverflowFd entry{};
    EmergencyFd* next{nullptr};
  };

  std::array<ParkedSocketDma, kCapacity> slots_{};
  std::array<OverflowFd, kCapacity> overflow_{};
  EmergencyFd* emergency_overflow_{nullptr};
  std::size_t active_count_{0};
  std::size_t overflow_count_{0};
  std::size_t emergency_count_{0};
  std::size_t overflow_buffer_leak_count_{0};
  std::int32_t last_retired_result_{0};
  std::uint64_t retired_count_{0};
  std::array<std::uint8_t, 64> last_retired_rx_prefix_{};
  std::size_t last_retired_rx_len_{0};

 public:
  constexpr SocketDmaQuarantine() noexcept = default;
  SocketDmaQuarantine(const SocketDmaQuarantine&) = delete ("DMA quarantine owns pinned buffer addresses");
  SocketDmaQuarantine& operator=(const SocketDmaQuarantine&) = delete ("DMA quarantine owns pinned buffer addresses");
  SocketDmaQuarantine(SocketDmaQuarantine&&) = delete ("DMA quarantine owns pinned buffer addresses");
  SocketDmaQuarantine& operator=(SocketDmaQuarantine&&) = delete ("DMA quarantine owns pinned buffer addresses");

  // Every active entry still has an unretired operation, so its descriptor may not be closed here.
  ~SocketDmaQuarantine() noexcept {
    for (auto& slot : slots_) {
      if (slot.active && slot.fd >= 0) {
        Orphan(slot, std::move(slot.rx_buffer), std::move(slot.tx_buffer));
      } else {
        LeakDmaBuffer(std::move(slot.rx_buffer));
        LeakDmaBuffer(std::move(slot.tx_buffer));
      }
    }
    for (auto& extra : overflow_) {
      if (extra.active && extra.fd >= 0) Orphan(extra, {}, {});
    }
    while (emergency_overflow_ != nullptr) {
      const std::unique_ptr<EmergencyFd> node(emergency_overflow_);
      emergency_overflow_ = node->next;
      if (node->entry.fd >= 0) Orphan(node->entry, {}, {});
    }
  }

  void Park(std::uint64_t ring_instance, int fd, std::vector<std::uint8_t>&& rx, std::vector<std::uint8_t>&& tx,
            std::optional<uring::UserDataToken> rx_tok, std::optional<uring::UserDataToken> tx_tok,
            std::optional<uring::UserDataToken> conn_tok) noexcept {
    const bool tracked = rx_tok.has_value() || tx_tok.has_value() || conn_tok.has_value();
    if (tracked) {
      for (auto& slot : slots_) {
        if (!slot.active) {
          slot = ParkedSocketDma{true, fd, ring_instance, std::move(rx), std::move(tx), rx_tok, tx_tok, conn_tok};
          ++active_count_;
          return;
        }
      }
      if (!RememberOverflow(ring_instance, fd, rx_tok, tx_tok, conn_tok)) {
        RememberEmergencyOverflow(ring_instance, fd, rx_tok, tx_tok, conn_tok);
      }
      overflow_buffer_leak_count_ += (rx.capacity() != 0 ? 1U : 0U) + (tx.capacity() != 0 ? 1U : 0U);
      LeakDmaBuffer(std::move(rx));
      LeakDmaBuffer(std::move(tx));
      return;
    }
    if (fd >= 0) static_cast<void>(::close(fd));
    LeakDmaBuffer(std::move(rx));
    LeakDmaBuffer(std::move(tx));
  }

  [[nodiscard]] constexpr std::size_t ActiveCount() const noexcept {
    return active_count_ + overflow_count_ + emergency_count_;
  }
  [[nodiscard]] bool HasSubsystem(std::uint8_t subsystem_id) const noexcept {
    if (ActiveCount() == 0) [[likely]]
      return false;
    const auto uses = [subsystem_id](const auto& entry) noexcept {
      return (entry.rx_token && uring::Subsystem(*entry.rx_token) == subsystem_id) ||
             (entry.tx_token && uring::Subsystem(*entry.tx_token) == subsystem_id) ||
             (entry.connect_token && uring::Subsystem(*entry.connect_token) == subsystem_id);
    };
    if (std::ranges::any_of(slots_, uses) || std::ranges::any_of(overflow_, uses)) return true;
    for (const auto* node = emergency_overflow_; node != nullptr; node = node->next) {
      if (uses(node->entry)) return true;
    }
    return false;
  }
  [[nodiscard]] constexpr std::size_t OverflowBufferLeakCount() const noexcept { return overflow_buffer_leak_count_; }
  [[nodiscard]] constexpr std::int32_t LastRetiredResult() const noexcept { return last_retired_result_; }
  [[nodiscard]] constexpr std::uint64_t RetiredCount() const noexcept { return retired_count_; }
  [[nodiscard]] std::span<const std::uint8_t> LastRetiredRxPrefix() const noexcept {
    return {last_retired_rx_prefix_.data(), last_retired_rx_len_};
  }

  [[nodiscard]] bool TryRetire(uring::UserDataToken token, std::uint64_t ring_instance, std::int32_t result) noexcept {
    std::size_t& retired_count = this->retired_count_;
    std::int32_t& last_retired_result = this->last_retired_result_;
    if (this->active_count_ == 0 && this->overflow_count_ == 0 && this->emergency_count_ == 0) [[likely]] {
      return false;
    }
    for (auto& slot : slots_) {
      if (!slot.active) {
        continue;
      }
      if (slot.ring_instance != ring_instance) {
        continue;
      }
      const bool m_rx = slot.rx_token.has_value() && *slot.rx_token == token;
      const bool m_tx = slot.tx_token.has_value() && *slot.tx_token == token;
      const bool m_cn = slot.connect_token.has_value() && *slot.connect_token == token;
      if (!m_rx && !m_tx && !m_cn) {
        continue;
      }
      last_retired_result = result;
      ++retired_count;
      if (m_rx) {
        if (result > 0 && !slot.rx_buffer.empty()) {
          const std::size_t n =
              std::min<std::size_t>({static_cast<std::size_t>(result), slot.rx_buffer.size(), last_retired_rx_prefix_.size()});
          std::memcpy(last_retired_rx_prefix_.data(), slot.rx_buffer.data(), n);
          last_retired_rx_len_ = n;
        } else {
          last_retired_rx_len_ = 0;
        }
        slot.rx_token.reset();
      }
      if (m_tx) {
        slot.tx_token.reset();
      }
      if (m_cn) {
        slot.connect_token.reset();
      }
      if (!slot.rx_token.has_value() && !slot.tx_token.has_value() && !slot.connect_token.has_value()) {
        if (slot.fd >= 0) {
          static_cast<void>(::close(slot.fd));
        }
        slot = ParkedSocketDma{};
        --active_count_;
      }
      return true;
    }
    if (RetireOverflowSpan(overflow_, overflow_count_, token, ring_instance, result)) {
      return true;
    }
    for (EmergencyFd** link = &emergency_overflow_; *link != nullptr; link = &(*link)->next) {
      EmergencyFd* const node = *link;
      if (!RetireOverflowSpan(std::span(&node->entry, 1), emergency_count_, token, ring_instance, result)) continue;
      if (!node->entry.active) {
        *link = node->next;
        delete node;
      }
      return true;
    }
    return false;
  }

 private:
  template <typename Entry>
  static void Orphan(const Entry& entry, std::vector<std::uint8_t>&& rx, std::vector<std::uint8_t>&& tx) noexcept {
    auto* orphan = new (std::nothrow) OrphanedSocketDma{.fd = entry.fd};
    // Without a record the late completion could never close the descriptor.
    if (orphan == nullptr) [[unlikely]]
      std::abort();
    orphan->rx_buffer = std::move(rx);
    orphan->tx_buffer = std::move(tx);
    for (const auto& token : {entry.rx_token, entry.tx_token, entry.connect_token}) {
      if (!token) continue;
      auto& operation = orphan->operations[orphan->pending++];
      operation = OrphanedOperation{.token = *token,
                                    .ring_instance = entry.ring_instance,
                                    .ref = {.owner = orphan, .retire = &OrphanedSocketDma::Retire}};
    }
    for (auto& operation : std::span(orphan->operations).first(orphan->pending)) SharedParkedRegistry().Adopt(operation);
  }

  [[nodiscard]] bool RetireOverflowSpan(std::span<OverflowFd> entries, std::size_t& count, uring::UserDataToken token,
                                        std::uint64_t ring_instance, std::int32_t result) noexcept {
    for (auto& extra : entries) {
      if (!extra.active) continue;
      if (extra.ring_instance != ring_instance) continue;
      const bool m_rx = extra.rx_token.has_value() && *extra.rx_token == token;
      const bool m_tx = extra.tx_token.has_value() && *extra.tx_token == token;
      const bool m_cn = extra.connect_token.has_value() && *extra.connect_token == token;
      if (!m_rx && !m_tx && !m_cn) continue;
      last_retired_result_ = result;
      ++retired_count_;
      if (m_rx) extra.rx_token.reset();
      if (m_tx) extra.tx_token.reset();
      if (m_cn) extra.connect_token.reset();
      if (!extra.rx_token.has_value() && !extra.tx_token.has_value() && !extra.connect_token.has_value()) {
        if (extra.fd >= 0) static_cast<void>(::close(extra.fd));
        extra = OverflowFd{};
        if (count > 0) --count;
      }
      return true;
    }
    return false;
  }

  [[nodiscard]] bool RememberOverflow(std::uint64_t ring_instance, int fd, std::optional<uring::UserDataToken> rx_tok,
                                      std::optional<uring::UserDataToken> tx_tok,
                                      std::optional<uring::UserDataToken> conn_tok) noexcept {
    std::size_t& overflow_count = this->overflow_count_;
    for (auto& extra : this->overflow_) {
      if (extra.active) continue;
      extra = OverflowFd{true, fd, ring_instance, rx_tok, tx_tok, conn_tok};
      ++overflow_count;
      return true;
    }
    return false;
  }

  void RememberEmergencyOverflow(std::uint64_t ring_instance, int fd, std::optional<uring::UserDataToken> rx_tok,
                                 std::optional<uring::UserDataToken> tx_tok,
                                 std::optional<uring::UserDataToken> conn_tok) noexcept {
    auto* node = new (std::nothrow)
        EmergencyFd{.entry = OverflowFd{true, fd, ring_instance, rx_tok, tx_tok, conn_tok}, .next = emergency_overflow_};
    // Dropping the record would leak the descriptor and misroute its completion.
    if (node == nullptr) [[unlikely]]
      std::abort();
    emergency_overflow_ = node;
    ++emergency_count_;
  }
};

}  // namespace nexora::detail
