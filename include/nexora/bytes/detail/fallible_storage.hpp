#pragma once
#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <nexora/error/runtime_error.hpp>
#include <span>
#include <utility>

namespace nexora::detail {
template <class T>
class FallibleBuffer {
  static_assert(sizeof(T) == 1 && std::is_trivially_copyable_v<T> && std::is_trivially_default_constructible_v<T>);
  T* ptr_{};
  std::size_t size_{}, cap_{};
  constexpr void Swap(FallibleBuffer& rhs) noexcept {
    std::swap(ptr_, rhs.ptr_);
    std::swap(size_, rhs.size_);
    std::swap(cap_, rhs.cap_);
  }
  static constexpr void Copy(T* to, std::span<const T> src) noexcept {
    if (src.empty()) return;
    if consteval {
      for (std::size_t i = 0; i < src.size(); ++i) to[i] = src[i];
    } else {
      std::memmove(to, src.data(), src.size());
    }
  }

 public:
  constexpr FallibleBuffer() noexcept = default;
  constexpr ~FallibleBuffer() { Release(); }
  constexpr FallibleBuffer(FallibleBuffer&& rhs) noexcept { Swap(rhs); }
  constexpr FallibleBuffer& operator=(FallibleBuffer&& rhs) noexcept {
    if (this != &rhs) {
      Release();
      Swap(rhs);
    }
    return *this;
  }
  // Legacy value types cannot report allocation failure. Use TryClone in fallible paths.
  constexpr FallibleBuffer(const FallibleBuffer& rhs) noexcept {
    if (!TryAssign(rhs)) std::abort();
  }
  constexpr FallibleBuffer& operator=(const FallibleBuffer& rhs) noexcept {
    if (this != &rhs && !TryAssign(rhs)) std::abort();
    return *this;
  }
  constexpr void Release() noexcept {
    if (!ptr_) return;
    if consteval {
      std::allocator<T>{}.deallocate(ptr_, cap_);
    } else {
      ::operator delete(ptr_);
    }
    ptr_ = nullptr;
    size_ = cap_ = 0;
  }
  constexpr void Clear() noexcept { size_ = 0; }
  constexpr T* data() noexcept { return ptr_; }
  constexpr const T* data() const noexcept { return ptr_; }
  constexpr T* begin() noexcept { return ptr_; }
  constexpr const T* begin() const noexcept { return ptr_; }
  constexpr T* end() noexcept { return ptr_ + size_; }
  constexpr const T* end() const noexcept { return ptr_ + size_; }
  constexpr std::size_t size() const noexcept { return size_; }
  constexpr bool empty() const noexcept { return !size_; }
  [[nodiscard]] constexpr Result<void> TryReserve(std::size_t n) noexcept {
    if (n <= cap_) return {};
    if (n > PTRDIFF_MAX) return std::unexpected(Error::FromErrno(ENOMEM));
    FallibleBuffer next;
    if consteval {
      next.ptr_ = std::allocator<T>{}.allocate(n);
      for (std::size_t i = 0; i < n; ++i) std::construct_at(next.ptr_ + i);
    } else {
      next.ptr_ = static_cast<T*>(::operator new(n * sizeof(T), std::nothrow));
      if (!next.ptr_) return std::unexpected(Error::FromErrno(ENOMEM));
    }
    next.cap_ = n;
    Copy(next.ptr_, *this);
    next.size_ = size_;
    Swap(next);
    return {};
  }
  [[nodiscard]] constexpr Result<void> TryResize(std::size_t n) noexcept {
    if (auto r = TryReserve(n); !r) return r;
    if (n > size_) std::fill(ptr_ + size_, ptr_ + n, T{});
    size_ = n;
    return {};
  }
  [[nodiscard]] constexpr Result<void> TryAssign(std::span<const T> src) noexcept {
    if (src.size() > cap_) {
      FallibleBuffer next;
      if (auto r = next.TryReserve(src.size()); !r) return r;
      Copy(next.ptr_, src);
      next.size_ = src.size();
      Swap(next);
    } else {
      Copy(ptr_, src);
      size_ = src.size();
    }
    return {};
  }
  [[nodiscard]] constexpr Result<void> TryAppend(std::span<const T> src) noexcept {
    if (src.size() > PTRDIFF_MAX - size_) return std::unexpected(Error::FromErrno(ENOMEM));
    const auto n = size_ + src.size();
    // Keep aliased input alive until both ranges have been copied.
    if (n > cap_) {
      FallibleBuffer next;
      if (auto r = next.TryReserve(std::max(n, cap_ <= PTRDIFF_MAX / 2 ? cap_ * 2 : n)); !r) return r;
      Copy(next.ptr_, *this);
      Copy(next.ptr_ + size_, src);
      Swap(next);
    } else
      Copy(ptr_ + size_, src);
    size_ = n;
    return {};
  }
  [[nodiscard]] constexpr Result<FallibleBuffer> TryClone() const noexcept {
    FallibleBuffer out;
    if (auto r = out.TryAssign(*this); !r) return std::unexpected(r.error());
    return out;
  }
};
}  // namespace nexora::detail
