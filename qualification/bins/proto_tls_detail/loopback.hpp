// Blocking loopback sockets and command line options for the protocol drivers. The drivers feed Sans-IO codecs themselves.
#pragma once

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <nexora/server/listener.hpp>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "proto_tls_detail/line_io.hpp"

namespace nexora::qual {

class Socket {
 public:
  explicit Socket(int fd = -1) noexcept : fd_(fd) {
    const int one = 1;
    if (fd >= 0) static_cast<void>(::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)));
  }
  Socket(Socket&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
  Socket& operator=(Socket&&) = delete;
  ~Socket() {
    if (fd_ >= 0) static_cast<void>(::close(fd_));
  }

  [[nodiscard]] static std::optional<Socket> Connect(std::uint16_t port) noexcept {
    Socket socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    if (socket.fd_ < 0 || ::connect(socket.fd_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0)
      return std::nullopt;
    return socket;
  }

  [[nodiscard]] int RawFd() const noexcept { return fd_; }

  /** Returns zero at the end of the stream and no value after an error or a timeout. */
  [[nodiscard]] std::optional<std::size_t> Read(std::span<std::uint8_t> out, int timeout_ms) const noexcept {
    if (!Await(POLLIN, timeout_ms)) return std::nullopt;
    const auto count = ::recv(fd_, out.data(), out.size(), 0);
    if (count < 0) return std::nullopt;
    return static_cast<std::size_t>(count);
  }

  /** Fails when the peer accepts nothing for the whole timeout, so a peer that never reads cannot pin the driver. */
  [[nodiscard]] bool WriteAll(ByteView data, int timeout_ms) const noexcept {
    while (!data.empty()) {
      const auto count = ::send(fd_, data.data(), data.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
      if (count > 0) {
        data = data.subspan(static_cast<std::size_t>(count));
      } else if ((errno != EAGAIN && errno != EINTR) || !Await(POLLOUT, timeout_ms)) {
        return false;
      }
    }
    return true;
  }

  /** Closing a socket with unread input resets the connection and can destroy the last frames. Drain it first. */
  void Finish() const noexcept {
    static_cast<void>(::shutdown(fd_, SHUT_WR));
    AwaitEnd();
  }

  /** Discards input until the peer ends the connection, but only for a limited time. */
  void AwaitEnd() const noexcept {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    std::array<std::uint8_t, 4096> sink{};
    while (std::chrono::steady_clock::now() < deadline) {
      const auto count = Read(sink, 2000);
      if (!count || *count == 0) return;
    }
  }

 private:
  [[nodiscard]] bool Await(short events, int timeout_ms) const noexcept {
    pollfd entry{.fd = fd_, .events = events, .revents = 0};
    int ready = 0;
    do {
      ready = ::poll(&entry, 1, timeout_ms);
    } while (ready < 0 && errno == EINTR);
    return ready == 1;
  }

  int fd_;
};

/** Runs a task on its own thread. Codecs return large buffers by value, so the caller chooses the stack size. */
template <typename Task>
[[nodiscard]] std::optional<pthread_t> Spawn(std::size_t stack_bytes, Task task) {
  pthread_attr_t attributes;
  if (::pthread_attr_init(&attributes) != 0) return std::nullopt;
  auto owned = std::make_unique<Task>(std::move(task));
  const auto entry = +[](void* raw) -> void* {
    const std::unique_ptr<Task> running(static_cast<Task*>(raw));
    (*running)();
    return nullptr;
  };
  pthread_t thread{};
  const bool started = ::pthread_attr_setstacksize(&attributes, stack_bytes) == 0 &&
                       ::pthread_create(&thread, &attributes, entry, owned.get()) == 0;
  static_cast<void>(::pthread_attr_destroy(&attributes));
  if (!started) return std::nullopt;
  static_cast<void>(owned.release());
  return thread;
}

/** Prints an ephemeral loopback port and serves every connection on its own thread until a signal ends the process. */
template <typename Handler>
[[nodiscard]] int Serve(std::size_t stack_bytes, Handler handler) {
  auto listener = LoopbackListener::Bind();
  if (!listener) return 1;
  std::printf("%u\n", unsigned{listener->Port()});
  if (std::fflush(stdout) != 0) return 1;
  while (true) {
    pollfd entry{.fd = listener->RawFd(), .events = POLLIN, .revents = 0};
    if (::poll(&entry, 1, -1) < 0 && errno != EINTR) return 1;
    const int fd = ::accept4(listener->RawFd(), nullptr, nullptr, SOCK_CLOEXEC);
    if (fd < 0) {
      if (errno == EAGAIN || errno == EINTR || errno == ECONNABORTED) continue;
      return 1;
    }
    const auto thread = Spawn(stack_bytes, [handler, socket = Socket(fd)]() mutable { handler(std::move(socket)); });
    if (!thread || ::pthread_detach(*thread) != 0) return 1;
  }
}

/** Options are "--name value" pairs, except for the switches, which have no value. */
class Options {
 public:
  Options(int argc, char** argv, int first, std::initializer_list<std::string_view> switches) {
    for (int i = first; i < argc; ++i) {
      const std::string_view name = argv[i];
      if (std::ranges::contains(switches, name)) {
        entries_.emplace_back(name, "");
      } else if (name.starts_with("--") && i + 1 < argc) {
        entries_.emplace_back(name, argv[++i]);
      } else {
        valid_ = false;
      }
    }
  }

  [[nodiscard]] bool Valid() const noexcept { return valid_; }
  [[nodiscard]] bool Has(std::string_view name) const noexcept { return Find(name).has_value(); }
  [[nodiscard]] std::string_view Text(std::string_view name) const noexcept { return Find(name).value_or(""); }

  [[nodiscard]] std::optional<std::uint32_t> Number(std::string_view name) const noexcept {
    const auto text = Text(name);
    std::uint32_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || error != std::errc{} || end != text.data() + text.size()) return std::nullopt;
    return value;
  }

 private:
  [[nodiscard]] std::optional<std::string_view> Find(std::string_view name) const noexcept {
    for (const auto& [key, value] : entries_)
      if (key == name) return value;
    return std::nullopt;
  }

  std::vector<std::pair<std::string_view, std::string_view>> entries_{};
  bool valid_{true};
};

}  // namespace nexora::qual
