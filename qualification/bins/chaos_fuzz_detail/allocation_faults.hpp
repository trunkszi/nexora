/**
 * @file
 * @brief Fails one allocation of an operation at a time. Exactly one source file may include this header, because it replaces
 * the global allocation functions.
 */
#pragma once
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <new>
#include <nexora/bytes/bytes.hpp>
#include <nexora/bytes/scan.hpp>
#include <nexora/client/ws_client.hpp>
#include <nexora/http/headers.hpp>
#include <nexora/http1/http1_codec.hpp>
#include <nexora/http2/connection.hpp>
#include <nexora/server/http_server.hpp>
#include <nexora/websocket/codec.hpp>
#include <string>
#include <string_view>
#include <utility>

#include "equiv_http1.hpp"
#include "require.hpp"

namespace oom {
#if __has_feature(thread_sanitizer)
/// ThreadSanitizer defines the allocation functions itself, so its build cannot inject failures.
inline constexpr bool kCanInject = false;
#else
inline constexpr bool kCanInject = true;
#endif

namespace detail {
/// The allocations that succeed before the injected failure. A negative value disarms the injection.
inline thread_local std::int64_t countdown = -1;
inline thread_local std::int64_t live = 0;

[[nodiscard, gnu::noinline]] inline void* Allocate(std::size_t size, std::size_t alignment) noexcept {
  if (countdown >= 0 && countdown-- == 0) return nullptr;
  const auto bytes = (std::max<std::size_t>(size, 1) + alignment - 1) / alignment * alignment;
  void* memory = alignment > __STDCPP_DEFAULT_NEW_ALIGNMENT__ ? std::aligned_alloc(alignment, bytes) : std::malloc(bytes);
  if (memory != nullptr) ++live;
  return memory;
}
[[nodiscard]] inline void* AllocateOrAbort(std::size_t size, std::size_t alignment) noexcept {
  if (void* memory = Allocate(size, alignment)) return memory;
  // Without exceptions, this form of operator new cannot report the failure to its caller.
  std::fputs("an allocation without a failure path was hit\n", stderr);
  std::abort();
}
[[gnu::noinline]] inline void Release(void* memory) noexcept {
  if (memory != nullptr) --live;
  std::free(memory);
}
}  // namespace detail

using chaos::Require;
using chaos::Take;

/// Shared with the child processes, so the counts survive an abort.
struct Counts {
  std::uint64_t injected{0};
  std::uint64_t unreported{0};
  std::uint64_t leaked{0};
};

class Injection {
 public:
  explicit Injection(std::int64_t skip) noexcept { detail::countdown = skip; }
  Injection(const Injection&) = delete ("the countdown belongs to one scope");
  Injection& operator=(const Injection&) = delete ("the countdown belongs to one scope");
  ~Injection() noexcept { detail::countdown = -1; }
  [[nodiscard]] static bool Fired() noexcept { return detail::countdown < 0; }
};

/// Repeats an operation and fails its first, second, third allocation and so on, until a run needs no further allocation.
template <typename Make, typename Run>
void Sweep(Counts& counts, std::string_view name, Make&& make, Run&& run) {
  for (std::int64_t index = 0;; ++index) {
    const auto before = detail::live;
    bool fired = false;
    bool succeeded = false;
    bool out_of_memory = false;
    {
      auto subject = make();
      const Injection injection(index);
      const auto result = run(subject);
      fired = Injection::Fired();
      succeeded = result.has_value();
      out_of_memory = !succeeded && result.error() == nexora::Error::FromErrno(ENOMEM);
    }
    if (detail::live != before) ++counts.leaked;
    if (!fired) {
      Require(succeeded, "an operation failed without an injected failure");
      Require(index > 0, "an operation does not allocate, so it proves nothing");
      return;
    }
    ++counts.injected;
    if (out_of_memory) continue;
    if (counts.unreported++ == 0)
      std::fprintf(stderr, "%.*s: allocation %lld failed, but the operation %s\n", static_cast<int>(name.size()), name.data(),
                   static_cast<long long>(index), succeeded ? "succeeded" : "reported another error");
  }
}

using nexora::Result;
struct Nothing {};
inline constexpr auto kNothing = [] noexcept { return Nothing{}; };

/// Longer than the inline storage of every header text, so each copy has to allocate.
[[nodiscard]] inline std::string LongText(std::uint64_t round) { return std::string(300 + round % 64, 'x'); }

[[nodiscard]] inline Result<void> Status(const auto& result) noexcept {
  if (result) return {};
  return std::unexpected(result.error());
}

inline void BytesFaults(Counts& counts, std::uint64_t round) {
  using nexora::Bytes;
  const auto text = LongText(round);
  const auto span = equiv::AsBytes(text);
  const auto owned = [&] { return Bytes::CopyFromSlice(span); };
  Sweep(counts, "copy a span", kNothing, [&](auto&) { return Status(Bytes::TryCopyFromSlice(span)); });
  Sweep(counts, "copy a string", kNothing, [&](auto&) { return Status(Bytes::TryCopyFromString(text)); });
  Sweep(counts, "clone", owned, [](auto& bytes) { return Status(bytes.TryClone()); });
  Sweep(counts, "slice", owned, [](auto& bytes) { return Status(bytes.TrySlice(1, 200)); });
  Sweep(counts, "split the front", owned, [](auto& bytes) { return Status(bytes.TrySplitTo(100)); });
  Sweep(counts, "split the back", owned, [](auto& bytes) { return Status(bytes.TrySplitOff(100)); });
  const auto buffer = [] { return nexora::ByteBuffer(16); };
  Sweep(counts, "reserve", buffer, [](auto& bytes) { return bytes.TryReserve(4096); });
  Sweep(counts, "append and freeze", buffer, [&](auto& bytes) -> Result<void> {
    for (int i = 0; i < 4; ++i)
      if (auto appended = bytes.TryAppend(span); !appended) return appended;
    return Status(bytes.TryFreeze());
  });
}

inline void HeadersFaults(Counts& counts, std::uint64_t round) {
  using nexora::Headers;
  const auto text = LongText(round);
  const auto filled = [&] {
    Headers<> headers;
    Require(headers.Add("x-first", text) && headers.Add("x-second", text), "filling a header map");
    return headers;
  };
  Sweep(counts, "add a field", [] { return Headers<>(); }, [&](auto& headers) { return headers.Add("x-first", text); });
  Sweep(counts, "replace a field", filled, [&](auto& headers) { return headers.Set("x-first", text); });
  Sweep(counts, "clone a header map", filled, [](auto& headers) { return Status(headers.TryClone()); });
  std::array<std::uint8_t, 4096> block{};
  const auto fields = filled();
  const auto size = Take(nexora::HpackEncoder().Encode(fields.Fields(), block), "encoding a header block");
  Sweep(
      counts, "decode a header block", [] { return std::pair<nexora::HpackDecoder, std::array<nexora::HeaderField, 4>>(); },
      [&](auto& peer) { return Status(peer.first.Decode(std::span(block).first(size), peer.second)); });
}

inline void Http1Faults(Counts& counts, std::uint64_t round) {
  const auto text = LongText(round);
  const auto fixed = "X-Long: " + text + "\r\nContent-Length: 3\r\n\r\nabc";
  const auto chunked =
      "X-Long: " + text + "\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trailer: " + text + "\r\n\r\n";
  const auto complete = [](const auto& decoded) -> Result<void> {
    if (!decoded) return std::unexpected(decoded.error());
    Require(decoded->has_value() && (*decoded)->message.body.AsStringView() == "abc", "an incomplete message");
    return {};
  };
  for (const auto& rest : {fixed, chunked}) {
    const auto request = "POST / HTTP/1.1\r\nHost: example.test\r\n" + rest;
    const auto response = "HTTP/1.1 200 OK\r\n" + rest;
    Sweep(
        counts, "decode a request", [] { return nexora::Http1ServerCodec<>(); },
        [&](auto& codec) { return complete(codec.DecodeRequest(equiv::AsBytes(request))); });
    Sweep(
        counts, "decode a response", [] { return nexora::Http1ClientCodec<>(); },
        [&](auto& codec) { return complete(codec.DecodeResponse(equiv::AsBytes(response))); });
  }
}

/// Answers without an allocation of its own, because a server reports the failure of a handler as a response.
struct StatusService {
  bool answered{false};
  Result<void> Call(nexora::RequestContext&, nexora::Request request, nexora::Responder responder) noexcept {
    answered = !request.body.Empty();
    return responder.Respond(nexora::Response::WithStatus(nexora::StatusCode{200}));
  }
};

inline void Http2Faults(Counts& counts, std::uint64_t round) {
  using nexora::Http2Connection;
  using nexora::Http2Role;
  const auto text = LongText(round);
  for (const auto role : {Http2Role::kClient, Http2Role::kServer}) {
    Sweep(counts, "open a connection", kNothing, [role](auto&) {
      Http2Connection connection(role);
      return connection.InitiateHandshake();
    });
  }
  nexora::Headers<> headers;
  Require(headers.Add("x-long", text).has_value(), "filling a header map");
  const auto client = std::make_unique<Http2Connection>(Http2Role::kClient);
  Require(client->InitiateHandshake().has_value(), "starting a client");
  const auto stream = Take(client->OpenStream(), "opening a stream");
  Require(client->SubmitRequestHeaders(stream, nexora::Method::kPost, "https", "example.test", '/' + text, headers, false) &&
              client->SubmitData(stream, equiv::AsBytes(text), false) == text.size() && client->SubmitTrailers(stream, headers),
          "sending a request");
  Sweep(
      counts, "receive a request",
      [] {
        auto server = std::make_unique<Http2Connection>(Http2Role::kServer);
        Require(server->InitiateHandshake().has_value(), "starting a server");
        return server;
      },
      [&](auto& server) -> Result<void> {
        const auto read = server->FeedBytes(client->PendingOutput());
        if (!read.ok) return std::unexpected(read.failure);
        return {};
      });
  StatusService service;
  Sweep(
      counts, "serve a request",
      [&] {
        service.answered = false;
        return nexora::HttpServer(nexora::HttpService::Bind<&StatusService::Call>(service));
      },
      [&](auto& server) {
        auto fed = server.Feed(client->PendingOutput());
        Require(!fed || service.answered, "a request disappeared");
        return fed;
      });
}

inline void WebSocketFaults(Counts& counts, std::uint64_t round) {
  using enum nexora::WebSocketOpcode;
  using Codec = nexora::WebSocketCodec<>;
  const auto text = LongText(round);
  Sweep(counts, "make a text message", kNothing, [&](auto&) { return Status(nexora::TryMakeWebSocketText(text)); });
  const auto wire = [&](std::initializer_list<std::pair<nexora::WebSocketOpcode, std::string_view>> frames) {
    std::string bytes;
    for (const auto& [opcode, payload] : frames) {
      nexora::WebSocketFrame frame{.fin = opcode != kBinary, .opcode = opcode, .payload = nexora::Bytes::FromString(payload)};
      Codec client(nexora::WebSocketRole::kClient);
      // A continuation needs an open message in the encoder.
      if (opcode == kContinuation)
        Require(client.EncodeFrame({.fin = false, .opcode = kBinary, .payload = {}}).has_value(), "opening a message");
      bytes += Take(client.EncodeFrame(frame), "encoding a frame").AsStringView();
    }
    return bytes;
  };
  const auto small = text.substr(0, 100);
  for (const auto& input : {wire({{kText, text}}), wire({{kBinary, text}, {kContinuation, text}}), wire({{kPing, small}}),
                            wire({{kPong, small}}), wire({{kClose, "\x03\xe8" + small}})}) {
    Sweep(
        counts, "decode a message", [] { return Codec(nexora::WebSocketRole::kServer); },
        [&](auto& codec) -> Result<void> {
          const auto decoded = codec.DecodeMessage(equiv::AsBytes(input));
          if (!decoded) return std::unexpected(decoded.error());
          Require(decoded->message.has_value() && decoded->consumed == input.size(), "an incomplete message");
          return {};
        });
  }
  nexora::Headers<> headers;
  Require(headers.Add("x-long", text).has_value(), "filling a header map");
  const auto uri = Take(nexora::Uri::Parse("ws://example.test/socket"), "parsing a URI");
  Sweep(
      counts, "start an upgrade", [] { return nexora::WebSocketClient(); },
      [&](auto& client) { return client.Start(uri, headers); });
}

struct Report {
  std::uint64_t paths{0};
  std::uint64_t aborts{0};
  Counts counts{};
};

/// Runs each path in its own process, because one abort must not hide the other paths.
[[nodiscard]] inline Report InjectFailures(std::uint64_t failures) {
  constexpr std::array kPaths{std::pair{"bytes", &BytesFaults}, std::pair{"headers", &HeadersFaults},
                              std::pair{"http1", &Http1Faults}, std::pair{"http2", &Http2Faults},
                              std::pair{"websocket", &WebSocketFaults}};
  Report report;
  // CPU detection runs once per process and is not part of any operation.
  static_cast<void>(nexora::detail::ActiveScanTier());
  void* shared = ::mmap(nullptr, sizeof(Counts), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  Require(shared != MAP_FAILED, "mmap");
  for (const auto& [name, inject] : kPaths) {
    auto& counts = *::new (shared) Counts;
    const auto child = ::fork();
    Require(child >= 0, "fork");
    if (child == 0) {
      for (std::uint64_t round = 0; counts.injected * kPaths.size() < failures; ++round) inject(counts, round);
      ::_exit(0);
    }
    int status = 0;
    Require(::waitpid(child, &status, 0) == child, "waitpid");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      std::fprintf(stderr, "%s: the process ended with status %d\n", name, status);
      ++report.aborts;
    }
    report.paths += counts.injected != 0 ? 1U : 0U;
    report.counts.injected += counts.injected;
    report.counts.unreported += counts.unreported;
    report.counts.leaked += counts.leaked;
  }
  Require(::munmap(shared, sizeof(Counts)) == 0, "munmap");
  return report;
}

}  // namespace oom

#if !__has_feature(thread_sanitizer)
void* operator new(std::size_t size) { return oom::detail::AllocateOrAbort(size, 1); }
void* operator new[](std::size_t size) { return oom::detail::AllocateOrAbort(size, 1); }
void* operator new(std::size_t size, std::align_val_t alignment) {
  return oom::detail::AllocateOrAbort(size, static_cast<std::size_t>(alignment));
}
void* operator new[](std::size_t size, std::align_val_t alignment) {
  return oom::detail::AllocateOrAbort(size, static_cast<std::size_t>(alignment));
}
void* operator new(std::size_t size, const std::nothrow_t&) noexcept { return oom::detail::Allocate(size, 1); }
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept { return oom::detail::Allocate(size, 1); }
void* operator new(std::size_t size, std::align_val_t alignment, const std::nothrow_t&) noexcept {
  return oom::detail::Allocate(size, static_cast<std::size_t>(alignment));
}
void* operator new[](std::size_t size, std::align_val_t alignment, const std::nothrow_t&) noexcept {
  return oom::detail::Allocate(size, static_cast<std::size_t>(alignment));
}
void operator delete(void* memory) noexcept { oom::detail::Release(memory); }
void operator delete[](void* memory) noexcept { oom::detail::Release(memory); }
void operator delete(void* memory, std::size_t) noexcept { oom::detail::Release(memory); }
void operator delete[](void* memory, std::size_t) noexcept { oom::detail::Release(memory); }
void operator delete(void* memory, std::align_val_t) noexcept { oom::detail::Release(memory); }
void operator delete[](void* memory, std::align_val_t) noexcept { oom::detail::Release(memory); }
void operator delete(void* memory, std::size_t, std::align_val_t) noexcept { oom::detail::Release(memory); }
void operator delete[](void* memory, std::size_t, std::align_val_t) noexcept { oom::detail::Release(memory); }
#endif
