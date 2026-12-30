#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <fstream>
#include <nexora/pool/origin_pool.hpp>
#include <nexora/server/http_server.hpp>
#include <nexora/socket/socket_word.hpp>
#include <thread>

#include "gateway_bench_detail/common.hpp"

// The executable links glibc. Count direct malloc calls as well as allocations
// from the C++ runtime, using the underlying allocator to avoid recursion.
namespace {
thread_local bool measuring;
thread_local unsigned allocations;
}  // namespace
extern "C" void* __libc_malloc(size_t) noexcept;
extern "C" void* malloc(size_t n) noexcept {
  if (measuring) ++allocations;
  return __libc_malloc(n);
}
void* operator new(std::size_t n) {
  if (auto* p = malloc(n ? n : 1)) return p;
  std::abort();
}
void operator delete(void* ptr) noexcept { free(ptr); }
void operator delete(void* ptr, std::size_t) noexcept { free(ptr); }
namespace {
using namespace workload;
using namespace nexora;
using Clock = std::chrono::steady_clock;
constexpr std::string_view query = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
constexpr std::string_view upgrade =
    "GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: "
    "13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
struct Service {
  bool delay_handler{};
  unsigned long long calls{}, echoes{};
  Result<void> Call(RequestContext&, Request, Responder r) noexcept {
    ++calls;
    if (delay_handler) {
      const auto until = Clock::now() + std::chrono::microseconds(100);
      while (Clock::now() < until) {
      }
    }
    return r.Respond(Response::Ok("ok"));
  }
  Result<void> DispatchWebSocket(std::string_view, WebSocketServerSession& session, WebSocketMessage msg) noexcept {
    ++echoes;
    return session.Send(msg);
  }
  auto Bind() { return HttpService::Bind<&Service::Call>(*this); }
};
void Send(int fd, std::span<const std::uint8_t> bytes) {
  while (!bytes.empty()) {
    auto n = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
    Check(n > 0);
    bytes = bytes.subspan(static_cast<size_t>(n));
  }
}
void NoDelay(int fd) {
  int yes = 1;
  Check(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof yes) == 0);
}
void Server(bool delay_handler) {
  auto listener = LoopbackListener::Bind();
  Check(listener.has_value());
  std::printf("%u\n", unsigned(listener->Port()));
  std::fflush(stdout);
  Service service{.delay_handler = delay_handler};
  for (;;) {
    pollfd ready{listener->RawFd(), POLLIN, 0};
    Check(poll(&ready, 1, -1) > 0);
    int fd = accept(ready.fd, nullptr, nullptr);
    Check(fd >= 0);
    NoDelay(fd);
    HttpServer server(service.Bind());
    server.BindWebSocket(service);
    std::array<std::uint8_t, 16384> buf;
    for (;;) {
      auto n = recv(fd, buf.data(), buf.size(), 0);
      if (n <= 0) break;
      Check(server.Feed(std::span(buf).first(static_cast<size_t>(n))).has_value());
      while (!server.PendingOutput().empty()) {
        auto out = server.PendingOutput();
        Send(fd, out);
        Check(server.ConsumeOutput(out.size()).has_value());
      }
    }
    close(fd);
  }
}
struct Schedule {
  int rate;
  int count;
  Clock::time_point start = Clock::now() + std::chrono::milliseconds(10);
  std::vector<double> samples{};
  auto Due(int i) const { return start + std::chrono::nanoseconds(1000000000LL * i / rate); }
  void Pace(int i) const {
    auto due = Due(i);
    while (Clock::now() < due) {
    }
  }
  void Record(int i) { samples.push_back(std::chrono::duration<double, std::micro>(Clock::now() - Due(i)).count()); }
  void Report() {
    auto elapsed = std::chrono::duration<double>(Clock::now() - start).count();
    Check(samples.size() == static_cast<size_t>(count));
    std::ranges::sort(samples);
    auto p = [&](size_t level) { return samples[(samples.size() * level - 1) / 1000]; };
    std::printf("%d %.3f %.3f %.3f %.3f\n", count, count / elapsed, p(500), p(990), p(999));
  }
};
int ConnectSocket(std::uint16_t port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  Check(fd >= 0);
  NoDelay(fd);
  sockaddr_in dst{.sin_family = AF_INET, .sin_port = htons(port), .sin_addr = {htonl(INADDR_LOOPBACK)}, .sin_zero = {}};
  Check(connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof dst) == 0);
  return fd;
}
void WebSocket(std::uint16_t port, int rate, int count) {
  int fd = ConnectSocket(port);
  Send(fd, BytesOf(upgrade));
  std::string header;
  while (!header.ends_with("\r\n\r\n")) {
    char byte;
    Check(recv(fd, &byte, 1, 0) == 1 && header.size() < 8192);
    header += byte;
  }
  Check(header.starts_with("HTTP/1.1 101 "));
  Schedule schedule{rate, count};
  std::thread writer([&] {
    for (int i = 0; i < count; ++i) {
      auto k = static_cast<std::uint8_t>(i);
      std::array<std::uint8_t, 7> frame{0x82, 0x81, 3, 4, 5, k, static_cast<std::uint8_t>(k ^ 3)};
      schedule.Pace(i);
      Send(fd, frame);
    }
  });
  for (int i = 0; i < count; ++i) {
    std::array<std::uint8_t, 3> frame{};
    Check(recv(fd, frame.data(), 3, MSG_WAITALL) == 3 && frame[0] == 0x82 && frame[1] == 1 &&
          frame[2] == static_cast<std::uint8_t>(i));
    schedule.Record(i);
  }
  writer.join();
  schedule.Report();
  close(fd);
}
void Ring(std::uint16_t port, int rate, int count, bool polling) {
  // Each thread owns its proactor. Slow responses cannot delay the next send.
  auto create = [polling] {
    return polling ? uring::Proactor::CreateConfigured({.mode = uring::ProactorMode::SqPoll()}) : uring::Proactor::Create();
  };
  auto ring = create();
  Check(ring.has_value());
  SecureStream stream(*ring);
  int fd = ConnectSocket(port);
  Check(stream.Adopt(fd).has_value());
  Schedule schedule{rate, count};
  std::thread writer([&] {
    auto sends = create();
    Check(sends.has_value());
    SecureStream tx(*sends);
    Check(tx.Adopt(dup(fd)).has_value());
    for (int i = 0; i < count; ++i) {
      schedule.Pace(i);
      Check(tx.WriteAll(BytesOf(query), 2000).has_value());
    }
    tx.Close();
  });
  std::array<std::uint8_t, 8192> reply;
  std::string pending;
  constexpr std::string_view end = "\r\n\r\nok";
  for (int i = 0; i < count; ++i) {
    while (!pending.contains(end)) {
      auto n = stream.ReadSome(reply, 2000);
      Check(n && *n && pending.size() < 16384);
      pending.append(reinterpret_cast<const char*>(reply.data()), *n);
    }
    Check(pending.starts_with("HTTP/1.1 200 "));
    pending.erase(0, pending.find(end) + end.size());
    schedule.Record(i);
  }
  writer.join();
  schedule.Report();
  stream.Close();
}
// The allocation and syscall counters cover only these protocol and pool
// primitives. Full HttpServer request and response Bytes copies are excluded.
struct Paths {
  EndpointFailover<> pool;
  std::unique_ptr<OriginPool<8>> origins = std::make_unique<OriginPool<8>>();
  OriginKey key = OriginKey::Create(Scheme::kHttp, "localhost", 80);
  std::uint64_t tick{};
  std::array<std::uint8_t, 64> payload{};
  std::array<std::uint8_t, 9> header{0, 0, 0, 0, 1, 0, 0, 0, 1};
  std::string request{query};
  Paths() {
    std::array<cares::Endpoint, 2> endpoints{
        {{cares::IpAddress::FromV4HostOrder(INADDR_LOOPBACK), 80}, {cares::IpAddress::FromV4HostOrder(INADDR_LOOPBACK), 81}}};
    pool.Reset(endpoints);
  }
  [[gnu::noinline]] std::uint64_t Step(unsigned i) {
    auto end = FindHeaderEnd(request);
    header[2] = static_cast<std::uint8_t>(i);
    auto h = DecodeFrameHeader(header);
    auto selected = pool.SelectNext<EndpointSelectionPolicy::kRoundRobin>(i);
    Check(end && h && selected);
    auto slot = origins->Acquire(key, Version::kHttp11, ++tick);
    Check(slot && origins->Release(*slot, tick));
    ApplyWebSocketMask(payload, {static_cast<std::uint8_t>(i), 1, 2, 3});
    return *end + h->length + *selected + payload[i % 64] + SocketWord::OpenWord().WithInFlight(i % 128).BeginOp().Raw();
  }
};
void Steady(bool inject) {
  auto child = fork();
  Check(child >= 0);
  if (child == 0) {
    Paths paths;
    volatile auto checksum = paths.Step(0);
    Check(ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == 0);
    raise(SIGSTOP);
    syscall(SYS_getpid, 1UL);
    measuring = true;
    unsigned operations = 0;
    for (; operations < 100000; ++operations) checksum = paths.Step(operations);
    if (inject) {
      auto* p = ::operator new(32);
      asm volatile("" ::"r"(p) : "memory");
      ::operator delete(p);
    }
    measuring = false;
    syscall(SYS_getpid, 2UL);
    Check(checksum != 0);
    std::printf("%u %u ", operations, allocations);
    std::fflush(stdout);
    _exit(0);
  }
  int status{};
  Check(waitpid(child, &status, 0) == child && WIFSTOPPED(status));
  Check(ptrace(PTRACE_SETOPTIONS, child, nullptr, PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL) == 0);
  bool entering = true, started = false, ended = false;
  unsigned extra = 0;
  for (;;) {
    Check(ptrace(PTRACE_SYSCALL, child, nullptr, nullptr) == 0 && waitpid(child, &status, 0) == child);
    if (WIFEXITED(status)) break;
    Check(WIFSTOPPED(status) && WSTOPSIG(status) == (SIGTRAP | 0x80));
    if (entering) {
      user_regs_struct regs{};
      Check(ptrace(PTRACE_GETREGS, child, nullptr, &regs) == 0);
      if (!started)
        started = regs.orig_rax == SYS_getpid && regs.rdi == 1;
      else if (!ended) {
        if (regs.orig_rax == SYS_getpid && regs.rdi == 2)
          ended = true;
        else
          ++extra;
      }
    }
    entering = !entering;
  }
  Check(WEXITSTATUS(status) == 0 && started && ended);
  std::printf("%u %d header_end,h2_frame_header,ws_mask,endpoint_selection,socket_word,origin_pool_acquire_release\n", extra,
              int(started));
}
long Rss() {
  std::ifstream stat("/proc/self/statm");
  long pages{}, resident{};
  Check(bool(stat >> pages >> resident));
  return resident * sysconf(_SC_PAGESIZE);
}
void Soak(int seconds) {
  auto fds = Descriptors();
  auto pool = std::make_unique<OriginPool<8>>();
  auto key = OriginKey::Create(Scheme::kHttp, "localhost", 80);
  Service service;
  HttpServer http(service.Bind()), ws(service.Bind());
  ws.BindWebSocket(service);
  auto feed = [](HttpServer& server, auto wire) {
    Check(server.Feed(wire).has_value() && !server.PendingOutput().empty());
    while (!server.PendingOutput().empty()) Check(server.ConsumeOutput(server.PendingOutput().size()).has_value());
  };
  feed(ws, BytesOf(upgrade));
  Paths paths;
  std::uint64_t tick = 0;
  auto batch = [&] {
    auto calls = service.calls, echoes = service.echoes;
    HttpServer h2(service.Bind());
    std::string initial = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    initial.append("\0\0\0\4\0\0\0\0\0", 9);
    feed(h2, BytesOf(initial));
    for (unsigned i = 0; i < 128; ++i) {
      auto slot = pool->Acquire(key, Version::kHttp11, ++tick);
      Check(slot.has_value());
      feed(http, BytesOf(query));
      Check(pool->Release(*slot, tick));
      std::array<std::uint8_t, 7> frame{0x82, 0x81, 3, 4, 5, 6, 7};
      feed(ws, std::span(frame));
      std::string headers("\0\0\16\1\5\0\0\0\1\202\206\204\1\11localhost", 23);
      headers[8] = static_cast<char>(2 * i + 1);
      feed(h2, BytesOf(headers));
      Check(paths.Step(i) != 0);
    }
    Check(service.calls == calls + 256 && service.echoes == echoes + 128);
  };
  for (int i = 0; i < 8; ++i) batch();
  long before = Rss();
  auto start = Clock::now();
  unsigned long long ops = 0;
  do {
    batch();
    ops += 128;
  } while (Clock::now() - start < std::chrono::seconds(seconds));
  auto retired = pool->EvictExpired(UINT64_MAX);
  Check(retired == 1);
  std::printf("%llu %.4f %d %zu\n", ops, static_cast<double>(Rss() - before) / 1048576, Descriptors() - fds, 1uz - retired);
}
}  // namespace
int main(int argc, char** argv) {
  if (argc < 2) return 2;
  std::string_view mode(argv[1]);
  if (mode == "server")
    Server(argc == 3 && std::string_view(argv[2]) == "--handler-100us");
  else if (mode == "steady")
    Steady(argc == 3);
  else if (mode == "soak" && argc == 3)
    Soak(std::atoi(argv[2]));
  else if (argc == 5) {
    auto port = static_cast<std::uint16_t>(std::atoi(argv[2]));
    int rate = std::atoi(argv[3]), count = std::atoi(argv[4]);
    Check(rate > 0 && count > 0);
    if (mode == "ws")
      WebSocket(port, rate, count);
    else if (mode == "defer_taskrun" || mode == "sqpoll")
      Ring(port, rate, count, mode == "sqpoll");
    else
      return 2;
  } else
    return 2;
}
