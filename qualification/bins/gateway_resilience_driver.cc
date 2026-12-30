#include <csignal>
#include <nexora/client/http_client.hpp>
#include <nexora/pool/origin_pool.hpp>
#include <nexora/server/http_server.hpp>
#include <thread>

#include "gateway_bench_detail/common.hpp"
namespace {
using namespace workload;
using namespace nexora;
void Pool() {
  auto pool = std::make_unique<OriginPool<32>>(
      PoolConfig{.max_connections_per_origin = 2, .idle_timeout_ns = 1000000, .max_lifetime_ns = 5000000});
  auto key = [](int i) { return OriginKey::Create(Scheme::kHttps, "origin" + std::to_string(i) + ".test", 443); };
  std::vector<PoolSlotToken> live;
  for (int i = 0; i < 32; ++i) {
    auto slot = pool->Acquire(key(i), Version::kHttp11, 1);
    Check(slot.has_value());
    live.push_back(*slot);
  }
  auto last = key(32);
  Check(!pool->Acquire(last, Version::kHttp11, 2));
  for (auto slot : live) Check(pool->Release(slot, 3));
  Check(pool->EvictExpired(1000002) == 0 && pool->EvictExpired(1000003) == 32);
  auto first = pool->Acquire(last, Version::kHttp11, 2000000);
  Check(first.has_value());
  Check(pool->Release(*first, 6999999));
  Check(pool->EvictExpired(6999999) == 0 && pool->EvictExpired(7000000) == 1);
  std::uint64_t now = 8000000;
  for (auto ver : {Version::kHttp11, Version::kHttp2, Version::kHttp11}) {
    auto slot = pool->Acquire(last, ver, now);
    Check(slot.has_value());
    Check(pool->Release(*slot, now));
    now += 1000000;
    Check(pool->EvictExpired(now) == 1);
  }
  Check(pool->RegisterConnection(last, {.connection_id = 1, .version = Version::kHttp11}));
  Check(pool->State(last) == OriginState::kReadyHttp1);
  Check(pool->RegisterConnection(last, {.connection_id = 2, .version = Version::kHttp2}));
  Check(pool->State(last) == OriginState::kReadyHttp2 && pool->AcquireHttp2Stream(last) == 2);
  pool->ReleaseHttp2Stream(last, 2);
  pool->RemoveConnection(2);
  Check(pool->State(last) == OriginState::kReadyHttp1 && pool->AcquireHttp1(last) == 1);
  pool->RemoveConnection(1);
  Check(pool->BeginDns(last, 9) && !pool->BeginDns(last, 5) && !pool->BeginDns(last, 12));
  Check(pool->TakeWaiters(last) == std::vector<std::uint64_t>{9, 5, 12});
}
struct Handler {
  std::optional<Responder> pending;
  unsigned calls{};
  Result<void> Call(RequestContext&, Request req, Responder r) noexcept {
    ++calls;
    if (req.uri.Path() == "/hold") {
      pending.emplace(std::move(r));
      return {};
    }
    if (req.uri.Path() == "/drop") return {};
    return r.Respond(Response::Ok("good"));
  }
  auto Service() { return HttpService::Bind<&Handler::Call>(*this); }
};
void Lifecycle() {
  Handler h;
  HttpServer server(h.Service());
  constexpr std::string_view hold = "GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n";
  Check(server.Feed(BytesOf(hold)).has_value());
  Check(server.Feed(BytesOf("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")).has_value());
  Check(h.calls == 2 && server.PendingOutput().empty() && h.pending && h.pending->Respond(Response::Ok("first")) &&
        server.Pump());
  auto output = [&] {
    auto bytes = server.PendingOutput();
    return std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  };
  Check(output().ends_with("first") && server.ConsumeOutput(output().size()) && output().ends_with("good"));
  Check(server.ConsumeOutput(output().size()).has_value());
  Check(server.Feed(BytesOf("GET /drop HTTP/1.1\r\nHost: localhost\r\n\r\n")) && output().contains(" 500 "));
  Check(server.Feed(BytesOf(hold)).has_value());
  Check(h.pending && !h.pending->IsClosed());
  server.Close();
  Check(h.pending->IsClosed() && !h.pending->Respond(Response::Ok()));

  // A peer reset cancels only its stream, even while the server stays open.
  HttpServer h2(h.Service());
  using namespace std::string_view_literals;
  constexpr auto start =
      "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
      "\0\0\0\4\0\0\0\0\0"
      "\0\0\24\1\5\0\0\0\1\202\206\1\11localhost\4\5/hold"sv;
  Check(h2.Feed(BytesOf(start)) && h.pending && !h.pending->IsClosed());
  Check(h2.Feed(BytesOf("\0\0\4\3\0\0\0\0\1\0\0\0\10"sv)).has_value());
  Check(h.pending->IsClosed() && !h.pending->Respond(Response::Ok()));
}
void Dns(std::uint16_t port, int live) {
  auto ring = uring::Proactor::Create();
  Check(ring.has_value());
  cares::ChannelOptions options{};
  static_cast<void>(options.WithTimeoutMs(500).WithTries(1));
  Check(options.AddServer({.ip = cares::IpAddress::FromV4HostOrder(INADDR_LOOPBACK), .port = port}).has_value());
  auto route = detail::PrivateRingRoute();
  std::optional<detail::EndpointResolution> wait;
  {
    auto r = cares::Resolver<>::Create(*ring, options, {.enable_hosts = false});
    Check(r.has_value());
    auto lookup = [&](std::string_view host, unsigned ms = 1500) {
      return detail::ResolveEndpoints(*ring, *r, host, 80, detail::After(ms), route);
    };
    for (auto name : {"dual.test", "truncated.test", "late-a.test", "late-aaaa.test", "ttl.test"}) {
      auto out = lookup(name);
      if (!out) std::fprintf(stderr, "%s %d\n", name, out.error().code);
      Check(out && out->size() == 2 && (*out)[0].ip.IsV4() != (*out)[1].ip.IsV4());
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1150));
    Check(lookup("ttl.test").has_value());
    Check(!lookup("empty.test"));
    auto timed = lookup("silent.test", 50);
    Check(!timed && timed.error() == Error::Timeout());
    {
      HttpClient client(*ring, *r, ClientConfig{.prefer_http2 = false, .enable_tls = false}, route);
      auto uri = Uri::Parse("http://dead.test:" + std::to_string(live) + "/");
      Check(uri && client.Connect(*uri, 1000));
    }
    for (auto name : {"cancel.test", "shutdown.test"}) {
      wait.emplace(*r, route);
      auto handle = r->SubmitEndpoints(name, 80, cares::EndpointsCallback::bind<&detail::EndpointResolution::OnResult>(*wait));
      Check(handle.has_value());
      r->StepDriver();
      Check(!wait->result && r->ActiveQueryCount() > 0);
      if (std::string_view(name) == "cancel.test") {
        Check(r->CancelQuery(*handle));
        r->CancelAll();
        Check(!wait->result);
      }
    }
  }
  Check(ring->InFlight() == 0);
}
void Redirect(std::string_view url, std::string_view kind, std::string_view mutant) {
  auto tls = TlsClientConfig::CreateInsecureForTest();
  Check(tls.has_value());
  ClientConfig cfg;
  cfg.tls_config = &*tls;
  cfg.prefer_http2 = false;
  HttpClient client(cfg);
  auto request = Request::Post(url, Bytes::CopyFromString("body"));
  if (kind == "head") request = Request::Get(url);
  Check(request.has_value());
  if (kind == "head") request->method = Method::kHead;
  for (auto header : {"authorization", "proxy-authorization", "cookie"})
    Check(request->headers.Set(header, "dummy").has_value());
  auto response = client.Execute(*request);
  if (kind == "downgrade") {
    Check(!response && response.error() == Error::FromRuntime(RuntimeErrorCode::kInsecureRedirect));
    if (mutant.empty()) return;
    auto retry = Request::Get(mutant);
    Check(retry.has_value());
    response = client.Execute(*retry);
  }
  Check(response && response->status.AsU16() == 200);
}
void Serve(int count, bool mutant) {
  auto tls = TlsServerConfig::SelfSignedForLocalhost();
  Check(tls.has_value());
  auto listener = LoopbackListener::Bind();
  Check(listener.has_value());
  std::printf("%u\n", unsigned(listener->Port()));
  std::fflush(stdout);
  for (int i = 0; i < count; ++i) {
    Handler h;
    HttpServer server(h.Service(), {.max_body_size = 32});
    bool secure = i == 0 || i == 10;
    auto outcome = server.ListenAndServeLoopback(*listener, 1, secure ? &*tls : nullptr, secure ? 300U : 3000U);
    if (i % 2 || i >= 12)
      Check(h.calls == 1);
    else {
      Check(!h.calls);
      if (mutant && !outcome) return;
    }
  }
}
}  // namespace
int main(int argc, char** argv) {
  std::signal(SIGPIPE, SIG_IGN);
  if (argc < 2) return 2;
  std::string_view mode(argv[1]);
  int before = Descriptors();
  if (mode == "pool")
    Pool();
  else if (mode == "responder")
    Lifecycle();
  else if (mode == "dns" && argc == 4)
    Dns(static_cast<std::uint16_t>(std::atoi(argv[2])), std::atoi(argv[3]));
  else if (mode == "redirect" && argc >= 4)
    Redirect(argv[2], argv[3], argc == 5 ? argv[4] : "");
  else if (mode == "serve" && argc >= 3)
    Serve(std::atoi(argv[2]), argc == 4);
  else
    return 2;
  std::printf("%d\n", Descriptors() - before);
}
