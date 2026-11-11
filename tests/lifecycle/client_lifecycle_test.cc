#include "../integration/support.hpp"

struct Deferred {
  std::optional<nexora::Responder> pending;
  nexora::Result<void> Call(nexora::RequestContext&, nexora::Request req, nexora::Responder responder) noexcept {
    const auto owned = std::move(req);
    static_cast<void>(owned);
    pending.emplace(std::move(responder));
    return {};
  }
};
void DestroyInCallback(bool http2, unsigned mode) {
  test::EchoService service;
  nexora::HttpServer server(nexora::HttpService::Bind<&test::EchoService::Call>(service));
  auto client = std::make_unique<nexora::HttpClient>();
  if (http2) test::Check(client->UseHttp2().has_value());
  auto request = nexora::Request::Get("http://localhost/destroy");
  test::Check(request.has_value());
  unsigned calls = 0;
  auto submitted = client->Submit(*request, nexora::ResponseCallback([&](nexora::Result<nexora::Response> response) noexcept {
    ++calls;
    if (mode == 0)
      test::Check(response.has_value());
    else
      test::Check(!response);
    client.reset();
  }),
                                  mode == 2 ? std::chrono::steady_clock::now() : nexora::detail::After(2000));
  test::Check(submitted.has_value());
  if (mode == 1)
    test::Check(client->Cancel(*submitted));
  else if (mode == 2)
    client->Tick();
  else if (mode == 3)
    client->CloseConnection();
  else {
    for (unsigned step = 0; step < 64 && client; ++step) {
      test::Check(server.Pump().has_value());
      if (client) static_cast<void>(test::Transfer(*client, server));
      if (client) static_cast<void>(test::Transfer(server, *client));
    }
  }
  test::Check(!client && calls == 1);
}
void StreamHookCanRetireClient(bool destroy, nexora::Http2Event::Kind trigger) {
  // 流事件回调可重连或析构客户端，同批流事件仍先于全部响应回调。
  using Kind = nexora::Http2Event::Kind;
  test::EchoService service;
  nexora::HttpServer server(nexora::HttpService::Bind<&test::EchoService::Call>(service));
  auto client = std::make_unique<nexora::HttpClient>();
  auto pipe = nexora::MemoryPipe::CreatePair();
  auto request = nexora::Request::Get("http://localhost/stream-hook");
  test::Check(pipe.has_value() && request.has_value() && client->UseHttp2().has_value());

  struct Hook {
    std::unique_ptr<nexora::HttpClient>& client;
    nexora::MemoryPipe& pipe;
    const nexora::Request& request;
    bool destroy;
    Kind trigger;
    bool retired{false};
    std::vector<std::pair<nexora::RequestId, Kind>> events{};

    void OnEvent(nexora::RequestId id, const nexora::Http2Event& event) noexcept {
      events.emplace_back(id, event.kind);
      if (!retired && event.kind == trigger) {
        retired = true;
        if (destroy) {
          client.reset();
        } else {
          client->CloseConnection();
          const auto next = client->ExchangeOverPipe(request, pipe);
          test::Check(!next && next.error() == nexora::Error::Incomplete() && !client->IsHttp2());
        }
      }
      if (event.kind == Kind::kMessageComplete) test::Check(std::ranges::equal(event.Payload(), std::string_view("hello")));
    }
  } hook{client, pipe->client, *request, destroy, trigger};
  client->SetStreamHook(cares::Delegate<void(nexora::RequestId, const nexora::Http2Event&)>::bind<&Hook::OnEvent>(hook));
  std::array<nexora::RequestId, 2> ids{};
  unsigned completions = 0;
  for (unsigned index = 0; index < ids.size(); ++index) {
    auto submitted =
        client->Submit(*request, nexora::ResponseCallback([&, index](nexora::Result<nexora::Response> response) noexcept {
          test::Check(hook.events.size() == 6 && completions == index);
          test::Check(response.has_value() && response->body.AsStringView() == "hello");
          ++completions;
        }));
    test::Check(submitted.has_value());
    ids[index] = *submitted;
  }
  test::Check(test::Transfer(*client, server));
  test::Check(test::Transfer(server, *client));
  test::Check(completions == 2 && static_cast<bool>(client) != destroy);
  test::Check(hook.events == decltype(hook.events){
                                 {ids[0], Kind::kHeaders},
                                 {ids[0], Kind::kData},
                                 {ids[0], Kind::kMessageComplete},
                                 {ids[1], Kind::kHeaders},
                                 {ids[1], Kind::kData},
                                 {ids[1], Kind::kMessageComplete},
                             });
}

int main() {
  for (const bool http2 : {false, true})
    for (unsigned mode = 0; mode < 4; ++mode) DestroyInCallback(http2, mode);
  for (const auto trigger : {nexora::Http2Event::Kind::kHeaders, nexora::Http2Event::Kind::kMessageComplete}) {
    StreamHookCanRetireClient(true, trigger);
    StreamHookCanRetireClient(false, trigger);
  }
  Deferred service;
  nexora::HttpServer server(nexora::HttpService::Bind<&Deferred::Call>(service));
  nexora::HttpClient client;
  test::Check(client.UseHttp2().has_value());
  auto request = nexora::Request::Get("http://localhost/defer");
  test::Check(request.has_value());
  unsigned callbacks = 0;
  auto id = client.Submit(*request, nexora::ResponseCallback([&callbacks](nexora::Result<nexora::Response> response) noexcept {
    ++callbacks;
    test::Check(!response && response.error() == nexora::Error::Cancelled());
  }));
  test::Check(id.has_value());
  test::Drive(client, server, 3);
  test::Check(service.pending.has_value());
  test::Check(client.Cancel(*id));
  test::Check(!client.Cancel(*id));
  test::Drive(client, server);
  test::Check(callbacks == 1 && client.ActiveCount() == 0);
  test::Check(!service.pending->Respond(nexora::Response::Ok("late")));
  unsigned timeouts = 0;
  auto timed =
      client.Submit(*request, nexora::ResponseCallback([&timeouts](nexora::Result<nexora::Response> response) noexcept {
        ++timeouts;
        test::Check(!response && response.error() == nexora::Error::Timeout());
      }),
                    std::chrono::steady_clock::now());
  test::Check(timed.has_value());
  client.Tick();
  client.Tick();
  test::Check(timeouts == 1);
}
