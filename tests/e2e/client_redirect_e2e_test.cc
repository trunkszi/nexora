#include "../../examples/support.hpp"

struct RedirectService {
  std::optional<nexora::Responder> deferred{};
  nexora::Result<void> Call(nexora::RequestContext&, nexora::Request request, nexora::Responder responder) noexcept {
    const auto owned = std::move(request);
    const auto path = owned.uri.PathAndQuery();
    if (path == "/deadline") {
      deferred.emplace(std::move(responder));
      return {};
    }
    if (path == "/start" || path == "/loop") {
      auto response = nexora::Response::WithStatus(nexora::StatusCode{302});
      if (auto header = response.headers.Add("location", path == "/start" ? "/final" : "/loop"); !header) return header;
      return responder.Respond(std::move(response));
    }
    if (path == "/see-head" || path == "/see-post") {
      auto response = nexora::Response::WithStatus(nexora::StatusCode{303});
      if (auto header = response.headers.Add("location", path == "/see-head" ? "/head-target" : "/get-target"); !header)
        return header;
      return responder.Respond(std::move(response));
    }
    if (path == "/head-target") {
      if (owned.method != nexora::Method::kHead) {
        return responder.Respond(nexora::Response::WithStatus(nexora::StatusCode{405}));
      }
      return responder.Respond(nexora::Response::WithStatus(nexora::StatusCode{204}));
    }
    if (path == "/get-target") {
      if (owned.method != nexora::Method::kGet || !owned.body.Empty() || owned.headers.Get("content-type").has_value()) {
        return responder.Respond(nexora::Response::WithStatus(nexora::StatusCode{400}));
      }
      return responder.Respond(nexora::Response::Ok("see-other-ok"));
    }
    if (path == "/final") {
      if (owned.method != nexora::Method::kGet || !owned.body.Empty() || owned.headers.Get("authorization") != "retained" ||
          owned.headers.Get("content-type").has_value())
        return responder.Respond(nexora::Response::WithStatus(nexora::StatusCode{400}));
      return responder.Respond(nexora::Response::Ok("redirected"));
    }
    return responder.Respond(nexora::Response::WithStatus(nexora::StatusCode{404}));
  }
};

namespace {
int ZeroRedirectsAndMethodRewrite() noexcept {
  // max_redirects=0 须返回 3xx 原响应，303 须保留 HEAD 并在改 GET 时移除 content-type。
  RedirectService zero_service;
  const int zero_rc = example::Loopback(zero_service, [](std::uint16_t port) noexcept {
    nexora::ClientConfig zero_cfg;
    zero_cfg.max_redirects = 0;
    nexora::HttpClient zero_client(zero_cfg);
    auto zero_req = nexora::Request::Get("http://localhost:" + std::to_string(port) + "/start");
    if (!zero_req) return 30;
    auto zero_resp = zero_client.Execute(*zero_req);
    return zero_resp && zero_resp->status.AsU16() == 302 ? 0 : 31;
  });
  if (zero_rc != 0) return zero_rc;

  RedirectService follow_service;
  return example::Loopback(follow_service, [](std::uint16_t port) noexcept {
    auto proactor = uring::Proactor::Create();
    if (!proactor) return 32;
    auto resolver = cares::Resolver<>::FromSystem(*proactor);
    if (!resolver) return 33;
    const auto origin = "http://localhost:" + std::to_string(port);
    nexora::ClientConfig follow_cfg;
    follow_cfg.max_redirects = 2;
    example::Timer follow_routes(*proactor);
    nexora::HttpClient follow_client(*proactor, *resolver, follow_cfg, nexora::CompletionRoute::Bind(follow_routes));
    auto head_req = nexora::Request::Build(nexora::Method::kHead, origin + "/see-head");
    if (!head_req) return 34;
    auto head_resp = follow_client.Execute(*head_req);
    if (!head_resp || head_resp->status.AsU16() != 204) return 35;

    auto post_req = nexora::Request::Post(origin + "/see-post", nexora::Bytes::CopyFromString("{\"a\":1}"));
    if (!post_req || !post_req->headers.Set("content-type", "application/json")) return 36;
    auto post_resp = follow_client.Execute(*post_req);
    if (!post_resp || post_resp->status.AsU16() != 200 || post_resp->body.AsStringView() != "see-other-ok") return 37;
    return 0;
  });
}
}  // namespace

int main() {
  if (const int rc = ZeroRedirectsAndMethodRewrite(); rc != 0) return rc;
  RedirectService service;
  return example::Loopback(service, [](std::uint16_t port) noexcept {
    auto proactor = uring::Proactor::Create();
    if (!proactor) return 20;
    auto resolver = cares::Resolver<>::FromSystem(*proactor);
    if (!resolver) return 21;
    const auto origin = "http://localhost:" + std::to_string(port);
    nexora::ClientConfig config;
    config.max_redirects = 1;
    example::Timer routes(*proactor);
    nexora::HttpClient client(*proactor, *resolver, config, nexora::CompletionRoute::Bind(routes));
    auto request = nexora::Request::Post(origin + "/start", nexora::Bytes::CopyFromString("discarded on 302"));
    if (!request || !request->headers.Add("authorization", "retained") || !request->headers.Set("content-type", "text/plain"))
      return 22;
    auto response = client.Execute(*request);
    if (!response || response->body.AsStringView() != "redirected") return 23;
    request = nexora::Request::Get(origin + "/loop");
    if (!request) return 24;
    response = client.Execute(*request);
    if (response || response.error() != nexora::Error::FromRuntime(nexora::RuntimeErrorCode::kTooManyRedirects)) return 25;
    request = nexora::Request::Get(origin + "/deadline");
    if (!request) return 26;
    const auto started = std::chrono::steady_clock::now();
    response = client.Execute(*request, 25);
    if (response || response.error() != nexora::Error::Timeout() || client.ActiveCount() != 0) return 27;
    if (std::chrono::steady_clock::now() - started > std::chrono::seconds(1)) return 28;
    return 0;
  });
}
