#pragma once
#include <algorithm>
#include <array>
#include <cares/cares.hpp>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <nexora/client/config.hpp>
#include <nexora/client/detail/http_connection.hpp>
#include <nexora/client/detail/private_ring_route.hpp>
#include <nexora/client/detail/resolve.hpp>
#include <nexora/socket/memory_pipe.hpp>
#include <nexora/transport/secure_stream.hpp>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace nexora {
class HttpClient {
  unsigned publication_depth_{0};
  struct PublicationScope {
    HttpClient& client;
    explicit PublicationScope(HttpClient& owner) noexcept : client(owner) { ++client.publication_depth_; }
    ~PublicationScope() {
      if (--client.publication_depth_ == 0) client.PublishCallbacks();
    }
  };
  void CollectPending() noexcept {
    if (auto stream_events = core_->TakeStreamEvents()) {
      auto* tail = stream_events.get();
      while (tail->next) tail = tail->next.get();
      if (ready_stream_event_tail_)
        ready_stream_event_tail_->next = std::move(stream_events);
      else
        ready_stream_events_ = std::move(stream_events);
      ready_stream_event_tail_ = tail;
    }
    if (auto callbacks = core_->TakeCallbacks()) {
      auto* tail = callbacks.get();
      while (tail->next) tail = tail->next.get();
      if (ready_callback_tail_)
        ready_callback_tail_->next = std::move(callbacks);
      else
        ready_callbacks_ = std::move(callbacks);
      ready_callback_tail_ = tail;
    }
  }
  void PublishCallbacks() noexcept {
    CollectPending();
    auto stream_events = std::move(ready_stream_events_);
    ready_stream_event_tail_ = nullptr;
    auto callbacks = std::move(ready_callbacks_);
    ready_callback_tail_ = nullptr;
    while (stream_events) {
      auto node = std::move(stream_events);
      stream_events = std::move(node->next);
      if (node->hook) node->hook(node->id, node->event);
    }
    while (callbacks) {
      auto completion = std::move(callbacks);
      callbacks = std::move(completion->next);
      completion->callback(std::move(completion->response));
    }
  }
  std::unique_ptr<detail::HttpClientConnection::StreamEvent> ready_stream_events_{};
  detail::HttpClientConnection::StreamEvent* ready_stream_event_tail_{nullptr};
  std::unique_ptr<detail::HttpClientConnection::Completion> ready_callbacks_{};
  detail::HttpClientConnection::Completion* ready_callback_tail_{nullptr};
  ClientConfig config_{};
  uring::Proactor* proactor_{nullptr};
  cares::Resolver<>* resolver_{nullptr};
  CompletionRoute fallback_{};
  OriginPool<> pool_;
  detail::ParkedOperations parked_{};
  std::optional<SecureStream> stream_{};
  std::unique_ptr<detail::HttpClientConnection> core_{};
  std::optional<OriginKey> origin_{};
  std::uint64_t connection_id_{0};
  std::uint64_t next_id_{1};
  uarch::inplace_vector<RequestId, 64> admitted_{};
  std::optional<RequestId> exchange_{};
  std::optional<Result<Response>> exchange_result_{};
  detail::Deadline exchange_deadline_{};
  bool executing_{false};
  cares::Delegate<void(RequestId, const Http2Event&)> stream_hook_{};
  std::optional<TlsClientConfig> default_tls_config_{};
  bool default_tls_prefer_http2_{false};

  [[nodiscard]] Result<const TlsClientConfig*> ResolveTlsConfig() noexcept {
    if (config_.tls_config) return &*config_.tls_config;
    if (!default_tls_config_ || default_tls_prefer_http2_ != config_.prefer_http2) {
      auto defaults = TlsClientConfig::CreateDefault();
      if (!defaults) return std::unexpected(defaults.error());
      if (!config_.prefer_http2) {
        constexpr std::array protocols{AlpnProtocol::kHttp11};
        if (auto set = defaults->SetAlpn(protocols); !set) return std::unexpected(set.error());
      }
      default_tls_config_.emplace(std::move(*defaults));
      default_tls_prefer_http2_ = config_.prefer_http2;
    }
    return &*default_tls_config_;
  }

  void Completed(RequestId id) noexcept {
    const auto found = std::find(admitted_.begin(), admitted_.end(), id);
    if (found == admitted_.end()) return;
    admitted_.erase(found);
    if (core_->IsHttp2())
      pool_.ReleaseHttp2Stream(*origin_, connection_id_);
    else
      pool_.MarkIdle(*origin_, connection_id_);
  }
  [[nodiscard]] Result<void> ResetCore(bool http2 = false) noexcept {
    if (core_) CollectPending();
    core_ = std::make_unique<detail::HttpClientConnection>(config_);
    core_->SetCompletionHook(cares::Delegate<void(RequestId)>::bind<&HttpClient::Completed>(*this));
    core_->SetStreamHook(stream_hook_);
    if (http2) return core_->UseHttp2();
    return {};
  }
  [[nodiscard]] Result<void> ConnectUri(const Uri& uri, detail::Deadline deadline,
                                        std::optional<std::string_view> tls_server_name_override = std::nullopt) noexcept {
    if (!proactor_ || !resolver_) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
    if (!detail::HasRoute(fallback_)) return std::unexpected(Error::InvalidArgument());
    if (uri.Scheme() != Scheme::kHttp && uri.Scheme() != Scheme::kHttps) return std::unexpected(Error::InvalidArgument());
    const auto key = OriginKey::FromUri(uri);
    for (const auto expired : pool_.Expired(std::chrono::steady_clock::now())) {
      if (expired == connection_id_) CloseConnection();
    }
    if (origin_ == key && stream_ && stream_->IsOpen() && core_->Reusable()) return {};
    if (core_->ActiveCount() != 0) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kPoolExhausted));
    if (stream_ && stream_->IsOpen()) {
      [[maybe_unused]] const auto notified =
          stream_->SendCloseNotify(std::min<std::uint32_t>(200, detail::Remaining(deadline)));
    }
    CloseConnection();
    if (uri.IsTls() && !config_.enable_tls) return std::unexpected(Error::InvalidArgument());
    auto endpoints =
        detail::ResolveEndpoints(*proactor_, *resolver_, uri.Authority(), uri.EffectivePort(), deadline, fallback_);
    if (!endpoints) return std::unexpected(endpoints.error());
    if (!pool_.SetResolvedEndpoints(key, *endpoints)) return std::unexpected(Error::InvalidArgument());
    stream_.emplace(*proactor_, resolver_, kDefaultSocketIoSubsystemId, fallback_, &parked_);
    std::optional<Error> failure;
    for (std::size_t attempt = 0; attempt < endpoints->size(); ++attempt) {
      auto endpoint = pool_.SelectEndpoint(key, detail::SteadyNowNs());
      if (!endpoint) break;
      const auto remaining = detail::Remaining(deadline);
      if (remaining == 0) return std::unexpected(Error::Timeout());
      // An unresponsive endpoint may spend only its share, so the remaining ones still get an attempt.
      const auto share = std::max<std::uint32_t>(1, remaining / static_cast<std::uint32_t>(endpoints->size() - attempt));
      auto connected = stream_->Connect(*endpoint, std::min(config_.connect_timeout_ms, share));
      if (connected) {
        pool_.MarkEndpointSuccess(key, *endpoint);
        failure.reset();
        break;
      }
      failure = connected.error();
      pool_.MarkEndpointFailure(key, *endpoint, detail::SteadyNowNs());
    }
    if (!stream_->IsOpen())
      return std::unexpected(failure.value_or(Error::FromRuntime(RuntimeErrorCode::kAllEndpointsUnhealthy)));
    bool http2 = config_.http2_prior_knowledge;
    if (uri.IsTls()) {
      auto tls = ResolveTlsConfig();
      if (!tls) return std::unexpected(tls.error());
      const auto name = tls_server_name_override.has_value()
                            ? *tls_server_name_override
                            : (config_.tls_server_name.empty() ? uri.Host() : std::string_view(config_.tls_server_name));
      auto secured = stream_->StartClient(**tls, name, detail::Remaining(deadline));
      if (!secured) {
        stream_->Close();
        return secured;
      }
      http2 = stream_->Alpn() == AlpnProtocol::kHttp2;
    }
    if (auto reset = ResetCore(http2); !reset) {
      CloseConnection();
      return reset;
    }
    origin_ = key;
    if (connection_id_ == UINT64_MAX) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kPoolExhausted));
    ++connection_id_;
    if (!pool_.RegisterConnection(
            key, PooledConnection{.connection_id = connection_id_, .version = http2 ? Version::kHttp2 : Version::kHttp11})) {
      CloseConnection();
      return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kPoolExhausted));
    }
    return {};
  }
  [[nodiscard]] Result<RequestId> SubmitWithPolicy(Request request, ResponseCallback callback, detail::Deadline deadline,
                                                   bool internal = false) noexcept {
    if (core_->ActiveCount() >= 64 || next_id_ == UINT64_MAX)
      return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kPoolExhausted));
    if (stream_) {
      if (origin_ != OriginKey::FromUri(request.uri) || !core_->Reusable())
        return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
      const auto acquired = core_->IsHttp2() ? pool_.AcquireHttp2Stream(*origin_) : pool_.AcquireHttp1(*origin_);
      if (!acquired) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kPoolExhausted));
    }
    const RequestId id{next_id_++};
    if (stream_) admitted_.push_back(id);
    auto submitted = core_->Submit(id, std::move(request), std::move(callback), deadline, internal);
    if (!submitted) {
      Completed(id);
      return std::unexpected(submitted.error());
    }
    return id;
  }
  [[nodiscard]] Result<void> BeginExchange(const Request& request, detail::Deadline deadline) noexcept {
    if (exchange_) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
    exchange_result_.reset();
    auto id = SubmitWithPolicy(request, ResponseCallback([this](Result<Response> response) noexcept {
                                 exchange_result_.emplace(std::move(response));
                               }),
                               deadline, true);
    if (!id) return std::unexpected(id.error());
    exchange_ = *id;
    exchange_deadline_ = deadline;
    return {};
  }
  [[nodiscard]] Result<Response> TakeExchange() noexcept {
    exchange_.reset();
    auto result = std::move(*exchange_result_);
    exchange_result_.reset();
    return result;
  }
  [[nodiscard]] Result<Response> ExchangePipe(const Request& request, MemoryPipe& pipe, bool http2) noexcept {
    if (stream_) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
    if (!exchange_) {
      if (core_->IsHttp2() != http2) {
        if (core_->ActiveCount() != 0) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
        if (auto reset = ResetCore(http2); !reset) return std::unexpected(reset.error());
      }
      if (auto began = BeginExchange(request, detail::After(config_.default_timeout_ms)); !began)
        return std::unexpected(began.error());
    }
    if (exchange_result_) return TakeExchange();
    auto driven = DriveOnce(pipe, detail::Remaining(exchange_deadline_));
    if (!driven && driven.error() != Error::Incomplete()) {
      static_cast<void>(core_->Cancel(*exchange_, driven.error()));
      exchange_.reset();
      exchange_result_.reset();
      return std::unexpected(driven.error());
    }
    if (exchange_result_) return TakeExchange();
    return std::unexpected(Error::Incomplete());
  }

 public:
  explicit HttpClient(ClientConfig config = {}) noexcept : config_(std::move(config)), pool_(config_.pool) {
    if (!ResetCore()) [[unlikely]]
      std::abort();
  }
  HttpClient(uring::Proactor& proactor, cares::Resolver<>& resolver, ClientConfig config, CompletionRoute fallback) noexcept
      : config_(std::move(config)), proactor_(&proactor), resolver_(&resolver), fallback_(fallback), pool_(config_.pool) {
    if (!ResetCore()) [[unlikely]]
      std::abort();
  }
  template <std::size_t N>
  HttpClient(uring::Proactor& proactor, cares::Resolver<>& resolver, CompletionRoutes<N>& routes,
             ClientConfig config = {}) noexcept
      : HttpClient(proactor, resolver, std::move(config), CompletionRoute::Bind(routes)) {}
  HttpClient(const HttpClient&) = delete ("client owns its transport and pending callbacks");
  HttpClient& operator=(const HttpClient&) = delete ("client owns its transport and pending callbacks");
  ~HttpClient() noexcept { CloseConnection(); }
  [[nodiscard]] bool IsHttp2() const noexcept { return core_->IsHttp2(); }
  [[nodiscard]] std::size_t ActiveCount() const noexcept { return core_->ActiveCount(); }
  [[nodiscard]] std::size_t ParkedCount() const noexcept { return parked_.Count(); }
  [[nodiscard]] const OriginPool<>& Pool() const noexcept { return pool_; }
  [[nodiscard]] Result<void> UseHttp2() noexcept { return core_->UseHttp2(); }
  void SetStreamHook(cares::Delegate<void(RequestId, const Http2Event&)> hook) noexcept {
    stream_hook_ = hook;
    core_->SetStreamHook(hook);
  }
  [[nodiscard]] Result<RequestId> Submit(Request request, ResponseCallback callback, detail::Deadline deadline) noexcept {
    return SubmitWithPolicy(std::move(request), std::move(callback), deadline);
  }
  [[nodiscard]] Result<RequestId> Submit(Request request, ResponseCallback callback) noexcept {
    return Submit(std::move(request), std::move(callback), detail::After(config_.default_timeout_ms));
  }
  [[nodiscard]] Result<void> Feed(std::span<const std::uint8_t> bytes) noexcept {
    PublicationScope publish(*this);
    return core_->Feed(bytes);
  }
  [[nodiscard]] Result<bool> OnEof() noexcept {
    PublicationScope publish(*this);
    return core_->OnEof();
  }
  [[nodiscard]] auto PendingOutput() const noexcept { return core_->PendingOutput(); }
  [[nodiscard]] Result<void> ConsumeOutput(std::size_t count) noexcept {
    PublicationScope publish(*this);
    return core_->ConsumeOutput(count);
  }
  [[nodiscard]] bool Cancel(RequestId id) noexcept {
    PublicationScope publish(*this);
    const bool canceled = core_->Cancel(id);
    if (canceled && stream_ && !core_->IsHttp2()) stream_->Close();
    return canceled;
  }
  void Tick(std::chrono::steady_clock::time_point now) noexcept {
    PublicationScope publish(*this);
    core_->Tick(now);
    if (stream_ && !core_->IsHttp2() && !core_->Reusable()) stream_->Close();
  }
  void Tick() noexcept { Tick(std::chrono::steady_clock::now()); }
  template <typename Transport>
  [[nodiscard]] Result<void> DriveOnce(Transport& transport, std::uint32_t timeout_ms = 2000) noexcept {
    PublicationScope publish(*this);
    core_->Tick();
    if (timeout_ms == 0) return {};
    auto deadline = detail::After(timeout_ms);
    if (const auto request_deadline = core_->NextDeadline(); request_deadline && *request_deadline < deadline)
      deadline = *request_deadline;
    while (!core_->PendingOutput().empty()) {
      const auto output = core_->PendingOutput();
      if (auto wrote = transport.WriteAll(output, detail::Remaining(deadline)); !wrote) return wrote;
      if (auto consumed = core_->ConsumeOutput(output.size()); !consumed) return consumed;
    }
    if (core_->ActiveCount() == 0) return {};
    std::array<std::uint8_t, 32768> bytes{};
    auto read = transport.ReadSome(bytes, detail::Remaining(deadline));
    if (!read) {
      if (read.error() == Error::Timeout()) {
        core_->Tick();
        return {};
      }
      return std::unexpected(read.error());
    }
    if (*read == 0) {
      auto eof = core_->OnEof();
      if (!eof) return std::unexpected(eof.error());
      if (*eof) return {};
      return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    }
    auto fed = core_->Feed(std::span(bytes).first(*read));
    if (!fed) {
      while (!core_->PendingOutput().empty()) {
        const auto output = core_->PendingOutput();
        if (!transport.WriteAll(output, detail::Remaining(deadline))) break;
        if (!core_->ConsumeOutput(output.size())) break;
      }
    }
    return fed;
  }
  [[nodiscard]] Result<void> DriveOnce(std::uint32_t timeout_ms = 2000) noexcept {
    PublicationScope publish(*this);
    if (!stream_) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
    auto drove = DriveOnce(*stream_, timeout_ms);
    if (!drove) {
      core_->CancelAll(drove.error());
      stream_->Close();
    } else if (!core_->IsHttp2() && !core_->Reusable())
      stream_->Close();
    return drove;
  }
  [[nodiscard]] Result<void> ResolveAndConnect(std::string_view host_port, std::uint16_t default_port,
                                               cares::Resolver<>& resolver, std::uint32_t timeout_ms) noexcept {
    if (!proactor_) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
    resolver_ = &resolver;
    auto parsed = cares::ParseEndpoint(host_port, default_port);
    if (!parsed) return std::unexpected(Error::InvalidArgument());
    const bool tls = parsed->scheme == cares::EndpointScheme::Https || parsed->scheme == cares::EndpointScheme::Wss ||
                     parsed->scheme == cares::EndpointScheme::Grpcs;
    std::string address = tls ? "https://" : "http://";
    if (parsed->is_ipv6_bracketed) address.append("[");
    address.append(parsed->host);
    if (parsed->is_ipv6_bracketed) address.append("]");
    address.append(":" + std::to_string(parsed->port));
    auto uri = Uri::Parse(address);
    if (!uri) return std::unexpected(uri.error());
    return ConnectUri(*uri, detail::After(timeout_ms));
  }
  [[nodiscard]] Result<void> Connect(const Uri& uri, std::optional<std::uint32_t> timeout_ms = std::nullopt) noexcept {
    return ConnectUri(uri, detail::After(timeout_ms.value_or(config_.default_timeout_ms)));
  }
  [[nodiscard]] Result<Response> ExchangeOverPipe(const Request& request, MemoryPipe& pipe) noexcept {
    PublicationScope publish(*this);
    return ExchangePipe(request, pipe, false);
  }
  [[nodiscard]] Result<Response> ExchangeH2OverPipe(const Request& request, MemoryPipe& pipe) noexcept {
    PublicationScope publish(*this);
    return ExchangePipe(request, pipe, true);
  }
  [[nodiscard]] Result<Response> Execute(const Request& original,
                                         std::optional<std::uint32_t> timeout_ms = std::nullopt) noexcept {
    PublicationScope publish(*this);
    if (executing_ || exchange_) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
    const std::uint32_t effective_timeout_ms = timeout_ms.value_or(config_.default_timeout_ms);
    if (!proactor_) {
      const auto deadline = detail::After(effective_timeout_ms);
      auto proactor = uring::Proactor::Create();
      if (!proactor)
        return std::unexpected(Error::UringFailed(static_cast<std::int32_t>(std::to_underlying(proactor.error()))));
      auto resolver = cares::Resolver<>::FromSystem(*proactor);
      if (!resolver) return std::unexpected(Error::DnsFailed(resolver.error().raw_code));
      std::optional<Result<Response>> response{};
      {
        HttpClient client(*proactor, *resolver, config_, detail::PrivateRingRoute());
        response.emplace(client.Execute(original, detail::Remaining(deadline)));
        [[maybe_unused]] const auto stopped = client.Shutdown(detail::Remaining(deadline));
        client.CloseConnection();
        if (client.ParkedCount() != 0) {
          detail::DrainParkedOnProactor(
              *proactor, &*resolver, +[](const void* p) noexcept { return static_cast<const HttpClient*>(p)->ParkedCount(); },
              &client);
        }
      }
      return std::move(*response);
    }
    struct Guard {
      bool& flag;
      explicit Guard(bool& value) noexcept : flag(value) { flag = true; }
      ~Guard() { flag = false; }
    } guard(executing_);
    const auto deadline = detail::After(effective_timeout_ms);
    Request request = original;
    const std::string original_host(original.uri.Host());
    for (std::uint32_t redirects = 0;; ++redirects) {
      if (detail::Remaining(deadline) == 0) return std::unexpected(Error::Timeout());
      const std::string_view tls_name =
          (!config_.tls_server_name.empty() && AsciiEqualsIgnoreCase(request.uri.Host(), original_host))
              ? std::string_view(config_.tls_server_name)
              : request.uri.Host();
      if (auto connected = ConnectUri(request.uri, deadline, tls_name); !connected) return std::unexpected(connected.error());
      if (auto began = BeginExchange(request, deadline); !began) return std::unexpected(began.error());
      while (!exchange_result_) {
        if (auto drove = DriveOnce(detail::Remaining(deadline)); !drove) {
          exchange_.reset();
          exchange_result_.reset();
          return std::unexpected(drove.error());
        }
      }
      auto response = TakeExchange();
      if (!response) return response;
      const auto status = response->status.AsU16();
      const bool redirect = status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
      const auto location = response->headers.Get("location");
      if (!config_.follow_redirects || config_.max_redirects == 0 || !redirect || !location) return response;
      if (redirects >= config_.max_redirects) {
        return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kTooManyRedirects));
      }
      auto uri = request.uri.ResolveRedirect(*location);
      if (!uri) return std::unexpected(uri.error());
      if (request.uri.IsTls() && !uri->IsTls()) {
        return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInsecureRedirect));
      }
      if (OriginKey::FromUri(request.uri) != OriginKey::FromUri(*uri)) {
        static_cast<void>(request.headers.Remove("authorization"));
        static_cast<void>(request.headers.Remove("cookie"));
        static_cast<void>(request.headers.Remove("proxy-authorization"));
      }
      const bool rewrite_to_get = (status == 303 && request.method != Method::kGet && request.method != Method::kHead) ||
                                  ((status == 301 || status == 302) && request.method == Method::kPost);
      if (rewrite_to_get) {
        request.method = Method::kGet;
        request.body = Bytes{};
        request.trailers = {};
        static_cast<void>(request.headers.Remove("content-length"));
        static_cast<void>(request.headers.Remove("transfer-encoding"));
        static_cast<void>(request.headers.Remove("content-type"));
      }
      static_cast<void>(request.headers.Remove("host"));
      request.uri = std::move(*uri);
    }
  }
  [[nodiscard]] Result<void> Shutdown(std::uint32_t timeout_ms = 2000) noexcept {
    PublicationScope publish(*this);
    Result<void> notified;
    if (stream_) notified = stream_->SendCloseNotify(timeout_ms);
    CloseConnection();
    return notified;
  }
  void CloseConnection() noexcept {
    PublicationScope publish(*this);
    if (core_) core_->CancelAll();
    if (stream_) stream_->Close();
    stream_.reset();
    pool_.RemoveConnection(connection_id_);
    origin_.reset();
  }
};
}  // namespace nexora
