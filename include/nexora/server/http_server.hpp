#pragma once
#include <algorithm>
#include <array>
#include <cerrno>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <nexora/error/runtime_error.hpp>
#include <nexora/http1/http1_codec.hpp>
#include <nexora/http2/connection.hpp>
#include <nexora/server/detail/http_server_helpers.hpp>
#include <nexora/server/listener.hpp>
#include <nexora/server/service.hpp>
#include <nexora/server/ws_server.hpp>
#include <nexora/socket/memory_pipe.hpp>
#include <nexora/transport/secure_stream.hpp>
#include <optional>
#include <span>
#include <string>
#include <utility>

namespace nexora {
struct ServerConfig {
  std::size_t max_inflight{64};
  std::size_t max_body_size{16384};
  bool allow_http2{true};
  Http2Settings http2{};

  [[nodiscard]] constexpr uarch::inplace_vector<AlpnProtocol, 2> PreferredAlpn() const noexcept {
    uarch::inplace_vector<AlpnProtocol, 2> protocols{};
    if (allow_http2) protocols.unchecked_push_back(AlpnProtocol::kHttp2);
    protocols.unchecked_push_back(AlpnProtocol::kHttp11);
    return protocols;
  }
};

class HttpServer {
  enum class Protocol : std::uint8_t { kSniff, kHttp1, kHttp2, kWebSocket, kClosed };
  struct Work {
    std::uint32_t stream{0};
    std::uint32_t unreplenished{0};
    Version version{Version::kHttp11};
    Method method{Method::kGet};
    HeaderText<128, 65535> target{};
    std::optional<Request> request{};
    std::size_t received{0};
    std::optional<ServerRequestHandle> handle{};
    std::optional<ServerReply> reply{};
    std::size_t sent{0};
    uarch::BitWord<detail::ServerWorkSpec> flags{};
  };
  ServerConfig config_{};
  HttpService service_{};
  ResponseChannel responses_{};
  Protocol protocol_{Protocol::kSniff};
  Http1ServerCodec<> http1_{};
  std::unique_ptr<Http2Connection> http2_{};
  std::optional<WebSocketServerSession> websocket_{};
  cares::Delegate<Result<void>(std::string_view, WebSocketServerSession&, WebSocketMessage)> ws_handler_{};
  HeaderText<128, 65535> websocket_path_{};
  cares::Delegate<bool(std::string_view)> ws_route_{};
  std::array<std::uint8_t, 32768> read_buffer_{};
  BytesMut<65536> input_{};
  BytesMut<65536> output_{};
  std::unique_ptr<std::array<Work, 64>> work_{new (std::nothrow) std::array<Work, 64>{}};
  uarch::Bitmap64 occupied_{};
  std::array<std::uint32_t, 64> order_{};
  std::uint32_t order_head_{0};
  std::uint32_t order_count_{0};
  uarch::BitWord<detail::ServerDriveSpec> flags_{};
  std::optional<cares::Endpoint> peer_{};
  Scheme default_scheme_{Scheme::kHttp};
  bool* destroyed_flag_{nullptr};

  [[nodiscard]] bool IsClosed(const bool& destroyed) const noexcept {
    if (destroyed) return true;
    const auto* self = this;
    // Barrier prevents Clang/LLVM from speculatively loading protocol_ before checking destroyed on a freed server.
    asm volatile("" : "+r"(self) : : "memory");
    return self->protocol_ == Protocol::kClosed;
  }

  [[nodiscard]] std::unique_ptr<Http2Connection> MakeHttp2() const noexcept {
    Http2Limits limits{};
    limits.max_coalesced_body_bytes = std::max<std::size_t>(262144uz, config_.max_body_size);
    return std::unique_ptr<Http2Connection>(new (std::nothrow) Http2Connection(Http2Role::kServer, config_.http2, limits));
  }
  [[nodiscard]] std::optional<std::uint32_t> FindStream(std::uint32_t stream) const noexcept {
    auto bits = occupied_;
    while (const auto slot = bits.pop_lowest_one())
      if ((*work_)[*slot].stream == stream) return slot;
    return std::nullopt;
  }
  void Release(std::uint32_t slot) noexcept {
    if ((*work_)[slot].handle) responses_.Complete(*(*work_)[slot].handle);
    (*work_)[slot] = Work{};
    occupied_ = occupied_.clear(slot);
  }
  void ResetStream(std::uint32_t stream_id, Http2ErrorCode code) noexcept {
    if (http2_) {
      if (!http2_->SubmitRstStream(stream_id, code)) {
        flags_ = flags_.with<^^detail::ServerDriveSpec::stop_reading>(true).with<^^detail::ServerDriveSpec::close_when_flushed>(
            true);
      }
    }
  }
  void ReplenishWindows(bool force_conn = false) noexcept {
    if (!http2_) return;
    http2_->ReplenishConnectionWindow(force_conn);
    const std::uint32_t stream_threshold = std::max<std::uint32_t>(1U, config_.http2.initial_window_size / 2U);
    auto bits = occupied_;
    while (const auto slot = bits.pop_lowest_one()) {
      auto& w = (*work_)[*slot];
      if (w.stream != 0 && w.unreplenished >= stream_threshold) {
        if (http2_->SubmitWindowUpdate(w.stream, w.unreplenished)) w.unreplenished = 0;
      }
    }
  }
  [[nodiscard]] Result<std::uint32_t> Allocate(std::uint32_t stream) noexcept {
    if (occupied_.count() >= config_.max_inflight) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kPoolExhausted));
    const auto slot = occupied_.lowest_zero();
    if (!slot) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kPoolExhausted));
    occupied_ = occupied_.set(*slot);
    (*work_)[*slot].stream = stream;
    return *slot;
  }
  [[nodiscard]] Result<void> Dispatch(std::uint32_t slot) noexcept {
    auto& work = (*work_)[slot];
    auto responder = responses_.Open(work.stream);
    if (!responder) return std::unexpected(responder.error());
    work.handle = responder->Handle();
    RequestContext context{};
    context.target = work.target;
    context.peer = peer_;
    context.version = work.version;
    context.stream_id = work.stream;
    context.request_id = work.handle->Raw();
    // NOLINTNEXTLINE(performance-move-const-arg) -- stock clang-tidy lacks <meta> for WorkSlot Request move.
    auto request = std::move(*work.request);
    work.request.reset();
    return service_.Call(context, std::move(request), std::move(*responder));
  }
  [[nodiscard]] Result<void> UpgradeWebSocket(const Request& request, const bool& destroyed) noexcept {
    if (order_count_ != 0) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
    const auto target = request.uri.PathAndQuery();
    if (auto r = websocket_path_.TryAssign(target.substr(0, target.find('?'))); !r) return r;
    bool allowed = static_cast<bool>(ws_handler_);
    if (allowed && ws_route_) {
      allowed = ws_route_(websocket_path_);
      if (IsClosed(destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    }
    if (!allowed) {
      auto rejected = Response::WithStatus(StatusCode{404});
      if (auto set = rejected.headers.Set("connection", "close"); !set) return set;
      flags_ =
          flags_.with<^^detail::ServerDriveSpec::stop_reading>(true).with<^^detail::ServerDriveSpec::close_when_flushed>(true);
      auto encoded = http1_.EncodeResponse(rejected);
      if (!encoded) return std::unexpected(encoded.error());
      return output_.Append(encoded->ReadableSpan());
    }
    auto accepted = websocket_.emplace().AcceptUpgrade(request);
    if (!accepted) {
      websocket_.reset();
      return std::unexpected(accepted.error());
    }
    auto encoded = http1_.EncodeResponse(*accepted);
    if (!encoded) {
      websocket_.reset();
      return std::unexpected(encoded.error());
    }
    if (auto appended = output_.Append(encoded->ReadableSpan()); !appended) {
      websocket_.reset();
      return appended;
    }
    protocol_ = Protocol::kWebSocket;
    auto fed = websocket_->Feed(input_.ReadableSpan());
    if (fed) input_.Clear();
    return fed;
  }
  [[nodiscard]] Result<void> ReadHttp1(const bool& destroyed) noexcept {
    while (!flags_.test<^^detail::ServerDriveSpec::stop_reading>() && occupied_.count() < config_.max_inflight &&
           !input_.Empty()) {
      auto decoded = http1_.DecodeRequest(input_.ReadableSpan(), default_scheme_);
      if (!decoded) return std::unexpected(decoded.error());
      if (!*decoded) {
        input_.Clear();
        break;
      }
      input_.Consume((**decoded).consumed);
      auto& request = (**decoded).message;
      if (request.body.Size() > config_.max_body_size) return std::unexpected(Error::BufferOverflow());
      if ((**decoded).keep_alive == Http1KeepAlive::kUpgrade) {
        return UpgradeWebSocket(request, destroyed);
      }
      auto slot = Allocate(0);
      if (!slot) return std::unexpected(slot.error());
      auto& work = (*work_)[*slot];
      const bool closing = (**decoded).keep_alive == Http1KeepAlive::kClose;
      work.flags = work.flags.with<^^detail::ServerWorkSpec::close_after>(closing);
      flags_ = flags_.with<^^detail::ServerDriveSpec::stop_reading>(closing || request.method == Method::kConnect);
      work.version = request.version;
      work.method = request.method;
      if (auto r = work.target.TryAssign(request.uri.PathAndQuery()); !r) {
        Release(*slot);
        return r;
      }
      work.request.emplace(std::move(request));
      const auto tail = uarch::arithmetic::divisor_u32<64>().rem(order_head_ + order_count_);
      order_[tail] = *slot;
      ++order_count_;
      const auto dispatched = Dispatch(*slot);
      if (IsClosed(destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
      if (!dispatched) {
        // Abandoning the one-shot responder queues a fallback before Call returns.
        if (auto flushed = FlushReplies(); !flushed) return flushed;
        return dispatched;
      }
    }
    return {};
  }
  [[nodiscard]] Result<void> ReadHttp2(const bool& destroyed) noexcept {
    while (auto event = http2_->PollEvent()) {
      if (event->kind == Http2Event::Kind::kHeaders) {
        auto request = detail::BuildValidatedHttp2Request(*event);
        if (!request) {
          if (request.error() != Error::FromProto(ProtoErrorCode::kHttp2ProtocolError)) return std::unexpected(request.error());
          ResetStream(event->stream_id, Http2ErrorCode::kProtocolError);
          continue;
        }
        auto slot = Allocate(event->stream_id);
        if (!slot) {
          ResetStream(event->stream_id, Http2ErrorCode::kRefusedStream);
          continue;
        }
        if (auto r = (*work_)[*slot].target.TryAssign(event->path); !r) {
          Release(*slot);
          return r;
        }
        (*work_)[*slot].method = event->method;
        (*work_)[*slot].version = Version::kHttp2;
        (*work_)[*slot].request.emplace(std::move(*request));
      } else if (event->kind == Http2Event::Kind::kData) {
        if (const auto slot = FindStream(event->stream_id)) {
          auto& work = (*work_)[*slot];
          if (event->data.size() > config_.max_body_size - work.received) {
            Release(*slot);
            ResetStream(event->stream_id, Http2ErrorCode::kCancel);
            ReplenishWindows(true);
            continue;
          }
          work.received += event->data.size();
          if (!event->end_stream)
            work.unreplenished =
                uarch::saturating_add(work.unreplenished, static_cast<std::uint32_t>(event->FlowControlBytes()));
          else
            work.unreplenished = 0;
        }
        ReplenishWindows();
      } else if (event->kind == Http2Event::Kind::kTrailers) {
        if (const auto slot = FindStream(event->stream_id); slot && (*work_)[*slot].request)
          (*work_)[*slot].request->trailers = std::move(event->headers);
      } else if (event->kind == Http2Event::Kind::kStreamReset) {
        if (const auto slot = FindStream(event->stream_id)) Release(*slot);
        ReplenishWindows(true);
      } else if (event->kind == Http2Event::Kind::kMessageComplete) {
        const auto slot = FindStream(event->stream_id);
        if (!slot || !(*work_)[*slot].request) continue;
        if (event->data.size() > config_.max_body_size) {
          Release(*slot);
          ResetStream(event->stream_id, Http2ErrorCode::kCancel);
          ReplenishWindows(true);
          continue;
        }
        auto copy = Bytes::TryCopyFromSlice(event->data);
        if (!copy) {
          Release(*slot);
          return std::unexpected(copy.error());
        }
        (*work_)[*slot].request->body = std::move(*copy);
        const auto dispatched = Dispatch(*slot);
        if (IsClosed(destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
        if (!dispatched) {
          Release(*slot);
          ResetStream(event->stream_id, Http2ErrorCode::kInternalError);
        }
      }
    }
    return {};
  }
  [[nodiscard]] Result<void> FlushReplies() noexcept {
    while (auto reply = responses_.Poll()) {
      auto bits = occupied_;
      bool found = false;
      while (const auto slot = bits.pop_lowest_one()) {
        if ((*work_)[*slot].handle == reply->handle) {
          (*work_)[*slot].reply.emplace(std::move(*reply));
          found = true;
          break;
        }
      }
      if (!found) responses_.Complete(reply->handle);
    }
    if (protocol_ == Protocol::kHttp1) {
      while (output_.Empty() && order_count_ != 0) {
        const auto slot = order_[order_head_];
        auto& work = (*work_)[slot];
        if (!work.reply) break;
        auto& resp = work.reply->response;
        // A one-shot response cannot leave the client waiting for a final status.
        if (resp.status.IsInformational() && resp.status.AsU16() != StatusCode::kSwitchingProtocols)
          resp = Response::WithStatus(StatusCode{500});
        if (resp.version != Version::kHttp10) resp.version = work.version;
        const bool handler_close =
            detail::HasHeaderTokenIgnoreCase(resp.headers, "connection", "close") ||
            (resp.version == Version::kHttp10 && !detail::HasHeaderTokenIgnoreCase(resp.headers, "connection", "keep-alive"));
        const bool closing =
            work.flags.test<^^detail::ServerWorkSpec::close_after>() || handler_close || work.method == Method::kConnect;
        if (closing) {
          if (auto set = resp.headers.Set("connection", "close"); !set) return set;
        }
        auto encoded = http1_.EncodeResponse(resp, work.method);
        if (!encoded) return std::unexpected(encoded.error());
        if (auto appended = output_.Append(encoded->ReadableSpan()); !appended) return appended;
        if (closing) {
          flags_ =
              flags_.with<^^detail::ServerDriveSpec::stop_reading>(true).with<^^detail::ServerDriveSpec::close_when_flushed>(
                  true);
        }
        // Once the wire closes, no later pipelined responder can publish.
        do {
          Release(order_[order_head_]);
          order_head_ = uarch::arithmetic::divisor_u32<64>().rem(order_head_ + 1);
          --order_count_;
        } while (closing && order_count_ != 0);
      }
    } else if (protocol_ == Protocol::kHttp2) {
      ReplenishWindows();
      auto bits = occupied_;
      while (const auto slot = bits.pop_lowest_one()) {
        auto& work = (*work_)[*slot];
        if (!work.reply) continue;
        auto& response = work.reply->response;
        const auto status_code = response.status.AsU16();
        // HTTP/2 forbids 101 and a one-shot responder cannot finish with an interim status.
        if (status_code < 200) {
          const auto sid = work.stream;
          Release(*slot);
          ResetStream(sid, Http2ErrorCode::kInternalError);
          continue;
        }
        const bool omit_body = detail::ResponseOmitsBody(work.method, response.status);
        const std::span<const std::uint8_t> body = omit_body ? std::span<const std::uint8_t>{} : response.body.Span();
        if (!work.flags.test<^^detail::ServerWorkSpec::headers_sent>()) {
          const bool ended = body.empty() && response.trailers.Empty();
          auto headers = http2_->SubmitResponseHeaders(work.stream, response.status, response.headers, ended);
          if (!headers) {
            if (headers.error().SysErrno() == ENOMEM) return std::unexpected(headers.error());
            if (!HandleH2SubmitError(*slot, headers.error())) break;
            continue;
          }
          work.flags = work.flags.with<^^detail::ServerWorkSpec::headers_sent>(true);
          if (ended) {
            Release(*slot);
            continue;
          }
        }
        while (work.sent < body.size()) {
          auto sent = http2_->SubmitData(work.stream, body.subspan(work.sent), response.trailers.Empty());
          if (!sent) {
            if (sent.error().SysErrno() == ENOMEM) return std::unexpected(sent.error());
            if (!HandleH2SubmitError(*slot, sent.error())) return {};
            break;
          }
          if (*sent == 0) break;
          work.sent += *sent;
        }
        if (!occupied_.test(*slot) || work.sent < body.size()) continue;
        if (!response.trailers.Empty()) {
          auto trailers = http2_->SubmitTrailers(work.stream, response.trailers);
          if (!trailers) {
            if (trailers.error().SysErrno() == ENOMEM) return std::unexpected(trailers.error());
            if (!HandleH2SubmitError(*slot, trailers.error())) break;
            continue;
          }
        }
        Release(*slot);
      }
    }
    return {};
  }
  [[nodiscard]] bool HandleH2SubmitError(std::uint32_t slot, Error err) noexcept {
    if (err == Error::BufferOverflow()) return false;
    const auto sid = (*work_)[slot].stream;
    Release(slot);
    if (err != Error::FromProto(ProtoErrorCode::kHttp2StreamClosed)) ResetStream(sid, Http2ErrorCode::kInternalError);
    return true;
  }

  template <typename Transport>
  void DrainBrokenOutput(Transport& transport, detail::Deadline deadline) noexcept {
    while (!PendingOutput().empty()) {
      const auto out = PendingOutput();
      if (!transport.WriteAll(out, detail::Remaining(deadline))) break;
      if (!output_.Empty()) {
        output_.Consume(out.size());
        if (protocol_ == Protocol::kHttp1 && !FlushReplies()) break;
      } else if (protocol_ == Protocol::kHttp2 && http2_)
        http2_->ConsumeOutput(out.size());
      else if (protocol_ == Protocol::kWebSocket && websocket_) {
        if (!websocket_->ConsumeOutput(out.size())) break;
      } else
        break;
    }
  }
  template <typename Transport>
  [[nodiscard]] Result<bool> FlushTransport(Transport& transport, detail::Deadline deadline, const bool& destroyed) noexcept {
    bool wrote = false;
    while (!PendingOutput().empty()) {
      const auto bytes = PendingOutput();
      if (auto sent = transport.WriteAll(bytes, detail::Remaining(deadline)); !sent) return std::unexpected(sent.error());
      if (auto consumed = ConsumeOutput(bytes.size()); !consumed) return std::unexpected(consumed.error());
      if (IsClosed(destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
      wrote = true;
    }
    return wrote;
  }

 public:
  explicit HttpServer(HttpService service = {}, ServerConfig config = {}) noexcept : config_(config), service_(service) {}
  HttpServer(const HttpServer&) = delete ("server owns response channels and sessions");
  HttpServer& operator=(const HttpServer&) = delete ("server owns response channels and sessions");
  ~HttpServer() noexcept {
    if (destroyed_flag_ != nullptr) *destroyed_flag_ = true;
    Close();
  }
  void SetPeer(std::optional<cares::Endpoint> peer) noexcept { peer_ = peer; }
  void SetDefaultScheme(Scheme scheme) noexcept { default_scheme_ = scheme; }
  [[nodiscard]] Scheme DefaultScheme() const noexcept { return default_scheme_; }
  [[nodiscard]] Result<void> SetNegotiatedAlpn(AlpnProtocol alpn) noexcept {
    if (!work_) return std::unexpected(Error::FromErrno(ENOMEM));
    if (protocol_ != Protocol::kSniff || !input_.Empty())
      return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
    if (alpn == AlpnProtocol::kHttp11)
      protocol_ = Protocol::kHttp1;
    else if (alpn == AlpnProtocol::kHttp2) {
      if (!config_.allow_http2) return std::unexpected(Error::FromProto(ProtoErrorCode::kHttp2ProtocolError));
      http2_ = MakeHttp2();
      if (!http2_) return std::unexpected(Error::FromErrno(ENOMEM));
      if (auto initiated = http2_->InitiateHandshake(); !initiated) return initiated;
      protocol_ = Protocol::kHttp2;
    }
    return {};
  }
  template <typename Adapter>
  void BindWebSocket(Adapter& adapter) noexcept {
    ws_handler_ = decltype(ws_handler_)::template bind<&Adapter::DispatchWebSocket>(adapter);
    if constexpr (requires {
                    { adapter.HasWebSocketRoute(std::string_view{}) } -> std::same_as<bool>;
                  })
      ws_route_ = decltype(ws_route_)::template bind<&Adapter::HasWebSocketRoute>(adapter);
  }
  [[nodiscard]] Result<void> Feed(std::span<const std::uint8_t> bytes) noexcept {
    if (!work_) return std::unexpected(Error::FromErrno(ENOMEM));
    if (protocol_ == Protocol::kClosed) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    if (protocol_ == Protocol::kWebSocket) {
      if (auto fed = websocket_->Feed(bytes); !fed) return fed;
      return PumpImpl({});
    }
    if (protocol_ == Protocol::kHttp2) return PumpImpl(bytes);
    if (auto appended = input_.Append(bytes); !appended) return appended;
    return PumpImpl({});
  }
  [[nodiscard]] Result<void> Pump() noexcept { return PumpImpl({}); }

 private:
  [[nodiscard]] Result<void> StepHttp2(const bool& destroyed) noexcept {
    if (IsClosed(destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    if (auto read = ReadHttp2(destroyed); !read) return read;
    if (IsClosed(destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    return FlushReplies();
  }
  [[nodiscard]] Result<void> PumpImpl(std::span<const std::uint8_t> h2_incoming) noexcept {
    if (!work_) return std::unexpected(Error::FromErrno(ENOMEM));
    if (config_.max_inflight == 0 || config_.max_inflight > 64) return std::unexpected(Error::InvalidArgument());
    if (protocol_ == Protocol::kClosed) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    if (flags_.test<^^detail::ServerDriveSpec::driving>())
      return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kInvalidState));
    detail::ServerLifetimeGuard life(destroyed_flag_);
    detail::ServerDriveGuard guard(flags_, life.destroyed);
    if (protocol_ == Protocol::kSniff && !input_.Empty()) {
      const auto bytes = input_.ReadableSpan();
      const auto prefix = std::min(bytes.size(), kHttp2ClientPreface.size());
      const bool h2_prefix =
          std::equal(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(prefix), kHttp2ClientPreface.begin());
      if (h2_prefix && bytes.size() < kHttp2ClientPreface.size()) return {};
      if (h2_prefix) {
        if (default_scheme_ == Scheme::kHttps || !config_.allow_http2)
          return std::unexpected(Error::FromProto(ProtoErrorCode::kHttp2ProtocolError));
        http2_ = MakeHttp2();
        if (!http2_) return std::unexpected(Error::FromErrno(ENOMEM));
        if (auto handshake = http2_->InitiateHandshake(); !handshake) return handshake;
        // DrainIngress consumes the already staged preface before new input.
        protocol_ = Protocol::kHttp2;
      } else
        protocol_ = Protocol::kHttp1;
    }
    if (protocol_ == Protocol::kHttp2) {
      return http2_->DrainIngress(input_, h2_incoming,
                                  [this, &destroyed = life.destroyed]() noexcept { return StepHttp2(destroyed); });
    }
    if (protocol_ == Protocol::kHttp1) {
      if (auto read = ReadHttp1(life.destroyed); !read) return read;
      if (IsClosed(life.destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    }
    if (protocol_ == Protocol::kWebSocket && ws_handler_) {
      for (;;) {
        auto message = websocket_->PollMessage();
        if (!message) return std::unexpected(message.error());
        if (!*message) break;
        const auto handled = ws_handler_(websocket_path_, *websocket_, std::move(**message));
        if (IsClosed(life.destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
        if (!handled) return handled;
      }
    }
    return FlushReplies();
  }

 public:
  [[nodiscard]] std::span<const std::uint8_t> PendingOutput() const noexcept {
    if (!output_.Empty()) return output_.ReadableSpan();
    if (protocol_ == Protocol::kHttp2) return http2_->PendingOutput();
    if (protocol_ == Protocol::kWebSocket) return websocket_->PendingOutput();
    return {};
  }
  [[nodiscard]] Result<void> ConsumeOutput(std::size_t bytes) noexcept {
    if (!work_) return std::unexpected(Error::FromErrno(ENOMEM));
    if (bytes > PendingOutput().size()) return std::unexpected(Error::InvalidArgument());
    if (!output_.Empty())
      output_.Consume(bytes);
    else if (protocol_ == Protocol::kHttp2)
      http2_->ConsumeOutput(bytes);
    else if (protocol_ == Protocol::kWebSocket) {
      if (auto consumed = websocket_->ConsumeOutput(bytes); !consumed) return consumed;
    }
    return Pump();
  }
  [[nodiscard]] WebSocketServerSession* WebSocket() noexcept { return websocket_ ? &*websocket_ : nullptr; }
  template <typename Transport>
  [[nodiscard]] Result<void> ServeOnce(Transport& transport, std::uint32_t timeout_ms = 2000) noexcept {
    if (!work_) return std::unexpected(Error::FromErrno(ENOMEM));
    detail::ServerLifetimeGuard life(destroyed_flag_);
    const auto deadline = detail::After(timeout_ms);
    if (auto pumped = Pump(); !pumped) {
      if (!IsClosed(life.destroyed)) DrainBrokenOutput(transport, deadline);
      return pumped;
    }
    if (IsClosed(life.destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    auto wrote = FlushTransport(transport, deadline, life.destroyed);
    if (!wrote) return std::unexpected(wrote.error());
    if (flags_.test<^^detail::ServerDriveSpec::close_when_flushed>())
      return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    if (*wrote) return {};
    auto read = transport.ReadSome(read_buffer_, detail::Remaining(deadline));
    if (!read) return std::unexpected(read.error());
    if (*read == 0) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    if (auto fed = Feed(std::span(read_buffer_).first(*read)); !fed) {
      if (!IsClosed(life.destroyed)) DrainBrokenOutput(transport, deadline);
      return fed;
    }
    if (IsClosed(life.destroyed)) return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    if (auto flushed = FlushTransport(transport, deadline, life.destroyed); !flushed) return std::unexpected(flushed.error());
    if (flags_.test<^^detail::ServerDriveSpec::close_when_flushed>())
      return std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
    return {};
  }
  [[nodiscard]] Result<void> ServeHttp1Once(MemoryPipe& pipe) noexcept { return ServeOnce(pipe); }
  [[nodiscard]] Result<void> ServeHttp2Once(MemoryPipe& pipe) noexcept { return ServeOnce(pipe); }
  // The caller owns the listening descriptor and chooses the connection lifetime.
  [[nodiscard]] Result<void> ListenAndServeLoopback(LoopbackListener& listener, std::size_t steps,
                                                    const TlsServerConfig* tls = nullptr,
                                                    std::uint32_t timeout_ms = 2000) noexcept {
    detail::ServerLifetimeGuard life(destroyed_flag_);
    auto proactor = uring::Proactor::Create();
    if (!proactor) return std::unexpected(Error::UringFailed(static_cast<std::int32_t>(std::to_underlying(proactor.error()))));
    Result<void> outcome{};
    {
      std::unique_ptr<SecureStream> connection(new (std::nothrow) SecureStream(*proactor));
      if (!connection) return std::unexpected(Error::FromErrno(ENOMEM));
      auto& stream = *connection;
      if (auto accepted = stream.Accept(listener.RawFd(), timeout_ms); !accepted)
        outcome = accepted;
      else {
        SetPeer(stream.Peer());
        if (tls) {
          SetDefaultScheme(Scheme::kHttps);
          if (auto secured = stream.StartServer(*tls, timeout_ms); !secured)
            outcome = secured;
          else if (auto selected = SetNegotiatedAlpn(stream.Alpn()); !selected)
            outcome = selected;
        }
        if (outcome) {
          const auto deadline = detail::After(timeout_ms);
          for (std::size_t step = 0; step < steps; ++step) {
            if (auto served = ServeOnce(stream, detail::Remaining(deadline)); !served) {
              outcome = served;
              break;
            }
            if (IsClosed(life.destroyed)) {
              outcome = std::unexpected(Error::FromRuntime(RuntimeErrorCode::kConnectionClosed));
              break;
            }
          }
        }
      }
      stream.Close();
      if (stream.ParkedCount() != 0) {
        detail::DrainParkedOnProactor(
            *proactor, nullptr, +[](const void* p) noexcept { return static_cast<const SecureStream*>(p)->ParkedCount(); },
            &stream);
      }
    }
    return outcome;
  }
  void Close() noexcept {
    protocol_ = Protocol::kClosed;
    default_scheme_ = Scheme::kHttp;
    responses_.Close();
    auto bits = occupied_;
    while (const auto slot = bits.pop_lowest_one()) Release(*slot);
    order_count_ = 0;
    input_.Clear();
    output_.Clear();
  }
};
}  // namespace nexora
