// An HTTP/2 origin on one connection. It answers every complete request with a short body.
#pragma once

#include <map>
#include <memory>
#include <nexora/http2/connection.hpp>
#include <vector>

#include "proto_tls_detail/loopback.hpp"

namespace nexora::qual {

/** Defects that the negative controls inject. They change the input of this driver, never the library. */
enum class H2Mutant : std::uint8_t { kNone, kAcceptZeroWindowUpdate, kUnboundedContinuation };

/** Hides the frames that one mutant tolerates from the connection, which would refuse them. */
class H2FrameFilter {
 public:
  explicit H2FrameFilter(H2Mutant mutant) noexcept : mutant_(mutant) {}

  [[nodiscard]] ByteView Pass(ByteView input) {
    if (mutant_ == H2Mutant::kNone) return input;
    held_.append_range(input);
    passed_.clear();
    std::size_t used = 0;
    while (true) {
      const auto rest = ByteView(held_).subspan(used);
      const auto size = NextUnit(rest);
      if (size == 0 || size > rest.size()) break;
      if (!preface_done_ || !IsTolerated(rest.first(size))) passed_.append_range(rest.first(size));
      preface_done_ = true;
      used += size;
    }
    held_.erase(held_.begin(), held_.begin() + static_cast<std::ptrdiff_t>(used));
    return passed_;
  }

 private:
  /** The size of the connection preface or of the next frame. Zero means that its header is incomplete. */
  [[nodiscard]] std::size_t NextUnit(ByteView rest) const noexcept {
    if (!preface_done_) return kHttp2ClientPreface.size();
    if (rest.size() < kHttp2FrameHeaderSize) return 0;
    const auto length = std::size_t{rest[0]} << 16U | std::size_t{rest[1]} << 8U | std::size_t{rest[2]};
    // The connection refuses an oversized frame when it sees the header.
    return kHttp2FrameHeaderSize + (length > kHttp2DefaultMaxFrameSize ? 0 : length);
  }

  [[nodiscard]] bool IsTolerated(ByteView frame) const noexcept {
    const auto type = static_cast<Http2FrameType>(frame[3]);
    if (mutant_ == H2Mutant::kUnboundedContinuation)
      return type == Http2FrameType::kContinuation && (frame[4] & std::to_underlying(Http2FrameFlags::kEndHeaders)) == 0;
    const auto payload = frame.subspan(kHttp2FrameHeaderSize);
    return type == Http2FrameType::kWindowUpdate && payload.size() == 4 &&
           std::ranges::all_of(payload, [](std::uint8_t byte) { return byte == 0; });
  }

  H2Mutant mutant_;
  bool preface_done_{false};
  std::vector<std::uint8_t> held_{};
  std::vector<std::uint8_t> passed_{};
};

class H2Origin {
 public:
  static constexpr std::string_view kBody = "nexora qualification\n";
  static constexpr int kIdleMs = 30'000;
  static constexpr int kWriteMs = 5'000;

  H2Origin(Socket socket, H2Mutant mutant)
      : socket_(std::move(socket)), filter_(mutant), connection_(std::make_unique<Http2Connection>(Http2Role::kServer)) {}

  void Run() {
    if (!connection_->InitiateHandshake() || !Flush()) return;
    std::array<std::uint8_t, 16'384> buffer{};
    while (true) {
      const auto count = socket_.Read(buffer, kIdleMs);
      if (!count || *count == 0) return;
      if (!Ingest(filter_.Pass(std::span(buffer).first(*count)))) break;
    }
    // A connection error leaves a GOAWAY frame behind.
    if (Flush()) socket_.Finish();
  }

 private:
  [[nodiscard]] bool Ingest(ByteView input) {
    while (true) {
      const auto read = connection_->FeedBytes(input);
      if (!read.Ok()) return false;
      input = input.subspan(read.Consumed());
      while (auto event = connection_->PollEvent()) {
        Handle(*event);
        if (!Flush()) return false;
      }
      if (!SendBodies()) return false;
      if (!read.Paused() && input.empty()) return true;
    }
  }

  void Handle(const Http2Event& event) {
    switch (event.kind) {
      case Http2Event::Kind::kMessageComplete:
        // A stream that the peer has reset in the meantime refuses its response.
        if (connection_->SubmitResponseHeaders(event.stream_id, StatusCode{StatusCode::kOk}, {}, false))
          unsent_.emplace(event.stream_id, AsBytes(kBody));
        return;
      case Http2Event::Kind::kData:
        connection_->ReplenishConnectionWindow();
        if (!event.end_stream && event.flow_control_bytes != 0)
          static_cast<void>(connection_->SubmitWindowUpdate(event.stream_id, event.flow_control_bytes));
        return;
      case Http2Event::Kind::kStreamReset:
        unsent_.erase(event.stream_id);
        return;
      default:
        return;
    }
  }

  /** Sends what flow control allows. The rest waits for the next WINDOW_UPDATE or SETTINGS frame. */
  [[nodiscard]] bool SendBodies() {
    for (auto entry = unsent_.begin(); entry != unsent_.end();) {
      const auto accepted = connection_->SubmitData(entry->first, entry->second, true);
      if (accepted) entry->second = entry->second.subspan(*accepted);
      entry = !accepted || entry->second.empty() ? unsent_.erase(entry) : std::next(entry);
      if (!Flush()) return false;
    }
    return Flush();
  }

  [[nodiscard]] bool Flush() {
    const auto output = connection_->PendingOutput();
    if (!socket_.WriteAll(output, kWriteMs)) return false;
    connection_->ConsumeOutput(output.size());
    return true;
  }

  Socket socket_;
  H2FrameFilter filter_;
  std::unique_ptr<Http2Connection> connection_;
  std::map<std::uint32_t, ByteView> unsent_{};
};

}  // namespace nexora::qual
