// A WebSocket endpoint that moves bytes between a blocking socket and the production codec.
#pragma once

#include <deque>
#include <memory>
#include <nexora/http1/http1_codec.hpp>
#include <nexora/websocket/codec.hpp>
#include <nexora/websocket/handshake.hpp>
#include <string>
#include <vector>

#include "proto_tls_detail/loopback.hpp"

namespace nexora::qual {

/** The largest message of the Autobahn cases. */
inline constexpr std::size_t kMaxMessage = std::size_t{16} << 20U;
/** The codec returns encoded frames by value, so one call needs several message buffers on the stack. */
inline constexpr std::size_t kWebSocketStack = std::size_t{256} << 20U;

/**
 * The defect that the negative control injects. It relabels text messages as binary in front of the codec, so the codec
 * has no reason to check their encoding. The echo gets the text label back.
 */
class UncheckedText {
 public:
  void Relabel(std::span<std::uint8_t> input) {
    while (!input.empty()) {
      if (payload_left_ != 0) {
        const auto skip = std::min<std::uint64_t>(payload_left_, input.size());
        payload_left_ -= skip;
        input = input.subspan(static_cast<std::size_t>(skip));
        continue;
      }
      if (header_.empty()) {
        const auto opcode = static_cast<WebSocketOpcode>(input[0] & 15U);
        const bool text = opcode == WebSocketOpcode::kText;
        if (text || opcode == WebSocketOpcode::kBinary) is_text_.push_back(text);
        if (text) input[0] ^= kTextToBinary;
      }
      header_.push_back(input[0]);
      input = input.subspan(1);
      FinishHeader();
    }
  }

  void Restore(std::span<std::uint8_t> frame) {
    if (is_text_.front()) frame[0] ^= kTextToBinary;
    is_text_.pop_front();
  }

 private:
  static constexpr std::uint8_t kTextToBinary = 3;

  void FinishHeader() {
    if (header_.size() < 2) return;
    const auto length = std::size_t{header_[1]} & 127U;
    const std::size_t extended = length == 126 ? 2 : length == 127 ? 8 : 0;
    const std::size_t mask = (header_[1] & 128U) != 0 ? 4 : 0;
    if (header_.size() < 2 + extended + mask) return;
    payload_left_ = extended == 0 ? length : 0;
    for (std::size_t i = 0; i < extended; ++i) payload_left_ = payload_left_ << 8U | header_[2 + i];
    header_.clear();
  }

  std::vector<std::uint8_t> header_{};
  std::uint64_t payload_left_{0};
  std::deque<bool> is_text_{};
};

class WebSocketEndpoint {
 public:
  static constexpr int kIdleMs = 120'000;
  static constexpr int kWriteMs = 10'000;

  WebSocketEndpoint(Socket socket, WebSocketRole role) : socket_(std::move(socket)), role_(role) {}

  [[nodiscard]] bool AcceptUpgrade() {
    const auto codec = std::make_unique<Http1ServerCodec<>>();
    const auto request = ReadHead([&](ByteView input) { return codec->DecodeRequest(input); });
    if (!request) return false;
    const auto key = WebSocketHandshake::ValidateUpgradeRequest(request->message);
    if (!key) return false;
    const auto response = WebSocketHandshake::BuildUpgradeResponse(key->View());
    if (!response) return false;
    const auto wire = codec->EncodeResponse(*response);
    return wire && socket_.WriteAll(wire->ReadableSpan(), kWriteMs);
  }

  [[nodiscard]] bool RequestUpgrade(const std::string& url, std::uint64_t seed) {
    const auto uri = Uri::Parse(url);
    const auto key = WebSocketHandshake::GenerateKey(seed);
    if (!uri || !key) return false;
    const auto request = WebSocketHandshake::BuildUpgradeRequest(*uri, key->View());
    if (!request) return false;
    const auto codec = std::make_unique<Http1ClientCodec<>>();
    const auto wire = codec->EncodeRequest(*request);
    if (!wire || !socket_.WriteAll(wire->ReadableSpan(), kWriteMs)) return false;
    const auto response = ReadHead([&](ByteView input) { return codec->DecodeResponse(input); });
    return response && WebSocketHandshake::ValidateUpgradeResponse(response->message, key->View(), &request->headers);
  }

  void InjectUncheckedText() { unchecked_.emplace(); }

  /**
   * Passes each data message to the callback until the connection ends. Returns whether the closing handshake completed.
   * The codec answers pings and protocol errors itself.
   */
  template <typename OnMessage>
  [[nodiscard]] bool Run(OnMessage on_message) {
    std::vector<std::uint8_t> buffer(65'536);
    auto input = std::span(early_);
    while (true) {
      if (unchecked_) unchecked_->Relabel(input);
      while (!input.empty()) {
        const auto decoded = codec_->DecodeMessage(input);
        if (!FlushControl()) return false;
        if (!decoded) {
          End();
          return false;
        }
        input = input.subspan(decoded->consumed);
        if (!decoded->message) continue;
        const auto kind = decoded->message->kind;
        if (kind == WebSocketMessageKind::kClose) return AnswerClose(*decoded->message);
        const bool data = kind == WebSocketMessageKind::kText || kind == WebSocketMessageKind::kBinary;
        if (data && !on_message(*decoded->message)) return false;
      }
      const auto count = socket_.Read(buffer, kIdleMs);
      if (!count || *count == 0) return false;
      input = std::span(buffer).first(*count);
    }
  }

  [[nodiscard]] bool Echo(const WebSocketMessage& message) {
    auto frame = codec_->EncodeMessage(message);
    if (!frame) return false;
    if (!unchecked_) return socket_.WriteAll(frame->ReadableSpan(), kWriteMs);
    std::vector<std::uint8_t> bytes(std::from_range, frame->ReadableSpan());
    unchecked_->Restore(bytes);
    return socket_.WriteAll(bytes, kWriteMs);
  }

 private:
  /** Bytes behind the head already belong to the WebSocket stream. */
  template <typename Decode>
  [[nodiscard]] auto ReadHead(Decode decode) -> std::remove_cvref_t<decltype(*decode(ByteView{}))> {
    std::array<std::uint8_t, 4096> chunk{};
    while (true) {
      const auto count = socket_.Read(chunk, kIdleMs);
      if (!count || *count == 0) return std::nullopt;
      const auto input = std::span(chunk).first(*count);
      auto decoded = decode(input);
      if (!decoded) return std::nullopt;
      if (!*decoded) continue;
      early_.assign_range(input.subspan((*decoded)->consumed));
      return std::move(*decoded);
    }
  }

  [[nodiscard]] bool FlushControl() {
    const auto pending = codec_->PendingControl();
    const bool sent = pending.empty() || socket_.WriteAll(pending, kWriteMs);
    codec_->ClearPendingControl();
    return sent;
  }

  [[nodiscard]] bool AnswerClose(const WebSocketMessage& close) {
    const auto frame =
        codec_->EncodeMessage({.kind = WebSocketMessageKind::kClose, .payload = {}, .close_code = close.close_code});
    const bool sent = frame && socket_.WriteAll(frame->ReadableSpan(), kWriteMs);
    End();
    return sent;
  }

  /** RFC 6455 section 7.1.1 lets the server close the TCP connection first. */
  void End() const {
    if (role_ == WebSocketRole::kServer) {
      socket_.Finish();
    } else {
      socket_.AwaitEnd();
    }
  }

  Socket socket_;
  WebSocketRole role_;
  std::unique_ptr<WebSocketCodec<kMaxMessage>> codec_{std::make_unique<WebSocketCodec<kMaxMessage>>(role_)};
  std::vector<std::uint8_t> early_{};
  std::optional<UncheckedText> unchecked_{};
};

}  // namespace nexora::qual
