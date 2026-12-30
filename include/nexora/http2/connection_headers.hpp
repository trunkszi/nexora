/** @file @brief HTTP/2 header-block admission after HPACK decode. */
#pragma once

#include <algorithm>
#include <cstring>
#include <nexora/http2/connection.hpp>

namespace nexora {

inline Result<StatusCode> Http2Connection::ParseStatus(std::string_view text) noexcept {
  if (text.size() != 3) {
    return Err<StatusCode>(ProtoErrorCode::kHttp2ProtocolError);
  }
  std::uint16_t value = 0;
  for (const char ch : text) {
    if (ch < '0' || ch > '9') {
      return Err<StatusCode>(ProtoErrorCode::kHttp2ProtocolError);
    }
    value = static_cast<std::uint16_t>(value * 10U + static_cast<unsigned>(ch - '0'));
  }
  auto status = StatusCode::FromU16(value);
  if (!status) {
    return Err<StatusCode>(ProtoErrorCode::kHttp2ProtocolError);
  }
  return *status;
}

inline Result<void> Http2Connection::StreamFail(Stream& slot, Http2ErrorCode code) noexcept {
  // A peer can force the same stream churn without ever sending RST_STREAM.
  if (auto charged = ChargeReset(); !charged) return charged;
  if (auto reset = WriteRst(slot.id, code); !reset) return PeerFail(ProtoErrorCode::kBufferOverflow);
  slot.MarkRstSent();
  Http2Event event;
  event.kind = Http2Event::Kind::kStreamReset;
  event.stream_id = slot.id;
  event.error_code = code;
  return PushEvent(std::move(event));
}

inline Result<Http2ErrorCode> Http2Connection::ApplyHeaders(Stream& slot, Http2Event& event,
                                                            std::span<const HeaderField> fields,
                                                            bool end_stream) const noexcept {
  const bool trailers = slot.GotHeaders();
  if (trailers && (!end_stream || slot.GotTrailers() || slot.EndedIn())) {
    return Http2ErrorCode::kProtocolError;
  }
  const bool request = !trailers && role_ == Http2Role::kServer;
  const bool response = !trailers && role_ == Http2Role::kClient;

  event.kind = trailers ? Http2Event::Kind::kTrailers : Http2Event::Kind::kHeaders;
  event.end_stream = end_stream;
  bool regular = false;
  bool saw_method = false;
  bool saw_scheme = false;
  bool saw_path = false;
  bool saw_status = false;
  bool saw_authority = false;
  bool saw_host = false;
  bool saw_length = false;
  std::uint64_t length_value = 0;
  std::uint64_t listed = 0;
  for (const auto& field : fields) {
    listed += field.name.size() + field.value.size() + 32U;
    if (listed > local_.max_header_list_size) return Http2ErrorCode::kEnhanceYourCalm;
    const std::string_view name = field.name;
    const std::string_view value = field.value;
    if (!IsValidHeaderValue(value) || Http2ValueBoundary(value)) {
      return Http2ErrorCode::kProtocolError;
    }
    if (name.starts_with(':')) {
      if (trailers || regular) {
        return Http2ErrorCode::kProtocolError;
      }
      if (name == ":status") {
        if (request || saw_status) {
          return Http2ErrorCode::kProtocolError;
        }
        auto status = ParseStatus(value);
        if (!status) {
          return Http2ErrorCode::kProtocolError;
        }
        event.status = *status;
        saw_status = true;
      } else if (name == ":method" || name == ":scheme" || name == ":path" || name == ":authority") {
        if (response) {
          return Http2ErrorCode::kProtocolError;
        }
        if (name == ":method") {
          if (saw_method) {
            return Http2ErrorCode::kProtocolError;
          }
          auto method = ParseMethod(value);
          if (!method) {
            return Http2ErrorCode::kProtocolError;
          }
          event.method = *method;
          saw_method = true;
        } else if (name == ":path") {
          if (saw_path) {
            return Http2ErrorCode::kProtocolError;
          }
          if (!event.path.Assign(value)) {
            return Http2ErrorCode::kEnhanceYourCalm;
          }
          saw_path = true;
        } else if (name == ":scheme") {
          if (saw_scheme) {
            return Http2ErrorCode::kProtocolError;
          }
          if (!event.scheme.Assign(value)) {
            return Http2ErrorCode::kEnhanceYourCalm;
          }
          saw_scheme = true;
        } else if (saw_authority) {
          return Http2ErrorCode::kProtocolError;
        } else {
          if (!event.authority.Assign(value)) {
            return Http2ErrorCode::kEnhanceYourCalm;
          }
          saw_authority = true;
        }
      } else {
        return Http2ErrorCode::kProtocolError;
      }
    } else {
      regular = true;
      if (!IsValidHttp2HeaderName(name, false) || ConnectionSpecific(name, value)) {
        return Http2ErrorCode::kProtocolError;
      }
      if (request && name == "host") {
        if (saw_host || value.empty() || (saw_authority && !AsciiEqualsIgnoreCase(event.authority, value)))
          return Http2ErrorCode::kProtocolError;
        saw_host = true;
      }
      if (name == "content-length") {
        if (trailers || saw_length) {
          return Http2ErrorCode::kProtocolError;
        }
        auto parsed = ParseContentLength(value);
        if (!parsed) {
          return Http2ErrorCode::kProtocolError;
        }
        length_value = *parsed;
        saw_length = true;
      }
      if (auto added = event.headers.Add(name, value); !added) {
        if (added.error().SysErrno() == ENOMEM) return std::unexpected(added.error());
        return Http2ErrorCode::kEnhanceYourCalm;
      }
    }
  }
  if (request &&
      (!saw_method || (event.method == Method::kConnect ? (!saw_authority || event.authority.empty() || saw_scheme || saw_path)
                                                        : (!saw_scheme || event.scheme.empty() || !saw_path)))) {
    return Http2ErrorCode::kProtocolError;
  }
  if (request && saw_path && event.path.empty() && (event.scheme == "http" || event.scheme == "https")) {
    return Http2ErrorCode::kProtocolError;
  }
  if (response && !saw_status) {
    return Http2ErrorCode::kProtocolError;
  }
  if (saw_status && event.status.AsU16() == StatusCode::kSwitchingProtocols) {
    return Http2ErrorCode::kProtocolError;
  }
  const bool informational = saw_status && event.status.IsInformational();
  if (informational && end_stream) {
    return Http2ErrorCode::kProtocolError;
  }
  if (!trailers) {
    if (saw_status) {
      slot.status = event.status;
    }
    if (!informational) {
      if (saw_method) {
        slot.method = event.method;
      }
      if (saw_path) {
        slot.path = event.path;
      }
      if (saw_scheme) {
        slot.scheme = event.scheme;
      }
      if (saw_authority) {
        slot.authority = event.authority;
      }
      if (saw_length) {
        slot.content_length = length_value;
        slot.MarkLength();
      }
      slot.MarkGotHeaders();
    }
    const auto code = slot.status.AsU16();
    if (role_ == Http2Role::kClient && (code == 204 || code == 304) && slot.data_bytes != 0) {
      return Http2ErrorCode::kProtocolError;
    }
    if (saw_length && end_stream && !OmitsBody(slot) && length_value != slot.data_bytes) {
      return Http2ErrorCode::kProtocolError;
    }
  } else {
    if (slot.HasLength() && !OmitsBody(slot) && slot.data_bytes != slot.content_length) {
      return Http2ErrorCode::kProtocolError;
    }
    slot.MarkGotTrailers();
  }
  return Http2ErrorCode::kNoError;
}

// Under backpressure a valid new request must still reach application-level admission.
// A trial decoder leaves the shared table untouched if the frame needs to wait.
[[gnu::cold, gnu::noinline]] inline Result<bool> Http2Connection::CanAdmitWithoutReset(
    const Http2FrameHeader& header, std::span<const std::uint8_t> payload) const noexcept {
  if (role_ != Http2Role::kServer || !PeerStream(header.stream_id) || header.stream_id <= last_peer_ ||
      (goaway_sent_ && header.stream_id > goaway_last_sent_) || CountActive(false) >= local_.max_concurrent_streams ||
      !CanAllocate() || header.Has(Http2FrameFlags::kPadded) || header.Has(Http2FrameFlags::kPriorityFlag) ||
      payload.size() > rx_block_.size())
    return false;
  auto trial = decoder_;
  auto count = trial.Decode(payload, *rx_fields_);
  if (!count) {
    if (count.error().SysErrno() == ENOMEM) return std::unexpected(count.error());
    return false;
  }
  Stream slot{};
  auto event = Fill(slot);
  auto applied = ApplyHeaders(slot, event, std::span(*rx_fields_).first(*count), header.Has(Http2FrameFlags::kEndStream));
  if (!applied) return std::unexpected(applied.error());
  return *applied == Http2ErrorCode::kNoError;
}

inline Result<void> Http2Connection::OnHeaders(Stream& slot, std::span<const HeaderField> fields, bool end_stream) noexcept {
  auto event = Fill(slot);
  const auto error = ApplyHeaders(slot, event, fields, end_stream);
  if (!error) return std::unexpected(error.error());
  if (*error != Http2ErrorCode::kNoError) return StreamFail(slot, *error);
  if (auto pushed = PushEvent(std::move(event)); !pushed) {
    return pushed;
  }
  if (!end_stream) {
    return {};
  }
  if (auto done = PushComplete(slot); !done) {
    return done;
  }
  RemoteEnd(slot);
  return {};
}

inline Result<void> Http2Connection::FinishHeaders(std::uint32_t stream_id, bool end_stream) noexcept {
  auto count = decoder_.DecodeBlock(std::span<const std::uint8_t>(rx_block_.data(), rx_len_), *rx_fields_);
  rx_len_ = 0;
  const bool drop = drop_after_decode_;
  const bool refuse = refuse_rst_;
  drop_after_decode_ = false;
  refuse_rst_ = false;
  if (!count) {
    if (count.error().SysErrno() == ENOMEM) return std::unexpected(count.error());
    return PeerFail(ProtoErrorCode::kHttp2CompressionError);
  }
  if (drop) {
    return {};
  }
  if (refuse) {
    if (auto wrote = WriteRst(stream_id, Http2ErrorCode::kRefusedStream); !wrote) {
      return wrote;
    }
    if (auto* slot = Allocate(stream_id)) {
      slot->MarkRstSent();
    } else {
      RememberReset(stream_id);
    }
    return {};
  }
  auto* slot = Find(stream_id);
  if (slot == nullptr) {
    return PeerFail(ProtoErrorCode::kHttp2ProtocolError);
  }
  if (*count > rx_fields_->size()) return StreamFail(*slot, Http2ErrorCode::kEnhanceYourCalm);
  const auto fields = std::span<const HeaderField>(rx_fields_->data(), *count);
  return OnHeaders(*slot, fields, end_stream);
}

inline Result<void> Http2Connection::BufferHeader(std::uint32_t stream_id, std::span<const std::uint8_t> fragment, bool first,
                                                  bool end_stream, bool end_headers) noexcept {
  if (first) {
    cont_stream_ = stream_id;
    cont_end_ = end_stream;
    continuations_ = 0;
    empty_cont_ = 0;
  } else if (!cont_open_ || stream_id != cont_stream_) {
    return PeerFail(ProtoErrorCode::kHttp2ProtocolError);
  } else if (++continuations_ > 64) {
    return PeerFailHttp2(Http2ErrorCode::kEnhanceYourCalm);
  } else if (fragment.empty()) {
    if (++empty_cont_ >= 2) {
      return PeerFailHttp2(Http2ErrorCode::kEnhanceYourCalm);
    }
  } else {
    empty_cont_ = 0;
  }
  if (rx_len_ + fragment.size() > rx_block_.size()) {
    return PeerFail(ProtoErrorCode::kBufferOverflow);
  }
  if (!fragment.empty()) {
    std::memcpy(rx_block_.data() + rx_len_, fragment.data(), fragment.size());
    rx_len_ += fragment.size();
  }
  cont_open_ = !end_headers;
  if (!end_headers) {
    return {};
  }
  cont_open_ = false;
  return FinishHeaders(stream_id, cont_end_);
}

inline Result<void> Http2Connection::AdmitHeaders(std::uint32_t stream_id, std::span<const std::uint8_t> fragment,
                                                  bool end_stream, bool end_headers) noexcept {
  if (stream_id == 0) {
    return PeerFail(ProtoErrorCode::kHttp2ProtocolError);
  }
  if (auto* slot = Find(stream_id); slot != nullptr) {
    if (slot->RstSent()) {
      drop_after_decode_ = true;
      return BufferHeader(stream_id, fragment, true, end_stream, end_headers);
    }
    if (slot->EndedIn() || slot->Phase() == StreamPhase::kClosed) {
      return PeerFail(ProtoErrorCode::kHttp2StreamClosed);
    }
    return BufferHeader(stream_id, fragment, true, end_stream, end_headers);
  }
  if (EvictedReset(stream_id)) {
    drop_after_decode_ = true;
    return BufferHeader(stream_id, fragment, true, end_stream, end_headers);
  }
  if (KnownClosed(stream_id) || (PeerStream(stream_id) && stream_id <= last_peer_))
    return PeerFail(ProtoErrorCode::kHttp2StreamClosed);
  if (role_ != Http2Role::kServer || !PeerStream(stream_id)) {
    return PeerFail(ProtoErrorCode::kHttp2ProtocolError);
  }
  last_peer_ = stream_id;
  const bool above_goaway = goaway_sent_ && stream_id > goaway_last_sent_;
  const bool crowded = CountActive(false) >= local_.max_concurrent_streams || !CanAllocate();
  Stream* slot = (above_goaway || crowded) ? nullptr : Allocate(stream_id);
  if (slot != nullptr) {
    slot->SetPhase(StreamPhase::kOpen);
  } else {
    refuse_rst_ = true;
  }
  return BufferHeader(stream_id, fragment, true, end_stream, end_headers);
}

}  // namespace nexora
