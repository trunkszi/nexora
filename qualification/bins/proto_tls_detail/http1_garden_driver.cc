// Runs HTTP/1.1 framing vectors and round trips through the server and client codecs.
//
// Each line of the input file is one command:
//   request ID WIRE                 decode a request, with the wire image in hexadecimal digits
//   response ID WIRE METHOD EOF     decode the response to a METHOD request, then end the connection if EOF is 1
//   round_trip NAME                 encode a message with one codec and decode it with the other
// Every vector arrives twice: in one piece and byte by byte. Each delivery prints one line with the observed result.
#include <cstdio>
#include <memory>
#include <nexora/http1/http1_codec.hpp>
#include <string>

#include "proto_tls_detail/line_io.hpp"

namespace {

using namespace nexora;
using namespace nexora::qual;
[[nodiscard]] std::string_view Name(Http1KeepAlive value) {
  switch (value) {
    case Http1KeepAlive::kClose:
      return "close";
    case Http1KeepAlive::kKeepAlive:
      return "keep_alive";
    case Http1KeepAlive::kUpgrade:
      return "upgrade";
  }
  return "unknown";
}

/** Feeds the wire image in pieces. The result counts every byte that the message used, not only those of the last piece. */
template <typename Decode>
[[nodiscard]] auto Deliver(ByteView wire, std::size_t piece, std::size_t& used, Decode decode) {
  used = 0;
  while (true) {
    const auto input = wire.subspan(used, std::min(piece, wire.size() - used));
    auto result = decode(input);
    if (result && *result) used += (*result)->consumed;
    if (!result || *result) return result;
    used += input.size();
    if (used == wire.size()) return result;
  }
}

template <typename Message>
void Print(std::string_view id, const Result<std::optional<Http1Decoded<Message>>>& result, std::size_t remaining,
           const std::string& start_line) {
  const auto name = std::string(id);
  if (!result) {
    std::printf("%s reject %s\n", name.c_str(), AsWord(result.error()).c_str());
  } else if (!*result) {
    std::printf("%s incomplete\n", name.c_str());
  } else {
    const auto& decoded = **result;
    std::printf("%s accept %zu %zu %s %zu %s\n", name.c_str(), decoded.message.body.Size(), remaining,
                Name(decoded.keep_alive).data(), decoded.message.trailers.Size(), start_line.c_str());
  }
}

void RunRequest(std::string_view id, ByteView wire, std::size_t piece) {
  const auto codec = std::make_unique<Http1ServerCodec<>>();
  std::size_t used = 0;
  const auto result = Deliver(wire, piece, used, [&](ByteView input) { return codec->DecodeRequest(input); });
  std::string start_line;
  if (result && *result) {
    const auto& request = (*result)->message;
    for (const auto part :
         {MethodAsStr(request.method), request.uri.AsStr(), request.uri.Authority(), request.uri.PathAndQuery()})
      start_line += (start_line.empty() ? "" : " ") + std::string(part);
  }
  Print(id, result, wire.size() - used, start_line);
}

void RunResponse(std::string_view id, ByteView wire, std::size_t piece, Method method, bool eof) {
  const auto codec = std::make_unique<Http1ClientCodec<>>();
  std::size_t used = 0;
  auto result = Deliver(wire, piece, used, [&](ByteView input) { return codec->DecodeResponse(input, method); });
  if (eof && result && !*result) result = codec->FinishEof();
  const auto start_line = result && *result ? std::to_string((*result)->message.status.AsU16()) : std::string();
  Print(id, result, wire.size() - used, start_line);
}

[[nodiscard]] Bytes Body(std::string_view text) { return Bytes::CopyFromString(text); }

constexpr std::string_view kBody = "abc";
constexpr std::string_view kTrailer = "x-checksum";
constexpr std::string_view kTrailerValue = "900150983cd24fb0";

template <typename Message>
[[nodiscard]] bool HasTrailer(const Message& message) {
  return message.trailers.Size() == 1 && message.trailers.Get(kTrailer) == kTrailerValue;
}

template <typename Message>
[[nodiscard]] bool MakeChunked(Message& message) {
  message.body = Body(kBody);
  return message.SetHeader("transfer-encoding", "chunked") && message.trailers.Add(kTrailer, kTrailerValue);
}

/** Encodes a response with the server codec and decodes it with the client codec. */
[[nodiscard]] std::optional<Response> Transfer(const Response& response, Method method) {
  const auto server = std::make_unique<Http1ServerCodec<>>();
  const auto client = std::make_unique<Http1ClientCodec<>>();
  const auto wire = server->EncodeResponse(response, method);
  if (!wire) return std::nullopt;
  auto decoded = client->DecodeResponse(wire->ReadableSpan(), method);
  if (!decoded || !*decoded || (*decoded)->consumed != wire->Size()) return std::nullopt;
  return std::move((*decoded)->message);
}

[[nodiscard]] bool HeadResponseWithLength() {
  Response response{StatusCode{StatusCode::kOk}};
  if (!response.SetHeader("content-length", "5")) return false;
  const auto received = Transfer(response, Method::kHead);
  return received && received->body.Empty() && received->headers.Get("content-length") == "5";
}

[[nodiscard]] bool ChunkedRequestTrailers() {
  auto request = Request::Build(Method::kPost, "http://localhost/upload");
  if (!request || !MakeChunked(*request)) return false;
  const auto client = std::make_unique<Http1ClientCodec<>>();
  const auto server = std::make_unique<Http1ServerCodec<>>();
  const auto wire = client->EncodeRequest(*request);
  if (!wire) return false;
  const auto decoded = server->DecodeRequest(wire->ReadableSpan());
  return decoded && *decoded && (*decoded)->consumed == wire->Size() && (*decoded)->message.method == Method::kPost &&
         (*decoded)->message.uri.Path() == "/upload" && (*decoded)->message.body.AsStringView() == kBody &&
         HasTrailer((*decoded)->message);
}

[[nodiscard]] bool ChunkedResponseTrailers() {
  Response response{StatusCode{StatusCode::kOk}};
  if (!MakeChunked(response)) return false;
  const auto received = Transfer(response, Method::kGet);
  return received && received->body.AsStringView() == kBody && HasTrailer(*received);
}

/** The server codec always states a length. So the wire image is a literal, and the decoded message makes the round trip. */
[[nodiscard]] bool CloseDelimitedResponse() {
  const auto client = std::make_unique<Http1ClientCodec<>>();
  const auto pending = client->DecodeResponse(AsBytes("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nabc"));
  if (!pending || *pending) return false;
  const auto ended = client->FinishEof();
  if (!ended || !*ended || (*ended)->keep_alive != Http1KeepAlive::kClose) return false;
  const auto received = Transfer((*ended)->message, Method::kGet);
  return (*ended)->message.body.AsStringView() == kBody && received && received->body.AsStringView() == kBody &&
         received->headers.Get("connection") == "close";
}

[[nodiscard]] bool RunRoundTrip(std::string_view name) {
  bool passed = false;
  if (name == "head_response_with_length") {
    passed = HeadResponseWithLength();
  } else if (name == "chunked_request_trailers") {
    passed = ChunkedRequestTrailers();
  } else if (name == "chunked_response_trailers") {
    passed = ChunkedResponseTrailers();
  } else if (name == "close_delimited_response") {
    passed = CloseDelimitedResponse();
  } else {
    return false;
  }
  std::printf("%s %s\n", std::string(name).c_str(), passed ? "ok" : "mismatch");
  return true;
}

[[nodiscard]] bool RunCommand(std::string_view line) {
  const auto words = Words(line);
  if (words[0] == "round_trip" && words.size() == 2) return RunRoundTrip(words[1]);
  const bool request = words[0] == "request" && words.size() == 3;
  if (!request && (words[0] != "response" || words.size() != 5)) return false;
  const auto wire = FromHex(words[2]);
  if (!wire || wire->empty()) return false;
  const auto method = request ? Result<Method>(Method::kGet) : ParseMethod(words[3]);
  if (!method) return false;
  for (const std::size_t piece : {wire->size(), std::size_t{1}}) {
    if (request) {
      RunRequest(words[1], AsBytes(*wire), piece);
    } else {
      RunResponse(words[1], AsBytes(*wire), piece, *method, words[4] == "1");
    }
  }
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) return 2;
  std::ifstream input(argv[1]);
  bool any = false;
  for (std::string line; std::getline(input, line); any = true) {
    if (RunCommand(line)) continue;
    std::fprintf(stderr, "invalid command: %.80s\n", line.c_str());
    return 2;
  }
  return any && std::fflush(stdout) == 0 ? 0 : 2;
}
