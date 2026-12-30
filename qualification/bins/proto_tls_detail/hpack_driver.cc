// Decodes HPACK blocks of other encoders and sends the same fields through the encoder and the decoder of the library.
//
// Each line of the input file is one command:
//   story                 start with new codecs
//   resize SIZE           change the table size of the encoder
//   field NAME VALUE      add a field to the next block, in hexadecimal digits
//   block WIRE            decode a foreign block, or skip that if WIRE is empty, and do the round trip
// Each block prints one line with the encoded round trip in hexadecimal digits and either "ok" or the mismatch.
#include <charconv>
#include <cstdio>
#include <memory>
#include <nexora/http2/hpack.hpp>
#include <string>
#include <utility>

#include "proto_tls_detail/line_io.hpp"

namespace {

using namespace nexora::qual;
using Field = std::pair<std::string, std::string>;

constexpr std::size_t kMaxFields = 128;
constexpr std::size_t kMaxBlock = 65'536;

class Story {
 public:
  [[nodiscard]] bool Resize(std::string_view text) {
    std::uint32_t size = 0;
    if (std::from_chars(text.data(), text.data() + text.size(), size).ptr != text.data() + text.size()) return false;
    encoder_.SetMaxTableSize(size);
    return true;
  }

  [[nodiscard]] bool AddField(std::string_view name, std::string_view value) {
    auto decoded_name = FromHex(name);
    auto decoded_value = FromHex(value);
    if (!decoded_name || !decoded_value) return false;
    expected_.emplace_back(std::move(*decoded_name), std::move(*decoded_value));
    return true;
  }

  [[nodiscard]] bool FinishBlock(std::string_view hex) {
    const auto foreign = FromHex(hex);
    if (!foreign) return false;
    std::string verdict = foreign->empty() ? "" : Compare(foreign_, AsBytes(*foreign));
    if (!verdict.empty()) verdict = "foreign_block:" + verdict;
    const auto block = Encode();
    if (!block) {
      verdict += "encoder:" + AsWord(block.error());
    } else if (const auto mismatch = Compare(own_, *block); !mismatch.empty()) {
      verdict += "round_trip:" + mismatch;
    }
    expected_.clear();
    std::printf("%s %s\n", block ? ToHex(*block).c_str() : "", verdict.empty() ? "ok" : verdict.c_str());
    return true;
  }

 private:
  [[nodiscard]] nexora::Result<std::vector<std::uint8_t>> Encode() {
    if (expected_.size() > kMaxFields) return std::unexpected(nexora::Error::BufferOverflow());
    for (std::size_t i = 0; i < expected_.size(); ++i) {
      if (auto name = fields_[i].name.TryAssign(expected_[i].first); !name) return std::unexpected(name.error());
      if (auto value = fields_[i].value.TryAssign(expected_[i].second); !value) return std::unexpected(value.error());
    }
    std::vector<std::uint8_t> block(kMaxBlock);
    const auto size = encoder_.Encode(std::span(fields_).first(expected_.size()), block);
    if (!size) return std::unexpected(size.error());
    block.resize(*size);
    return block;
  }

  /** Returns the difference to the expected fields, or an empty text. */
  [[nodiscard]] std::string Compare(nexora::HpackDecoder& decoder, ByteView block) {
    const auto count = decoder.Decode(block, fields_);
    if (!count) return AsWord(count.error());
    if (*count != expected_.size()) return "field_count";
    for (std::size_t i = 0; i < *count; ++i)
      if (fields_[i].name.View() != expected_[i].first || fields_[i].value.View() != expected_[i].second)
        return "field_" + std::to_string(i);
    return {};
  }

  nexora::HpackDecoder foreign_{};
  nexora::HpackEncoder encoder_{};
  nexora::HpackDecoder own_{};
  std::vector<nexora::HeaderField> fields_ = std::vector<nexora::HeaderField>(kMaxFields);
  std::vector<Field> expected_{};
};

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) return 2;
  std::ifstream input(argv[1]);
  std::unique_ptr<Story> story;
  for (std::string line; std::getline(input, line);) {
    const auto words = Words(line);
    bool valid = false;
    if (words[0] == "story" && words.size() == 1) {
      story = std::make_unique<Story>();
      valid = true;
    } else if (story && words.size() == 2) {
      valid = words[0] == "resize" ? story->Resize(words[1]) : words[0] == "block" && story->FinishBlock(words[1]);
    } else if (story && words.size() == 3 && words[0] == "field") {
      valid = story->AddField(words[1], words[2]);
    }
    if (!valid) {
      std::fprintf(stderr, "invalid command: %.80s\n", line.c_str());
      return 2;
    }
  }
  return story && std::fflush(stdout) == 0 ? 0 : 2;
}
