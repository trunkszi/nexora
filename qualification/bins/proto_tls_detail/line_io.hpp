// The text protocol between the runners and the drivers: one record on each line, with binary data in hexadecimal digits.
#pragma once

#include <cstdint>
#include <fstream>
#include <iterator>
#include <nexora/error/runtime_error.hpp>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace nexora::qual {

using ByteView = std::span<const std::uint8_t>;

[[nodiscard]] inline ByteView AsBytes(std::string_view text) noexcept {
  return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

[[nodiscard]] inline std::string_view AsText(ByteView bytes) noexcept {
  return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

[[nodiscard]] inline std::string ToHex(ByteView bytes) {
  constexpr std::string_view digits = "0123456789abcdef";
  std::string text;
  text.reserve(2 * bytes.size());
  for (const auto byte : bytes) {
    text += digits[byte >> 4U];
    text += digits[byte & 15U];
  }
  return text;
}

[[nodiscard]] inline std::optional<std::string> FromHex(std::string_view text) {
  const auto digit = [](char c) -> unsigned {
    if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a') + 10U;
    return 16U;
  };
  if (text.size() % 2 != 0) return std::nullopt;
  std::string bytes;
  bytes.reserve(text.size() / 2);
  for (std::size_t i = 0; i < text.size(); i += 2) {
    const auto high = digit(text[i]);
    const auto low = digit(text[i + 1]);
    if (high > 15U || low > 15U) return std::nullopt;
    bytes += static_cast<char>(high * 16U + low);
  }
  return bytes;
}

/** Splits a record at single spaces. An empty word is a valid value, for example an empty header field. */
[[nodiscard]] inline std::vector<std::string_view> Words(std::string_view line) {
  std::vector<std::string_view> words;
  while (true) {
    const auto space = line.find(' ');
    words.push_back(line.substr(0, space));
    if (space == std::string_view::npos) return words;
    line.remove_prefix(space + 1);
  }
}

[[nodiscard]] inline std::optional<std::string> ReadFile(std::string_view path) {
  std::ifstream stream{std::string(path), std::ios::binary};
  if (!stream) return std::nullopt;
  return std::string(std::istreambuf_iterator<char>(stream), {});
}

/** A message as one word of a record. */
[[nodiscard]] inline std::string AsWord(std::string_view message) {
  std::string word(message);
  for (auto& c : word)
    if (c == ' ') c = '_';
  return word;
}

[[nodiscard]] inline std::string AsWord(const Error& error) { return AsWord(error.Message()); }

}  // namespace nexora::qual
