// Parses the first line as a URI, and applies the other lines to a header map and to a simple model of one.
#include <memory>
#include <nexora/http/headers.hpp>
#include <nexora/http/message.hpp>
#include <nexora/http/uri.hpp>

#include "fuzz_input.hpp"

namespace {
using fuzz::Require;

void RequireStable(const nexora::Uri& uri) {
  const auto again = nexora::Uri::Parse(uri.AsStr());
  Require(again && *again == uri, "a parsed URI changes when it is parsed again");
  Require(again->Host() == uri.Host() && again->Port() == uri.Port() && again->PathAndQuery() == uri.PathAndQuery(),
          "a URI component changes when the URI is parsed again");
}

void CheckUri(std::string_view line) {
  static_cast<void>(nexora::ParseMethod(line));
  const auto space = line.find(' ');
  const auto location = space == line.npos ? std::string_view() : line.substr(space + 1);
  const auto uri = nexora::Uri::Parse(line.substr(0, space));
  if (uri) RequireStable(*uri);
  const auto resolved = (uri ? *uri : nexora::Uri()).ResolveRedirect(location);
  if (resolved) RequireStable(*resolved);
}

[[nodiscard]] std::string Lower(std::string_view text) {
  std::string lower(text);
  for (auto& c : lower)
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  return lower;
}

/// The order and the content that a header map must have.
class Model {
  std::vector<std::pair<std::string, std::string>> fields_;

 public:
  void Add(std::string_view name, std::string_view value) { fields_.emplace_back(Lower(name), value); }
  void Set(std::string_view name, std::string_view value) {
    const auto key = Lower(name);
    const auto first = std::ranges::find(fields_, key, &std::pair<std::string, std::string>::first);
    if (first == fields_.end()) return Add(name, value);
    first->second = value;
    fields_.erase(std::remove_if(first + 1, fields_.end(), [&](const auto& field) { return field.first == key; }),
                  fields_.end());
  }
  void Remove(std::string_view name) {
    std::erase_if(fields_, [key = Lower(name)](const auto& field) { return field.first == key; });
  }
  void RequireEqual(const nexora::Headers<>& headers) const {
    std::size_t bytes = 0;
    Require(headers.Size() == fields_.size(), "the header map has another number of fields");
    for (std::size_t i = 0; i < fields_.size(); ++i) {
      const auto& field = headers.Fields()[i];
      Require(field.name.View() == fields_[i].first && field.value.View() == fields_[i].second, "a header field differs");
      bytes += fields_[i].first.size() + fields_[i].second.size();
    }
    Require(headers.ByteSize() == bytes, "the header map reports another size");
  }
};

/// Each line starts with an action, followed by a name and a value with a colon between them.
void ApplyHeaders(std::string_view text) {
  const auto headers = std::make_unique<nexora::Headers<>>();
  Model model;
  while (!text.empty()) {
    const auto line = text.substr(0, text.find('\n'));
    text.remove_prefix(std::min(text.size(), line.size() + 1));
    if (line.empty()) continue;
    const auto field = line.substr(1);
    const auto name = field.substr(0, field.find(':'));
    const auto value = field.substr(std::min(field.size(), name.size() + 1));
    switch (line.front()) {
      case '+':
        if (headers->Add(name, value)) model.Add(name, value);
        break;
      case '=':
        if (headers->Set(name, value)) model.Set(name, value);
        break;
      case '-':
        static_cast<void>(headers->Remove(name));
        model.Remove(name);
        break;
      default:
        static_cast<void>(headers->GetAll(name));
    }
    model.RequireEqual(*headers);
  }
  static_cast<void>(headers->ContentLength());
  static_cast<void>(headers->IsChunked());
  const auto clone = headers->TryClone();
  Require(clone && *clone == *headers, "a clone differs from its source");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  const auto line = text.substr(0, text.find('\n'));
  CheckUri(line);
  ApplyHeaders(text.substr(std::min(text.size(), line.size() + 1)));
  return 0;
}
