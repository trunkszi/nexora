// Validates certificate chains with the verifier that the production TLS client installs.
#pragma once

#include <cstdio>
#include <nexora/tls/tls_session.hpp>
#include <optional>
#include <string>

#include "proto_tls_detail/line_io.hpp"

namespace nexora::qual {

/** One chain. An absent time means now, and an absent depth means the limit of the library. */
struct ChainCase {
  std::string leaf{};
  std::string roots{};
  std::string intermediates{};
  std::string peer_name{};
  std::optional<std::int64_t> time{};
  std::optional<int> depth{};
};

/** AWS-LC defines codes for weak keys and digests, but it has no text for them. */
[[nodiscard]] inline std::string_view VerifyErrorText(int error) noexcept {
  switch (error) {
    case X509_V_OK:
      return "ok";
    case X509_V_ERR_EE_KEY_TOO_SMALL:
      return "leaf key too small";
    case X509_V_ERR_CA_KEY_TOO_SMALL:
      return "CA key too small";
    case X509_V_ERR_CA_MD_TOO_WEAK:
      return "signature digest too weak";
    default:
      return X509_verify_cert_error_string(error);
  }
}

/** Returns "ok" or the reason of the rejection. No value means that the check itself failed. */
[[nodiscard]] inline std::optional<std::string> VerifyChainCase(const ChainCase& test) {
  const auto raw_context = detail::MakeCtx(detail::VerifyMode::kPeer);
  if (!raw_context) return std::nullopt;
  const bssl::UniquePtr<SSL_CTX> context(*raw_context);
  if (!detail::ReplacePemTrust(context.get(), test.roots)) return "unusable trust anchor";
  // The peer sends its own certificate in front of the intermediates.
  const bssl::UniquePtr<STACK_OF(X509)> chain(sk_X509_new_null());
  if (!chain) return std::nullopt;
  const auto push = [&](X509* cert) noexcept { return bssl::PushToStack(chain.get(), bssl::UpRef(cert)); };
  if (!detail::ParseCertificates(test.leaf, push) || sk_X509_num(chain.get()) != 1 ||
      (!test.intermediates.empty() && !detail::ParseCertificates(test.intermediates, push))) {
    ERR_clear_error();
    return "unparsable certificate";
  }

  const bssl::UniquePtr<SSL> ssl(SSL_new(context.get()));
  if (!ssl) return std::nullopt;
  SSL_set_connect_state(ssl.get());
  auto* identity = SSL_get0_param(ssl.get());
  if (!test.peer_name.empty()) {
    const auto name = tls_detail::PrepareName(test.peer_name);
    if (!name) return "invalid peer name";
    if ((name->ip ? X509_VERIFY_PARAM_set1_ip_asc(identity, name->text.data())
                  : X509_VERIFY_PARAM_set1_host(identity, name->text.data(), name->len)) != 1)
      return std::nullopt;
  }

  // AWS-LC prepares the store context of a TLS client in the same way before it calls the verifier.
  const bssl::UniquePtr<X509_STORE_CTX> store(X509_STORE_CTX_new());
  if (!store ||
      X509_STORE_CTX_init(store.get(), SSL_CTX_get_cert_store(context.get()), sk_X509_value(chain.get(), 0), chain.get()) !=
          1 ||
      X509_STORE_CTX_set_ex_data(store.get(), SSL_get_ex_data_X509_STORE_CTX_idx(), ssl.get()) != 1 ||
      X509_STORE_CTX_set_default(store.get(), "ssl_server") != 1)
    return std::nullopt;
  auto* parameters = X509_STORE_CTX_get0_param(store.get());
  if (X509_VERIFY_PARAM_set1(parameters, identity) != 1) return std::nullopt;
  if (test.depth) X509_VERIFY_PARAM_set_depth(parameters, *test.depth);
  if (test.time) X509_VERIFY_PARAM_set_time_posix(parameters, *test.time);
  const bool accepted = detail::verify_detail::VerifyPeer(store.get(), nullptr) == 1;
  const int error = X509_STORE_CTX_get_error(store.get());
  ERR_clear_error();
  if (accepted != (error == X509_V_OK)) return std::nullopt;
  return std::string(VerifyErrorText(error));
}

/**
 * Each line of the file is one chain: ID TIME DEPTH NAME LEAF ROOTS INTERMEDIATES. The certificates are PEM text in
 * hexadecimal digits, and "-" stands for an absent value. Prints the identifier and the result of each chain.
 */
[[nodiscard]] inline int VerifyChains(std::string_view path) {
  std::ifstream input{std::string(path)};
  bool any = false;
  for (std::string line; std::getline(input, line); any = true) {
    const auto words = Words(line);
    const auto id = std::string(words[0]);
    std::optional<std::string> verdict;
    if (words.size() == 7) {
      auto leaf = FromHex(words[4]);
      auto roots = FromHex(words[5]);
      auto intermediates = FromHex(words[6] == "-" ? "" : words[6]);
      if (leaf && roots && intermediates) {
        ChainCase test{.leaf = std::move(*leaf), .roots = std::move(*roots), .intermediates = std::move(*intermediates)};
        if (words[1] != "-") test.time = std::strtoll(std::string(words[1]).c_str(), nullptr, 10);
        if (words[2] != "-") test.depth = std::atoi(std::string(words[2]).c_str());
        if (words[3] != "-") test.peer_name = words[3];
        verdict = VerifyChainCase(test);
      }
    }
    if (!verdict) {
      std::fprintf(stderr, "%s: the chain cannot be checked\n", id.c_str());
      return 2;
    }
    std::printf("%s %s\n", id.c_str(), verdict->c_str());
  }
  return any && std::fflush(stdout) == 0 ? 0 : 2;
}

}  // namespace nexora::qual
